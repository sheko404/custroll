"""
Automatic periodic self-updater for the Custroll bridge server.

- Enabled by default (`AUTO_UPDATE_ENABLED=1`; set `AUTO_UPDATE_ENABLED=0` to disable).
- Fast-forwards cleanly from `origin/main` without touching untracked runtime
  files (.env, codes.json, two_factor.json, audit.jsonl, venv).
- Refuses to run on a dirty tracked working tree and reports why instead of forcing.
- Validates all server Python files with py_compile before applying; rolls back
  automatically if any syntax error or dependency install failure occurs.
- Never restarts while a command is in flight: waits for the active command queue to drain.
  If drain times out, persists `pending_restart.json` and retries restarting on the next cycle.
- Only writes `last_update_notice.json` and notifies devices (`server_updated`) AFTER the
  restart has actually completed and passed the post-restart health check.
- If the post-restart health check fails, automatically rolls back to the previous commit,
  logs the failure, flushes the audit log, and triggers a recovery restart.
"""
from __future__ import annotations

import asyncio
import atexit
import hashlib
import json
import logging
import os
import re
import signal
import sys
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx

logger = logging.getLogger("custroll.self_updater")

SERVER_DIR = Path(__file__).resolve().parent
NOTICE_MAX_AGE_SECONDS = 7 * 86400


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off", "")


def _file_sha256(path: Path) -> str:
    if not path.exists():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_app_version(server_dir: Path, fallback: str = "") -> str:
    main_py = server_dir / "main.py"
    if main_py.exists():
        try:
            text = main_py.read_text(encoding="utf-8", errors="replace")
            m = re.search(r'^APP_VERSION\s*=\s*["\']([^"\']+)["\']', text, re.MULTILINE)
            if m:
                return m.group(1).strip()
        except OSError:
            pass
    return fallback


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


async def _run_cmd(cmd: list[str], cwd: Path, timeout: float = 120.0) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        await proc.communicate()
        return 124, "", f"Command timed out after {timeout}s: {' '.join(cmd)}"
    return (
        proc.returncode or 0,
        stdout_b.decode("utf-8", errors="replace").strip(),
        stderr_b.decode("utf-8", errors="replace").strip(),
    )


class ServerAutoUpdater:
    def __init__(
        self,
        server_dir: Path | None = None,
        enabled: bool | None = None,
        interval_seconds: int | None = None,
        remote: str | None = None,
        branch: str | None = None,
        install_deps: bool | None = None,
        reconnect_delay_ms: int | None = None,
        drain_timeout_seconds: float | None = None,
        health_check_url: str | None = None,
        health_check_timeout_seconds: float | None = None,
        on_notify_clients: Callable[[str, str, int], Awaitable[int]] | None = None,
        on_wait_for_drain: Callable[[float], Awaitable[bool]] | None = None,
        on_audit_update: Callable[[str, str, list[str], str, str], None] | None = None,
        on_flush_audit: Callable[[], None] | None = None,
        on_broadcast_update_notice: Callable[[], Awaitable[int]] | None = None,
        on_trigger_restart: Callable[[], None] | None = None,
    ) -> None:
        self.server_dir = Path(server_dir) if server_dir else SERVER_DIR
        self.notice_path = self.server_dir / "last_update_notice.json"
        self.pending_restart_path = self.server_dir / "pending_restart.json"
        self.bad_commits_path = self.server_dir / "bad_commits.json"
        # Enabled by default; one-line switch AUTO_UPDATE_ENABLED=0 turns it off
        self.enabled = _env_bool("AUTO_UPDATE_ENABLED", True) if enabled is None else enabled
        raw_interval = int(os.getenv("AUTO_UPDATE_INTERVAL_SECONDS", "300")) if interval_seconds is None else int(interval_seconds)
        self.interval_seconds = max(30, raw_interval) if interval_seconds is None else max(1, raw_interval)
        self.remote = (os.getenv("AUTO_UPDATE_REMOTE", "origin") if remote is None else remote).strip() or "origin"
        self.branch = (os.getenv("AUTO_UPDATE_BRANCH", "main") if branch is None else branch).strip() or "main"
        self.install_deps = _env_bool("AUTO_UPDATE_INSTALL_DEPS", True) if install_deps is None else install_deps
        self.reconnect_delay_ms = (
            int(os.getenv("AUTO_UPDATE_RECONNECT_DELAY_MS", "1500"))
            if reconnect_delay_ms is None
            else int(reconnect_delay_ms)
        )
        self.drain_timeout_seconds = (
            float(os.getenv("AUTO_UPDATE_DRAIN_TIMEOUT_SECONDS", "60"))
            if drain_timeout_seconds is None
            else max(0.1, float(drain_timeout_seconds))
        )
        default_port = os.getenv("PORT", "8765").strip() or "8765"
        self.health_check_url = (
            os.getenv("AUTO_UPDATE_HEALTH_URL", f"http://127.0.0.1:{default_port}/health")
            if health_check_url is None
            else health_check_url
        ).strip()
        self.health_check_timeout_seconds = (
            float(os.getenv("AUTO_UPDATE_HEALTH_TIMEOUT_SECONDS", "15"))
            if health_check_timeout_seconds is None
            else max(0.2, float(health_check_timeout_seconds))
        )

        self._on_notify_clients = on_notify_clients
        self._on_wait_for_drain = on_wait_for_drain
        self._on_audit_update = on_audit_update
        self._on_flush_audit = on_flush_audit
        self._on_broadcast_update_notice = on_broadcast_update_notice
        self._on_trigger_restart = on_trigger_restart

        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        self._health_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._reexec_registered = False

        self.repo_root: Path | None = None
        self.current_commit: str = ""
        self.last_check_at: float | None = None
        self.last_update_at: float | None = None
        self.last_status: str = "idle"
        self.last_error: str = ""
        self.last_update_summary: str = ""
        self.last_changed_files: list[str] = []
        self.updating: bool = False
        self.restart_pending: bool = False

    def configure_callbacks(
        self,
        on_notify_clients: Callable[[str, str, int], Awaitable[int]] | None = None,
        on_wait_for_drain: Callable[[float], Awaitable[bool]] | None = None,
        on_audit_update: Callable[[str, str, list[str], str, str], None] | None = None,
        on_flush_audit: Callable[[], None] | None = None,
        on_broadcast_update_notice: Callable[[], Awaitable[int]] | None = None,
        on_trigger_restart: Callable[[], None] | None = None,
    ) -> None:
        if on_notify_clients is not None:
            self._on_notify_clients = on_notify_clients
        if on_wait_for_drain is not None:
            self._on_wait_for_drain = on_wait_for_drain
        if on_audit_update is not None:
            self._on_audit_update = on_audit_update
        if on_flush_audit is not None:
            self._on_flush_audit = on_flush_audit
        if on_broadcast_update_notice is not None:
            self._on_broadcast_update_notice = on_broadcast_update_notice
        if on_trigger_restart is not None:
            self._on_trigger_restart = on_trigger_restart

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "interval_seconds": self.interval_seconds,
            "remote": self.remote,
            "branch": self.branch,
            "current_commit": self.current_commit[:12] if self.current_commit else "",
            "last_check_at": self.last_check_at,
            "last_update_at": self.last_update_at,
            "last_status": self.last_status,
            "last_error": self.last_error,
            "last_update_summary": self.last_update_summary,
            "last_changed_files": list(self.last_changed_files),
            "pending_restart": self._load_pending_restart() is not None,
            "updating": self.updating,
            "restart_pending": self.restart_pending,
        }

    def _load_pending_restart(self) -> dict[str, Any] | None:
        if not self.pending_restart_path.exists():
            return None
        try:
            data = json.loads(self.pending_restart_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("new_commit"):
                return data
        except Exception:
            pass
        return None

    def _save_pending_restart(self, payload: dict[str, Any]) -> None:
        try:
            _atomic_write_json(self.pending_restart_path, payload)
        except OSError as exc:
            logger.warning("Could not persist pending_restart.json: %s", exc)

    def _clear_pending_restart(self) -> None:
        try:
            if self.pending_restart_path.exists():
                self.pending_restart_path.unlink()
        except OSError:
            pass

    def _load_bad_commits(self) -> set[str]:
        if not self.bad_commits_path.exists():
            return set()
        try:
            data = json.loads(self.bad_commits_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("commits"), list):
                return {str(c).strip() for c in data["commits"] if str(c).strip()}
        except Exception:
            pass
        return set()

    def _record_bad_commit(self, commit_hash: str) -> None:
        clean = (commit_hash or "").strip()
        if not clean:
            return
        commits = list(self._load_bad_commits())
        if clean not in commits:
            commits.append(clean)
        try:
            _atomic_write_json(self.bad_commits_path, {"commits": commits[-20:]})
        except OSError:
            pass

    def _save_update_notice(
        self,
        commit_short: str,
        version: str,
        summary: str,
        changed_files: list[str],
    ) -> dict[str, Any]:
        notice = {
            "update_id": commit_short,
            "version": version,
            "commit": commit_short,
            "summary": summary or f"Updated to commit {commit_short}",
            "changed_files": list(changed_files),
            "applied_at": int(time.time()),
            "notified_devices": [],
        }
        try:
            _atomic_write_json(self.notice_path, notice)
        except OSError as exc:
            logger.warning("Could not persist update notice: %s", exc)
        return notice

    def _load_update_notice(self) -> dict[str, Any] | None:
        if not self.notice_path.exists():
            return None
        try:
            data = json.loads(self.notice_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("update_id"):
                return data
        except Exception:
            pass
        return None

    def get_pending_update_notice(self, device_id: str, current_version: str = "") -> dict[str, Any] | None:
        """
        Return a restart-surviving `server_updated` payload for `device_id` ONLY after a
        restart has actually completed and passed the post-restart health check.
        """
        dev_id = (device_id or "").strip()
        if not dev_id:
            return None
        # Never advertise an update while a restart is still pending or unverified
        if self._load_pending_restart() is not None:
            return None
        notice = self._load_update_notice()
        if not notice:
            return None
        applied_at = int(notice.get("applied_at") or 0)
        if applied_at and (time.time() - applied_at) > NOTICE_MAX_AGE_SECONDS:
            return None
        notified = [str(d) for d in notice.get("notified_devices", [])]
        if dev_id in notified:
            return None
        ver = str(notice.get("version") or "").strip() or current_version
        return {
            "type": "server_updated",
            "update_id": str(notice["update_id"]),
            "version": ver,
            "commit": str(notice.get("commit", notice["update_id"])),
            "summary": str(notice.get("summary", "")),
            "changed_files": list(notice.get("changed_files", [])),
            "applied_at": applied_at,
        }

    def mark_update_notice_delivered(self, device_id: str) -> None:
        dev_id = (device_id or "").strip()
        if not dev_id:
            return
        notice = self._load_update_notice()
        if not notice:
            return
        notified = [str(d) for d in notice.get("notified_devices", [])]
        if dev_id not in notified:
            notified.append(dev_id)
            notice["notified_devices"] = notified
            try:
                _atomic_write_json(self.notice_path, notice)
            except OSError:
                pass

    async def _detect_repo_root(self) -> Path | None:
        if self.repo_root is not None and (self.repo_root / ".git").exists():
            return self.repo_root
        rc, out, _ = await _run_cmd(["git", "rev-parse", "--show-toplevel"], cwd=self.server_dir, timeout=15.0)
        if rc == 0 and out:
            self.repo_root = Path(out)
            rc_head, head_out, _ = await _run_cmd(["git", "rev-parse", "HEAD"], cwd=self.repo_root, timeout=10.0)
            if rc_head == 0:
                self.current_commit = head_out
            return self.repo_root
        self.repo_root = None
        return None

    async def _validate_server_python(self) -> tuple[bool, str]:
        py_files = sorted(str(p) for p in self.server_dir.glob("*.py"))
        if not py_files:
            return True, ""
        rc, _, err = await _run_cmd([sys.executable, "-m", "py_compile", *py_files], cwd=self.server_dir, timeout=60.0)
        if rc != 0:
            return False, err or "py_compile failed"
        return True, ""

    def _flush_audit(self) -> None:
        if self._on_flush_audit is not None:
            try:
                self._on_flush_audit()
            except Exception:
                pass

    def _schedule_process_restart(self) -> None:
        self.restart_pending = True
        self._flush_audit()
        if self._on_trigger_restart is not None:
            self._on_trigger_restart()
            return

        under_systemd = bool(os.getenv("INVOCATION_ID"))
        restart_mode = os.getenv("AUTO_UPDATE_RESTART_MODE", "auto").strip().lower()
        should_reexec = (restart_mode == "exec") or (restart_mode == "auto" and not under_systemd)

        if should_reexec and not self._reexec_registered:
            self._reexec_registered = True
            argv = [sys.executable, *sys.argv]
            flush_cb = self._on_flush_audit

            def _reexec_on_exit() -> None:
                # Flush audit writer queue BEFORE os.execv replaces the process image
                if flush_cb is not None:
                    try:
                        flush_cb()
                    except Exception:
                        pass
                try:
                    os.execv(sys.executable, argv)
                except OSError:
                    pass

            atexit.register(_reexec_on_exit)

        sig = signal.SIGTERM if hasattr(signal, "SIGTERM") else signal.SIGINT
        try:
            os.kill(os.getpid(), sig)
        except Exception as exc:
            logger.error("Failed to signal process restart: %s", exc)

    async def _finish_drain_and_restart(
        self,
        pending: dict[str, Any],
        trigger_restart: bool,
        commits_applied: int = 0,
    ) -> dict[str, Any]:
        old_commit = str(pending.get("old_commit", ""))
        new_commit = str(pending.get("new_commit", ""))
        commit_short = str(pending.get("commit_short") or new_commit[:12])
        subject = str(pending.get("summary", ""))
        changed_files = list(pending.get("changed_files", []))
        new_version = str(pending.get("version", ""))

        drained = True
        if self._on_wait_for_drain is not None:
            drained = await self._on_wait_for_drain(self.drain_timeout_seconds)

        if not drained:
            # Persist pending_restart.json (restart_triggered=False) and retry on next cycle.
            # Do NOT write last_update_notice.json until the restart actually succeeds!
            pending["restart_triggered"] = False
            pending["last_drain_timeout_at"] = int(time.time())
            self._save_pending_restart(pending)
            self.last_status = "updated_waiting_drain"
            self.last_error = (
                f"Update {commit_short} pulled, but commands remained in flight after "
                f"{self.drain_timeout_seconds}s; pending restart will retry on the next cycle."
            )
            logger.warning("%s", self.last_error)
            return {
                "ok": True,
                "updated": True,
                "restarted": False,
                "pending_restart": True,
                "status": self.last_status,
                "old_commit": old_commit[:12],
                "new_commit": commit_short,
                "subject": subject,
                "changed_files": changed_files,
                "version": new_version,
            }

        # Mark restart_triggered=True so the restarted process runs the post-restart health check
        pending["restart_triggered"] = True
        pending["restarted_at"] = int(time.time())
        self._save_pending_restart(pending)
        self.last_status = "updated_restarting"

        notified = 0
        if self._on_notify_clients is not None:
            try:
                notified = await self._on_notify_clients(
                    "server_update",
                    commit_short,
                    self.reconnect_delay_ms,
                )
            except Exception as exc:
                logger.warning("Error notifying clients before restart: %s", exc)

        self._flush_audit()
        if trigger_restart:
            await asyncio.sleep(0.25)
            self._schedule_process_restart()

        return {
            "ok": True,
            "updated": True,
            "restarted": bool(trigger_restart),
            "pending_restart": True,
            "status": self.last_status,
            "old_commit": old_commit[:12],
            "new_commit": commit_short,
            "subject": subject,
            "changed_files": changed_files,
            "version": new_version,
            "commits_applied": commits_applied,
            "clients_notified": notified,
        }

    async def verify_post_restart_health(
        self,
        health_probe: Callable[[], Awaitable[bool]] | None = None,
        trigger_rollback_restart: bool = True,
    ) -> dict[str, Any]:
        """
        Called after server startup. If a restart from an auto-update was triggered:
        - Verifies the new process responds healthy on /health.
        - On success: publishes `last_update_notice.json`, broadcasts `server_updated`
          to any already-connected devices, and clears `pending_restart.json`.
        - On failure: rolls back `git reset --hard <old_commit>`, logs the rollback in
          both stdout/logger and audit log (flushed), clears `pending_restart.json`,
          and triggers a recovery restart.
        """
        pending = self._load_pending_restart()
        if pending is None or not pending.get("restart_triggered"):
            return {"checked": False, "status": "no_pending_restart"}

        old_commit = str(pending.get("old_commit", "")).strip()
        new_commit = str(pending.get("new_commit", "")).strip()
        commit_short = str(pending.get("commit_short") or new_commit[:12])
        version = str(pending.get("version") or _extract_app_version(self.server_dir, commit_short))
        summary = str(pending.get("summary", ""))
        changed_files = list(pending.get("changed_files", []))

        async def _default_probe() -> bool:
            try:
                async with httpx.AsyncClient(timeout=2.0) as client:
                    r = await client.get(self.health_check_url)
                    if r.status_code == 200:
                        data = r.json()
                        return isinstance(data, dict) and data.get("status") == "ok"
            except Exception:
                return False
            return False

        probe = health_probe or _default_probe
        deadline = time.monotonic() + self.health_check_timeout_seconds
        healthy = False
        while time.monotonic() < deadline:
            try:
                if await probe():
                    healthy = True
                    break
            except Exception:
                pass
            await asyncio.sleep(0.25)

        if healthy:
            # Restart succeeded and passed health check: NOW publish the device notice!
            self._clear_pending_restart()
            self._save_update_notice(
                commit_short=commit_short,
                version=version,
                summary=summary,
                changed_files=changed_files,
            )
            self.current_commit = new_commit or self.current_commit
            self.last_status = "updated_verified"
            self.last_update_summary = summary
            self.last_changed_files = changed_files
            logger.info("Post-restart health check passed for %s (v%s).", commit_short, version)
            print(f"[CUSTROLL AUTO-UPDATE] Post-restart health check PASSED for {commit_short} (v{version}).", flush=True)
            if self._on_broadcast_update_notice is not None:
                try:
                    await self._on_broadcast_update_notice()
                except Exception:
                    pass
            return {"checked": True, "healthy": True, "status": "updated_verified", "commit": commit_short}

        # Health check FAILED -> roll back automatically to old_commit and log it!
        repo = await self._detect_repo_root()
        rolled_back = False
        if repo is not None and old_commit:
            rc_rb, _, rb_err = await _run_cmd(["git", "reset", "--hard", old_commit], cwd=repo, timeout=30.0)
            rolled_back = rc_rb == 0
            if not rolled_back:
                logger.error("Automatic rollback to %s failed: %s", old_commit[:12], rb_err)

        self._clear_pending_restart()
        if new_commit:
            self._record_bad_commit(new_commit)
        self.last_status = "rolled_back_unhealthy"
        self.last_error = (
            f"Post-restart health check failed for {commit_short}; "
            f"rolled back to {old_commit[:12]} (rolled_back={rolled_back})."
        )
        logger.error("%s", self.last_error)
        print(f"[CUSTROLL AUTO-UPDATE] {self.last_error}", flush=True)

        if self._on_audit_update is not None:
            try:
                self._on_audit_update(
                    old_commit[:12] or commit_short,
                    f"Rollback from unhealthy commit {commit_short}: {summary}",
                    changed_files,
                    version,
                    "server_update_rolled_back",
                )
            except Exception:
                pass
        self._flush_audit()

        if trigger_rollback_restart:
            await asyncio.sleep(0.1)
            self._schedule_process_restart()

        return {
            "checked": True,
            "healthy": False,
            "rolled_back": rolled_back,
            "status": "rolled_back_unhealthy",
            "failed_commit": commit_short,
            "restored_commit": old_commit[:12],
        }

    async def check_and_update(self, trigger_restart: bool = True) -> dict[str, Any]:
        async with self._lock:
            self.last_check_at = time.time()
            self.last_error = ""

            repo = await self._detect_repo_root()
            if repo is None:
                self.last_status = "not_a_git_repo"
                return {"ok": True, "updated": False, "status": self.last_status}

            # Retry a previously pulled update whose drain timed out before restarting!
            existing_pending = self._load_pending_restart()
            if existing_pending is not None and not existing_pending.get("restart_triggered"):
                logger.info(
                    "Retrying pending restart for already-pulled commit %s...",
                    existing_pending.get("commit_short", ""),
                )
                return await self._finish_drain_and_restart(
                    existing_pending,
                    trigger_restart=trigger_restart,
                    commits_applied=0,
                )

            rc_head, old_commit, err = await _run_cmd(["git", "rev-parse", "HEAD"], cwd=repo, timeout=15.0)
            if rc_head != 0 or not old_commit:
                self.last_status = "git_error"
                self.last_error = err or "Failed to read HEAD commit"
                return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}
            self.current_commit = old_commit

            # Refuse to run on a dirty tracked working tree and report why instead of forcing
            rc_diff1, _, _ = await _run_cmd(["git", "diff", "--quiet"], cwd=repo, timeout=15.0)
            rc_diff2, _, _ = await _run_cmd(["git", "diff", "--cached", "--quiet"], cwd=repo, timeout=15.0)
            if rc_diff1 != 0 or rc_diff2 != 0:
                _, dirty_out, _ = await _run_cmd(
                    ["git", "status", "--porcelain", "--untracked-files=no"],
                    cwd=repo,
                    timeout=15.0,
                )
                dirty_files = [ln.strip() for ln in dirty_out.splitlines() if ln.strip()]
                detail = ", ".join(dirty_files[:8]) if dirty_files else "tracked files modified"
                self.last_status = "skipped_dirty_tree"
                self.last_error = (
                    f"Refusing to auto-update on a dirty working tree ({detail}). "
                    "Commit, stash, or revert local changes first."
                )
                logger.warning("%s", self.last_error)
                print(f"[CUSTROLL AUTO-UPDATE] {self.last_error}", flush=True)
                return {
                    "ok": False,
                    "updated": False,
                    "status": self.last_status,
                    "error": self.last_error,
                    "dirty_files": dirty_files,
                }

            # Fetch latest commits from origin/main (fast-forward only, no tag/signature gate)
            rc_fetch, _, fetch_err = await _run_cmd(
                ["git", "fetch", self.remote, self.branch, "--quiet"],
                cwd=repo,
                timeout=60.0,
            )
            if rc_fetch != 0:
                self.last_status = "fetch_failed"
                self.last_error = fetch_err or "git fetch failed"
                logger.warning("Auto-update fetch failed: %s", self.last_error)
                return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}

            remote_ref = f"{self.remote}/{self.branch}"
            rc_cnt, cnt_out, cnt_err = await _run_cmd(
                ["git", "rev-list", "--count", f"HEAD..{remote_ref}"],
                cwd=repo,
                timeout=15.0,
            )
            if rc_cnt != 0:
                self.last_status = "rev_list_failed"
                self.last_error = cnt_err or f"Could not compare HEAD..{remote_ref}"
                return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}

            behind_count = int(cnt_out or "0")
            if behind_count <= 0:
                self.last_status = "up_to_date"
                return {
                    "ok": True,
                    "updated": False,
                    "status": "up_to_date",
                    "commit": old_commit[:12],
                }

            _, remote_head, _ = await _run_cmd(["git", "rev-parse", remote_ref], cwd=repo, timeout=15.0)
            if remote_head and remote_head in self._load_bad_commits():
                self.last_status = "skipped_known_bad_commit"
                self.last_error = f"Skipping remote commit {remote_head[:12]} which previously failed post-restart health check."
                logger.warning("%s", self.last_error)
                return {
                    "ok": True,
                    "updated": False,
                    "status": self.last_status,
                    "commit": remote_head[:12],
                    "error": self.last_error,
                }

            self.updating = True
            req_file = self.server_dir / "requirements.txt"
            old_req_hash = _file_sha256(req_file)

            try:
                logger.info("Found %d new commit(s) on %s; fast-forwarding...", behind_count, remote_ref)
                rc_pull, _, pull_err = await _run_cmd(
                    ["git", "pull", "--ff-only", self.remote, self.branch],
                    cwd=repo,
                    timeout=90.0,
                )
                if rc_pull != 0:
                    self.last_status = "pull_failed"
                    self.last_error = pull_err or "git pull --ff-only failed"
                    logger.error("Auto-update pull failed: %s", self.last_error)
                    return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}

                # Verify pulled Python code compiles cleanly before restarting
                valid_py, py_err = await self._validate_server_python()
                if not valid_py:
                    logger.error("Pulled code failed syntax check; rolling back to %s: %s", old_commit[:12], py_err)
                    await _run_cmd(["git", "reset", "--hard", old_commit], cwd=repo, timeout=30.0)
                    self.last_status = "rollback_syntax_error"
                    self.last_error = py_err
                    return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}

                # Re-install Python packages if requirements.txt changed
                new_req_hash = _file_sha256(req_file)
                if self.install_deps and req_file.exists() and new_req_hash != old_req_hash:
                    logger.info("requirements.txt changed; installing updated dependencies...")
                    rc_pip, _, pip_err = await _run_cmd(
                        [sys.executable, "-m", "pip", "install", "-r", str(req_file), "-q"],
                        cwd=self.server_dir,
                        timeout=240.0,
                    )
                    if rc_pip != 0:
                        logger.error("Dependency installation failed; rolling back to %s: %s", old_commit[:12], pip_err)
                        await _run_cmd(["git", "reset", "--hard", old_commit], cwd=repo, timeout=30.0)
                        self.last_status = "rollback_deps_failed"
                        self.last_error = pip_err or "pip install failed"
                        return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}

                _, new_commit, _ = await _run_cmd(["git", "rev-parse", "HEAD"], cwd=repo, timeout=15.0)
                _, subject_out, _ = await _run_cmd(["git", "log", "-1", "--pretty=%s", "HEAD"], cwd=repo, timeout=15.0)
                _, files_out, _ = await _run_cmd(
                    ["git", "diff", "--name-only", f"{old_commit}..{new_commit}"],
                    cwd=repo,
                    timeout=15.0,
                )
                changed_files = [f.strip() for f in files_out.splitlines() if f.strip()]
                subject = (subject_out or f"Updated to {new_commit[:12]}").strip()
                new_version = _extract_app_version(self.server_dir, fallback=new_commit[:12])

                self.current_commit = new_commit or old_commit
                self.last_update_at = time.time()
                self.last_update_summary = subject
                self.last_changed_files = changed_files

                # Log update with commit hash, subject, and changed files + record same entry in audit log
                logger.info(
                    "Auto-update pulled: commit=%s subject=%r files=%s",
                    self.current_commit[:12],
                    subject,
                    changed_files,
                )
                print(
                    f"[CUSTROLL AUTO-UPDATE] Pulled {self.current_commit[:12]} (v{new_version}): "
                    f"{subject} | files: {', '.join(changed_files) or '(none)'}",
                    flush=True,
                )
                if self._on_audit_update is not None:
                    try:
                        self._on_audit_update(
                            self.current_commit[:12],
                            subject,
                            changed_files,
                            new_version,
                            "server_updated",
                        )
                    except Exception as exc:
                        logger.warning("Failed to record auto-update in audit log: %s", exc)

                pending = {
                    "old_commit": old_commit,
                    "new_commit": self.current_commit,
                    "commit_short": self.current_commit[:12],
                    "version": new_version,
                    "summary": subject,
                    "changed_files": changed_files,
                    "pulled_at": int(time.time()),
                    "restart_triggered": False,
                }
                self._save_pending_restart(pending)
                return await self._finish_drain_and_restart(
                    pending,
                    trigger_restart=trigger_restart,
                    commits_applied=behind_count,
                )
            finally:
                self.updating = False

    async def _loop(self) -> None:
        await self._detect_repo_root()
        initial_delay = min(15, self.interval_seconds)
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=initial_delay)
            return
        except asyncio.TimeoutError:
            pass

        while not self._stop_event.is_set():
            try:
                await self.check_and_update(trigger_restart=True)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.last_status = "error"
                self.last_error = str(exc)
                logger.exception("Unexpected error during server auto-update check")
            if self.restart_pending:
                return
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError:
                continue

    def start(self) -> None:
        # Always verify any pending post-restart health check on startup, even if AUTO_UPDATE_ENABLED=0
        if self._load_pending_restart() is not None and (self._health_task is None or self._health_task.done()):
            self._health_task = asyncio.create_task(
                self.verify_post_restart_health(),
                name="custroll-post-restart-health-check",
            )
        if not self.enabled:
            self.last_status = "disabled"
            return
        if self._task is not None and not self._task.done():
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(self._loop(), name="custroll-server-auto-updater")

    async def stop(self) -> None:
        self._stop_event.set()
        for task in (self._task, self._health_task):
            if task is not None and not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        self._task = None
        self._health_task = None
        self._flush_audit()


server_updater = ServerAutoUpdater()
