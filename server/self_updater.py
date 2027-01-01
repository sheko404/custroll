"""
Automatic periodic self-updater for the Custroll bridge server.

- Periodically fetches the configured Git branch (default: origin/main).
- Fast-forwards cleanly when new commits arrive without touching untracked runtime
  files (.env, codes.json, two_factor.json, venv).
- Validates all server Python files with py_compile before applying; rolls back
  automatically if any syntax error or dependency install failure occurs.
- Installs updated Python dependencies automatically when server/requirements.txt changes.
- Notifies every connected Android & Windows WebSocket client with a `server_restarting`
  control frame (and WebSocket close code 1012) so clients reconnect immediately,
  then triggers a clean server restart (via systemd Restart=always or in-place re-exec).
"""
from __future__ import annotations

import asyncio
import atexit
import hashlib
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

logger = logging.getLogger("custroll.self_updater")

SERVER_DIR = Path(__file__).resolve().parent


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off", "")


def _file_sha256(path: Path) -> str:
    if not path.exists():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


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
        require_signed_tag: bool | None = None,
        tag_pattern: str | None = None,
        install_deps: bool | None = None,
        reconnect_delay_ms: int | None = None,
        on_notify_clients: Callable[[str, str, int], Awaitable[int]] | None = None,
        on_trigger_restart: Callable[[], None] | None = None,
    ) -> None:
        self.server_dir = Path(server_dir) if server_dir else SERVER_DIR
        # Opt-in and OFF by default so servers never silently pull unverified remote code
        self.enabled = _env_bool("AUTO_UPDATE_ENABLED", False) if enabled is None else enabled
        raw_interval = int(os.getenv("AUTO_UPDATE_INTERVAL_SECONDS", "300")) if interval_seconds is None else int(interval_seconds)
        self.interval_seconds = max(30, raw_interval) if interval_seconds is None else max(1, raw_interval)
        self.remote = (os.getenv("AUTO_UPDATE_REMOTE", "origin") if remote is None else remote).strip() or "origin"
        self.branch = (os.getenv("AUTO_UPDATE_BRANCH", "main") if branch is None else branch).strip() or "main"
        self.require_signed_tag = (
            _env_bool("AUTO_UPDATE_REQUIRE_SIGNED_TAG", True)
            if require_signed_tag is None
            else bool(require_signed_tag)
        )
        self.tag_pattern = (
            os.getenv("AUTO_UPDATE_TAG_PATTERN", "v*") if tag_pattern is None else tag_pattern
        ).strip() or "v*"
        self.install_deps = _env_bool("AUTO_UPDATE_INSTALL_DEPS", True) if install_deps is None else install_deps
        self.reconnect_delay_ms = (
            int(os.getenv("AUTO_UPDATE_RECONNECT_DELAY_MS", "1500"))
            if reconnect_delay_ms is None
            else int(reconnect_delay_ms)
        )

        self._on_notify_clients = on_notify_clients
        self._on_trigger_restart = on_trigger_restart

        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._reexec_registered = False

        self.repo_root: Path | None = None
        self.current_commit: str = ""
        self.last_check_at: float | None = None
        self.last_update_at: float | None = None
        self.last_status: str = "idle"
        self.last_error: str = ""
        self.updating: bool = False
        self.restart_pending: bool = False

    def configure_callbacks(
        self,
        on_notify_clients: Callable[[str, str, int], Awaitable[int]] | None = None,
        on_trigger_restart: Callable[[], None] | None = None,
    ) -> None:
        if on_notify_clients is not None:
            self._on_notify_clients = on_notify_clients
        if on_trigger_restart is not None:
            self._on_trigger_restart = on_trigger_restart

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "require_signed_tag": self.require_signed_tag,
            "tag_pattern": self.tag_pattern,
            "interval_seconds": self.interval_seconds,
            "remote": self.remote,
            "branch": self.branch,
            "current_commit": self.current_commit[:12] if self.current_commit else "",
            "last_check_at": self.last_check_at,
            "last_update_at": self.last_update_at,
            "last_status": self.last_status,
            "last_error": self.last_error,
            "updating": self.updating,
            "restart_pending": self.restart_pending,
        }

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

    def _schedule_process_restart(self) -> None:
        self.restart_pending = True
        if self._on_trigger_restart is not None:
            self._on_trigger_restart()
            return

        # Under systemd (INVOCATION_ID set) or explicit exit mode, graceful SIGTERM lets
        # the service manager restart the unit cleanly (Restart=always).
        # Under standalone terminal execution, register an atexit re-exec so the process
        # replaces itself right after uvicorn closes its listening socket.
        under_systemd = bool(os.getenv("INVOCATION_ID"))
        restart_mode = os.getenv("AUTO_UPDATE_RESTART_MODE", "auto").strip().lower()
        should_reexec = (restart_mode == "exec") or (restart_mode == "auto" and not under_systemd)

        if should_reexec and not self._reexec_registered:
            self._reexec_registered = True
            argv = [sys.executable, *sys.argv]

            def _reexec_on_exit() -> None:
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

    async def check_and_update(self, trigger_restart: bool = True) -> dict[str, Any]:
        async with self._lock:
            self.last_check_at = time.time()
            self.last_error = ""

            repo = await self._detect_repo_root()
            if repo is None:
                self.last_status = "not_a_git_repo"
                return {"ok": True, "updated": False, "status": self.last_status}

            rc_head, old_commit, err = await _run_cmd(["git", "rev-parse", "HEAD"], cwd=repo, timeout=15.0)
            if rc_head != 0 or not old_commit:
                self.last_status = "git_error"
                self.last_error = err or "Failed to read HEAD commit"
                return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}
            self.current_commit = old_commit

            # Fetch latest commits/tags from remote
            if self.require_signed_tag:
                rc_fetch, _, fetch_err = await _run_cmd(
                    ["git", "fetch", self.remote, "--tags", "--quiet"],
                    cwd=repo,
                    timeout=60.0,
                )
            else:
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

            target_tag = ""
            if self.require_signed_tag:
                rc_tags, tags_out, _ = await _run_cmd(
                    ["git", "tag", "-l", self.tag_pattern, "--sort=-v:refname"],
                    cwd=repo,
                    timeout=15.0,
                )
                tags = [t.strip() for t in tags_out.splitlines() if t.strip()] if rc_tags == 0 else []
                if not tags:
                    self.last_status = "no_signed_tag"
                    self.last_error = f"No tag matching '{self.tag_pattern}' found."
                    return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}
                target_tag = tags[0]
                rc_ver, _, ver_err = await _run_cmd(
                    ["git", "verify-tag", target_tag],
                    cwd=repo,
                    timeout=20.0,
                )
                if rc_ver != 0:
                    self.last_status = "unsigned_tag_rejected"
                    self.last_error = ver_err or f"Tag '{target_tag}' failed cryptographic signature verification."
                    logger.warning("Refusing unsigned/unverified tag %s: %s", target_tag, self.last_error)
                    return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}
                rc_tcommit, target_commit, _ = await _run_cmd(
                    ["git", "rev-parse", f"{target_tag}^{{commit}}"],
                    cwd=repo,
                    timeout=15.0,
                )
                if rc_tcommit != 0 or not target_commit:
                    self.last_status = "git_error"
                    self.last_error = f"Failed to resolve commit for tag {target_tag}"
                    return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}
                if target_commit == old_commit:
                    self.last_status = "up_to_date"
                    return {"ok": True, "updated": False, "status": "up_to_date", "commit": old_commit[:12], "tag": target_tag}
                behind_count = 1
            else:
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

            # Ensure tracked source files are clean (untracked .env / codes.json / two_factor.json are fine)
            rc_diff1, _, _ = await _run_cmd(["git", "diff", "--quiet"], cwd=repo, timeout=15.0)
            rc_diff2, _, _ = await _run_cmd(["git", "diff", "--cached", "--quiet"], cwd=repo, timeout=15.0)
            if rc_diff1 != 0 or rc_diff2 != 0:
                self.last_status = "skipped_dirty_tree"
                self.last_error = "Local modifications exist in tracked files; skipping automatic pull."
                logger.warning("%s", self.last_error)
                return {"ok": False, "updated": False, "status": self.last_status, "error": self.last_error}

            self.updating = True
            req_file = self.server_dir / "requirements.txt"
            old_req_hash = _file_sha256(req_file)

            try:
                if self.require_signed_tag and target_tag:
                    logger.info("Verified signed tag %s; checking out...", target_tag)
                    rc_pull, _, pull_err = await _run_cmd(
                        ["git", "checkout", "--quiet", target_tag],
                        cwd=repo,
                        timeout=60.0,
                    )
                else:
                    remote_ref = f"{self.remote}/{self.branch}"
                    logger.info("Found %d new commit(s) on %s; pulling update...", behind_count, remote_ref)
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
                self.current_commit = new_commit or old_commit
                self.last_update_at = time.time()
                self.last_status = "updated_restarting"

                notified = 0
                if self._on_notify_clients is not None:
                    try:
                        notified = await self._on_notify_clients(
                            "server_update",
                            self.current_commit[:12],
                            self.reconnect_delay_ms,
                        )
                    except Exception as exc:
                        logger.warning("Error notifying clients before restart: %s", exc)

                logger.info(
                    "Updated server from %s to %s (%d client(s) notified to reconnect). Restarting...",
                    old_commit[:12],
                    self.current_commit[:12],
                    notified,
                )

                if trigger_restart:
                    # Brief flush window so WebSocket close frames reach connected clients cleanly
                    await asyncio.sleep(0.25)
                    self._schedule_process_restart()

                return {
                    "ok": True,
                    "updated": True,
                    "status": self.last_status,
                    "old_commit": old_commit[:12],
                    "new_commit": self.current_commit[:12],
                    "commits_applied": behind_count,
                    "clients_notified": notified,
                }
            finally:
                self.updating = False

    async def _loop(self) -> None:
        await self._detect_repo_root()
        # Short initial delay so startup finishes before the first remote git fetch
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
        if not self.enabled:
            self.last_status = "disabled"
            return
        if self._task is not None and not self._task.done():
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(self._loop(), name="custroll-server-auto-updater")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None


server_updater = ServerAutoUpdater()
