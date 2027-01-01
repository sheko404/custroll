"""
Stdlib-only boot sentinel for Custroll server crash-on-boot rollback protection.

Imported at the very top of `server/main.py` before any third-party or application
modules so even a commit that fails to import/boot before reaching FastAPI `lifespan`
is detected and automatically rolled back on the next start.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _git_output(cwd: Path, *args: str) -> tuple[int, str, str]:
    try:
        res = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except Exception as exc:
        return 1, "", str(exc)


def _load_bad_commits(bad_path: Path) -> list[str]:
    data = _read_json(bad_path)
    if data and isinstance(data.get("commits"), list):
        return [str(c).strip() for c in data["commits"] if str(c).strip()]
    return []


def _record_bad_commit(bad_path: Path, commit: str) -> None:
    clean = (commit or "").strip()
    if not clean:
        return
    commits = _load_bad_commits(bad_path)
    if clean not in commits:
        commits.append(clean)
    try:
        _atomic_write_json(bad_path, {"commits": commits[-20:]})
    except OSError:
        pass


def check_and_mark_boot(server_dir: Path) -> dict[str, Any]:
    """
    1. If `boot_sentinel.json` is still present from a previous startup that never
       reached its first healthy `/health` response, and it belongs to an auto-update
       transition (previous_commit != commit) whose commit is not already in
       `bad_commits.json`, roll back automatically via `git reset --hard <previous_commit>`.
       Only clear `pending_restart.json` / `boot_sentinel.json` and record `bad_commits.json`
       if the git reset actually succeeded.
    2. Write a fresh `boot_sentinel.json` marker before the rest of `main.py` loads.
    """
    sdir = Path(server_dir)
    sentinel_path = sdir / "boot_sentinel.json"
    pending_path = sdir / "pending_restart.json"
    bad_path = sdir / "bad_commits.json"

    rc_top, top_out, _ = _git_output(sdir, "rev-parse", "--show-toplevel")
    repo_root = Path(top_out) if rc_top == 0 and top_out else None
    rc_head, head_commit, _ = _git_output(repo_root, "rev-parse", "HEAD") if repo_root else (1, "", "")

    existing_sentinel = _read_json(sentinel_path)
    pending = _read_json(pending_path)
    result: dict[str, Any] = {"rolled_back": False, "status": "booting", "commit": head_commit}

    if existing_sentinel is not None and repo_root is not None:
        sent_commit = str(existing_sentinel.get("commit", "")).strip()
        prev_commit = str(existing_sentinel.get("previous_commit", "")).strip()
        if not prev_commit and pending and pending.get("restart_triggered"):
            prev_commit = str(pending.get("old_commit", "")).strip()
        bad_commits = set(_load_bad_commits(bad_path))

        if (
            sent_commit
            and prev_commit
            and prev_commit != sent_commit
            and (not head_commit or head_commit == sent_commit)
            and sent_commit not in bad_commits
        ):
            rc_rb, _, rb_err = _git_output(repo_root, "reset", "--hard", prev_commit)
            if rc_rb == 0:
                _record_bad_commit(bad_path, sent_commit)
                for p in (pending_path, sentinel_path):
                    try:
                        if p.exists():
                            p.unlink()
                    except OSError:
                        pass
                head_commit = prev_commit
                result = {
                    "rolled_back": True,
                    "status": "rolled_back_boot_crash",
                    "failed_commit": sent_commit,
                    "restored_commit": prev_commit,
                }
                print(
                    f"[CUSTROLL BOOT-SENTINEL] Previous boot crashed before healthy /health response; "
                    f"automatically rolled back {sent_commit[:12]} -> {prev_commit[:12]}.",
                    flush=True,
                )
            else:
                result = {
                    "rolled_back": False,
                    "status": "rollback_failed",
                    "failed_commit": sent_commit,
                    "error": rb_err,
                }
                print(
                    f"[CUSTROLL BOOT-SENTINEL] Failed to roll back {sent_commit[:12]} -> {prev_commit[:12]}: {rb_err}",
                    flush=True,
                )
                return result

    # Write fresh boot sentinel before importing/starting the rest of the server
    previous_for_marker = ""
    if pending and pending.get("restart_triggered"):
        cand_old = str(pending.get("old_commit", "")).strip()
        cand_new = str(pending.get("new_commit", "")).strip()
        if cand_old and cand_old != head_commit and (not cand_new or cand_new == head_commit):
            previous_for_marker = cand_old

    try:
        _atomic_write_json(
            sentinel_path,
            {
                "commit": head_commit,
                "previous_commit": previous_for_marker,
                "pid": os.getpid(),
                "started_at": int(time.time()),
            },
        )
    except OSError:
        pass
    return result


def clear_boot_sentinel(server_dir: Path) -> bool:
    """Clear boot_sentinel.json once the server has served a healthy /health response."""
    sentinel_path = Path(server_dir) / "boot_sentinel.json"
    if not sentinel_path.exists():
        return False
    try:
        sentinel_path.unlink()
        return True
    except OSError:
        return False
