"""
Append-only audit trail for Custroll control requests and lifecycle events.
- Keyed to `device_id` so rotating a device's 8-character agent code never orphans history
  (also stores `owner_hash` for backward compatibility / legacy fallback).
- Size-capped log rotation keeping the last N rotated files (`audit.jsonl.1`..`audit.jsonl.N`),
  all created with `0600` permissions.
- Non-blocking writes from async paths via a dedicated single-thread background writer queue
  (with `flush()` and `read_recent_async()` so reads are consistent without blocking the event loop).
"""
from __future__ import annotations

import asyncio
import atexit
import datetime
import hashlib
import json
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any

AUDIT_FILE = Path(__file__).parent / "audit.jsonl"
DEFAULT_MAX_BYTES = max(1024, int(os.getenv("CUSTROLL_AUDIT_MAX_BYTES", str(5 * 1024 * 1024))))
DEFAULT_BACKUP_COUNT = max(1, int(os.getenv("CUSTROLL_AUDIT_BACKUP_COUNT", "5")))


def _hash_owner(owner_code: str) -> str:
    return hashlib.sha256((owner_code or "").strip().upper().encode("utf-8")).hexdigest()[:24]


class AuditLog:
    def __init__(
        self,
        path: Path = AUDIT_FILE,
        max_bytes: int | None = None,
        backup_count: int | None = None,
    ) -> None:
        self.path = Path(path)
        self.max_bytes = DEFAULT_MAX_BYTES if max_bytes is None else max(256, int(max_bytes))
        self.backup_count = DEFAULT_BACKUP_COUNT if backup_count is None else max(1, int(backup_count))
        self._io_lock = threading.Lock()
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._worker = threading.Thread(
            target=self._writer_loop,
            name="custroll-audit-writer",
            daemon=True,
        )
        self._worker.start()

    def _backup_path(self, index: int) -> Path:
        return self.path.with_name(f"{self.path.name}.{index}")

    def _rotate_locked(self) -> None:
        """Rotate audit.jsonl -> audit.jsonl.1 -> ... -> audit.jsonl.N, keeping last N files."""
        oldest = self._backup_path(self.backup_count)
        if oldest.exists():
            try:
                oldest.unlink()
            except OSError:
                pass
        for idx in range(self.backup_count - 1, 0, -1):
            src = self._backup_path(idx)
            dst = self._backup_path(idx + 1)
            if src.exists():
                try:
                    os.replace(src, dst)
                except OSError:
                    pass
        if self.path.exists():
            try:
                os.replace(self.path, self._backup_path(1))
            except OSError:
                pass

    def _write_line_locked(self, line: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line_size = len(line.encode("utf-8"))
        if self.path.exists():
            try:
                if self.path.stat().st_size + line_size > self.max_bytes:
                    self._rotate_locked()
            except OSError:
                pass
        is_new = not self.path.exists()
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
        if is_new:
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def _writer_loop(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                with self._io_lock:
                    self._write_line_locked(item)
            except Exception:
                pass
            finally:
                self._queue.task_done()

    def is_alive(self) -> bool:
        """Return True if the background audit writer thread is alive."""
        return bool(self._worker and self._worker.is_alive())

    def flush(self, timeout: float = 5.0) -> None:
        """Wait until all enqueued audit entries have been written to disk."""
        deadline = time.monotonic() + max(0.1, float(timeout))
        while self._queue.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.005)

    def shutdown(self, timeout: float = 5.0) -> None:
        """Flush all queued audit entries cleanly during process shutdown or re-exec."""
        self.flush(timeout=timeout)

    def append(
        self,
        owner_code: str,
        device_id: str,
        client_ip: str,
        endpoint: str,
        two_factor_decision: str,
        agent_name: str = "",
        status_code: int = 200,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Non-blocking enqueue of an audit entry (written on a dedicated background thread)."""
        now = time.time()
        entry: dict[str, Any] = {
            "timestamp": int(now),
            "time_iso": datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "owner_hash": _hash_owner(owner_code),
            "device_id": (device_id or "").strip() or "unknown",
            "client_ip": (client_ip or "").strip() or "unknown",
            "agent_name": (agent_name or "").strip() or "Unidentified Agent",
            "endpoint": (endpoint or "").strip() or "unknown",
            "two_factor_decision": (two_factor_decision or "").strip() or "unknown",
            "status_code": int(status_code),
        }
        if details:
            entry["details"] = details
        line = json.dumps(entry, separators=(",", ":")) + "\n"
        self._queue.put(line)
        return entry

    def _iter_files_newest_first(self) -> list[Path]:
        files: list[Path] = []
        if self.path.exists():
            files.append(self.path)
        for idx in range(1, self.backup_count + 1):
            bp = self._backup_path(idx)
            if bp.exists():
                files.append(bp)
        return files

    def read_recent(
        self,
        owner_code: str = "",
        limit: int = 50,
        device_id: str = "",
    ) -> list[dict[str, Any]]:
        """
        Read the last `limit` matching entries (newest first) across active and rotated files.
        When `device_id` is supplied, entries are matched by `device_id` so agent code rotation
        never orphans audit history. Falls back to `owner_hash` when `device_id` is empty.
        """
        self.flush()
        cap = max(1, min(200, int(limit)))
        target_dev = (device_id or "").strip()
        target_hash = _hash_owner(owner_code) if owner_code else ""
        results: list[dict[str, Any]] = []
        with self._io_lock:
            for fpath in self._iter_files_newest_first():
                if len(results) >= cap:
                    break
                try:
                    lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for raw_line in reversed(lines):
                    if len(results) >= cap:
                        break
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    matched = (
                        (rec.get("device_id") == target_dev)
                        if target_dev
                        else (bool(target_hash) and rec.get("owner_hash") == target_hash)
                    )
                    if matched:
                        out: dict[str, Any] = {
                            "timestamp": rec.get("timestamp", 0),
                            "time_iso": rec.get("time_iso", ""),
                            "device_id": rec.get("device_id", ""),
                            "client_ip": rec.get("client_ip", ""),
                            "agent_name": rec.get("agent_name", ""),
                            "endpoint": rec.get("endpoint", ""),
                            "two_factor_decision": rec.get("two_factor_decision", ""),
                            "status_code": rec.get("status_code", 0),
                        }
                        if "details" in rec:
                            out["details"] = rec["details"]
                        results.append(out)
        return results

    async def read_recent_async(
        self,
        owner_code: str = "",
        limit: int = 50,
        device_id: str = "",
    ) -> list[dict[str, Any]]:
        """Async wrapper so reading rotated audit files never blocks the asyncio event loop."""
        return await asyncio.to_thread(self.read_recent, owner_code, limit, device_id)


audit_log = AuditLog()
atexit.register(audit_log.flush)
