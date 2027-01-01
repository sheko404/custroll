"""
Append-only audit trail for Custroll control requests.
Records every agent control request (time, device, client IP, agent name, endpoint,
2FA decision) into an append-only JSONL file (`audit.jsonl`, 0600 permissions),
strictly isolated per owner_code hash.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

AUDIT_FILE = Path(__file__).parent / "audit.jsonl"


def _hash_owner(owner_code: str) -> str:
    return hashlib.sha256((owner_code or "").strip().upper().encode("utf-8")).hexdigest()[:24]


class AuditLog:
    def __init__(self, path: Path = AUDIT_FILE) -> None:
        self.path = path
        self._lock = threading.Lock()

    def append(
        self,
        owner_code: str,
        device_id: str,
        client_ip: str,
        endpoint: str,
        two_factor_decision: str,
        agent_name: str = "",
        status_code: int = 200,
    ) -> dict[str, Any]:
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
        line = json.dumps(entry, separators=(",", ":")) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            is_new = not self.path.exists()
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
            if is_new:
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
        return entry

    def read_recent(self, owner_code: str, limit: int = 50) -> list[dict[str, Any]]:
        cap = max(1, min(200, int(limit)))
        target_hash = _hash_owner(owner_code)
        if not self.path.exists():
            return []
        matches: deque[dict[str, Any]] = deque(maxlen=cap)
        with self._lock:
            try:
                with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                    for raw_line in fh:
                        line = raw_line.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except Exception:
                            continue
                        if isinstance(rec, dict) and rec.get("owner_hash") == target_hash:
                            matches.append(
                                {
                                    "timestamp": rec.get("timestamp", 0),
                                    "time_iso": rec.get("time_iso", ""),
                                    "device_id": rec.get("device_id", ""),
                                    "client_ip": rec.get("client_ip", ""),
                                    "agent_name": rec.get("agent_name", ""),
                                    "endpoint": rec.get("endpoint", ""),
                                    "two_factor_decision": rec.get("two_factor_decision", ""),
                                    "status_code": rec.get("status_code", 0),
                                }
                            )
            except OSError:
                return []
        return list(reversed(matches))


audit_log = AuditLog()
