"""
Temporary two-way file relay cache:
- Upload (agent -> phone): stores uploaded files briefly until the paired Android
  device downloads them, then deletes them immediately.
- Pull (phone -> agent): reserves a one-time transfer slot for the paired Android
  device to push into, then returns the bytes to the agent and deletes immediately.
"""
from __future__ import annotations

import os
import re
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

CACHE_DIR = Path(tempfile.gettempdir()) / "custroll_cache"
CACHE_TTL_SECONDS = 300  # Auto-expire after 5 minutes even if never fetched


@dataclass
class CachedFile:
    file_id: str
    owner_code: str
    filename: str
    mime_type: str
    path: Path
    size_bytes: int
    created_at: float


@dataclass
class PullReservation:
    transfer_id: str
    owner_code: str
    created_at: float


class FileRelayCache:
    def __init__(self) -> None:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        self._files: dict[str, CachedFile] = {}
        self._pull_reservations: dict[str, PullReservation] = {}

    def _safe_filename(self, name: str) -> str:
        base = Path(name).name or "file.bin"
        cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
        return cleaned[:120] or "file.bin"

    def cleanup_expired(self) -> None:
        now = time.time()
        expired = [fid for fid, item in self._files.items() if now - item.created_at > CACHE_TTL_SECONDS]
        for fid in expired:
            self.delete(fid)
        expired_pulls = [tid for tid, r in self._pull_reservations.items() if now - r.created_at > CACHE_TTL_SECONDS]
        for tid in expired_pulls:
            self._pull_reservations.pop(tid, None)

    def put(self, owner_code: str, filename: str, content: bytes, mime_type: str = "application/octet-stream") -> CachedFile:
        self.cleanup_expired()
        file_id = uuid.uuid4().hex
        safe_name = self._safe_filename(filename)
        path = CACHE_DIR / f"{file_id}_{safe_name}"
        path.write_bytes(content)
        item = CachedFile(
            file_id=file_id,
            owner_code=owner_code,
            filename=safe_name,
            mime_type=mime_type or "application/octet-stream",
            path=path,
            size_bytes=len(content),
            created_at=time.time(),
        )
        self._files[file_id] = item
        return item

    def pop_for_owner(self, file_id: str, owner_code: str) -> tuple[CachedFile, bytes] | None:
        self.cleanup_expired()
        item = self._files.get(file_id)
        if item is None or item.owner_code != owner_code:
            return None
        try:
            data = item.path.read_bytes() if item.path.exists() else b""
        finally:
            self.delete(file_id)
        return item, data

    def reserve_pull(self, owner_code: str) -> str:
        self.cleanup_expired()
        transfer_id = uuid.uuid4().hex
        self._pull_reservations[transfer_id] = PullReservation(
            transfer_id=transfer_id,
            owner_code=owner_code,
            created_at=time.time(),
        )
        return transfer_id

    def complete_pull(
        self,
        transfer_id: str,
        owner_code: str,
        filename: str,
        content: bytes,
        mime_type: str = "application/octet-stream",
    ) -> CachedFile | None:
        self.cleanup_expired()
        res = self._pull_reservations.get(transfer_id)
        if res is None or res.owner_code != owner_code:
            return None
        self._pull_reservations.pop(transfer_id, None)
        safe_name = self._safe_filename(filename)
        path = CACHE_DIR / f"pull_{transfer_id}_{safe_name}"
        path.write_bytes(content)
        item = CachedFile(
            file_id=transfer_id,
            owner_code=owner_code,
            filename=safe_name,
            mime_type=mime_type or "application/octet-stream",
            path=path,
            size_bytes=len(content),
            created_at=time.time(),
        )
        self._files[transfer_id] = item
        return item

    def delete(self, file_id: str) -> None:
        self._pull_reservations.pop(file_id, None)
        item = self._files.pop(file_id, None)
        if item is not None:
            try:
                if item.path.exists():
                    os.remove(item.path)
            except OSError:
                pass


file_cache = FileRelayCache()
