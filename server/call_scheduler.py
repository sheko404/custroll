"""
CallScheduler: manages immediate and scheduled agent incoming calls,
strictly isolated per 8-character owner_code, with auto-deleting audio staging.
"""
from __future__ import annotations

import asyncio
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from device_hub import hub
from file_cache import CACHE_DIR, file_cache

MAX_SCHEDULE_DELAY_S = 7 * 24 * 3600  # 7 days
MAX_HISTORY_PER_OWNER = 50


def parse_schedule_delay(delay_seconds: float = 0.0, at: str = "") -> tuple[float, float]:
    """Return (delay_s, fire_at_epoch). Raises ValueError on invalid/past/too-far times."""
    now = time.time()
    at_clean = (at or "").strip()
    if at_clean:
        fire_at: float
        try:
            fire_at = float(at_clean)
        except ValueError:
            try:
                iso = at_clean.replace("Z", "+00:00")
                dt = datetime.fromisoformat(iso)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                fire_at = dt.timestamp()
            except ValueError as exc:
                raise ValueError(f"Invalid 'at' timestamp '{at_clean}': use ISO-8601 or Unix epoch seconds.") from exc
        delay = fire_at - now
        if delay < -5.0:
            raise ValueError("Scheduled time 'at' is in the past.")
        if delay > MAX_SCHEDULE_DELAY_S:
            raise ValueError(f"Scheduled time exceeds maximum of {MAX_SCHEDULE_DELAY_S} seconds (7 days).")
        delay = max(0.0, delay)
        return delay, now + delay

    if delay_seconds < 0:
        raise ValueError("'delay_seconds' must be >= 0.")
    if delay_seconds > MAX_SCHEDULE_DELAY_S:
        raise ValueError(f"'delay_seconds' exceeds maximum of {MAX_SCHEDULE_DELAY_S} seconds (7 days).")
    return float(delay_seconds), now + float(delay_seconds)


@dataclass
class CallEntry:
    call_id: str
    owner_code: str
    device_id: str | None
    caller_name: str
    playback_mode: str
    status: str  # scheduled | ringing | completed | declined | missed | hung_up | cancelled | error
    created_at: float = field(default_factory=time.time)
    fire_at: float = field(default_factory=time.time)
    staged_audio_path: Path | None = None
    audio_mime_type: str = "audio/mpeg"
    result: dict[str, Any] | None = None
    task: asyncio.Task[Any] | None = None

    def cleanup_audio(self) -> None:
        if self.staged_audio_path is not None:
            try:
                if self.staged_audio_path.exists():
                    os.remove(self.staged_audio_path)
            except OSError:
                pass
            self.staged_audio_path = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "call_id": self.call_id,
            "device_id": self.device_id,
            "caller_name": self.caller_name,
            "playback_mode": self.playback_mode,
            "status": self.status,
            "created_at": self.created_at,
            "fire_at": self.fire_at,
        }
        if self.result is not None:
            out["result"] = self.result
        return out


class CallScheduler:
    def __init__(self) -> None:
        self._calls: dict[str, CallEntry] = {}

    def _trim_owner_history(self, owner_code: str) -> None:
        done = [
            e for e in self._calls.values()
            if e.owner_code == owner_code and e.status not in ("scheduled", "ringing")
        ]
        if len(done) > MAX_HISTORY_PER_OWNER:
            done.sort(key=lambda x: x.created_at)
            for old in done[:-MAX_HISTORY_PER_OWNER]:
                old.cleanup_audio()
                self._calls.pop(old.call_id, None)

    def list_for_owner(self, owner_code: str) -> list[dict[str, Any]]:
        items = [e for e in self._calls.values() if e.owner_code == owner_code]
        items.sort(key=lambda x: x.created_at, reverse=True)
        return [e.to_dict() for e in items]

    def get_owner_of(self, call_id: str) -> str | None:
        entry = self._calls.get(call_id)
        return entry.owner_code if entry else None

    def record_immediate(
        self,
        call_id: str,
        owner_code: str,
        device_id: str | None,
        caller_name: str,
        playback_mode: str,
        status: str,
        result: dict[str, Any] | None = None,
    ) -> CallEntry:
        entry = CallEntry(
            call_id=call_id,
            owner_code=owner_code,
            device_id=device_id,
            caller_name=caller_name,
            playback_mode=playback_mode,
            status=status,
            result=result,
        )
        self._calls[call_id] = entry
        self._trim_owner_history(owner_code)
        return entry

    def schedule_call(
        self,
        *,
        owner_code: str,
        device_id: str | None,
        public_base_url: str,
        caller_name: str,
        message: str,
        audio_bytes: bytes | None,
        audio_filename: str,
        audio_mime_type: str,
        audio_url: str,
        language: str,
        speech_rate: float,
        ring_timeout_s: int,
        auto_hang_up: bool,
        delay_seconds: float,
        fire_at: float,
    ) -> CallEntry:
        call_id = uuid.uuid4().hex[:12]
        staged_path: Path | None = None
        if audio_bytes:
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            staged_path = CACHE_DIR / f"sched_call_{call_id}.audio"
            staged_path.write_bytes(audio_bytes)

        playback_mode = "audio" if (audio_bytes or audio_url) else "tts"
        entry = CallEntry(
            call_id=call_id,
            owner_code=owner_code,
            device_id=device_id,
            caller_name=caller_name,
            playback_mode=playback_mode,
            status="scheduled",
            fire_at=fire_at,
            staged_audio_path=staged_path,
            audio_mime_type=audio_mime_type or "audio/mpeg",
        )
        self._calls[call_id] = entry

        async def _runner() -> None:
            cached_id: str | None = None
            try:
                if delay_seconds > 0:
                    await asyncio.sleep(delay_seconds)
                if entry.status == "cancelled":
                    return
                entry.status = "ringing"
                cmd_params: dict[str, Any] = {
                    "call_id": call_id,
                    "caller_name": caller_name,
                    "message": message,
                    "language": language,
                    "speech_rate": speech_rate,
                    "ring_timeout_s": ring_timeout_s,
                    "wait_for_answer": True,
                    "auto_hang_up": auto_hang_up,
                }
                if entry.staged_audio_path and entry.staged_audio_path.exists():
                    raw_audio = entry.staged_audio_path.read_bytes()
                    cached = file_cache.put(
                        owner_code=owner_code,
                        filename=audio_filename or f"call_{call_id}.mp3",
                        content=raw_audio,
                        mime_type=entry.audio_mime_type,
                    )
                    cached_id = cached.file_id
                    cmd_params["audio_fetch_url"] = f"{public_base_url}/api/files/fetch/{cached.file_id}?code={owner_code}"
                elif audio_url:
                    cmd_params["audio_url"] = audio_url

                res = await hub.send_command(
                    owner_code=owner_code,
                    command="incoming_call",
                    params=cmd_params,
                    device_id=device_id,
                    timeout=float(ring_timeout_s) + 130.0,
                )
                entry.result = res
                if isinstance(res, dict) and res.get("ok"):
                    entry.status = str(res.get("data", {}).get("status", "completed"))
                else:
                    entry.status = "error"
            except asyncio.CancelledError:
                entry.status = "cancelled"
            except Exception as exc:
                entry.status = "error"
                entry.result = {"ok": False, "error": {"code": "device_error", "message": str(exc)}}
            finally:
                if cached_id:
                    file_cache.delete(cached_id)
                entry.cleanup_audio()
                self._trim_owner_history(owner_code)

        entry.task = asyncio.create_task(_runner())
        return entry

    def cancel_scheduled(self, owner_code: str, call_id: str) -> tuple[bool, bool]:
        """
        Returns (found_for_owner, cancelled_scheduled_task).
        Raises PermissionError if call_id belongs to a different owner_code.
        """
        entry = self._calls.get(call_id)
        if entry is None:
            return False, False
        if entry.owner_code != owner_code:
            raise PermissionError(f"Access denied to call '{call_id}'.")
        was_scheduled = entry.status == "scheduled"
        if entry.task is not None and not entry.task.done():
            entry.task.cancel()
        entry.status = "cancelled"
        entry.cleanup_audio()
        return True, was_scheduled


call_scheduler = CallScheduler()
