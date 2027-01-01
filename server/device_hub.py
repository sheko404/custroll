"""
DeviceHub: manages persistent WebSocket connections from Android clients,
strictly isolated by 8-character owner_code, with JSON-RPC command correlation.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from fastapi import WebSocket

from two_factor import attach_grant_if_timed, two_factor_manager


def _infer_platform(device_id: str, android_version: str, explicit: str = "") -> str:
    val = (explicit or "").strip().lower()
    if val in ("windows", "android"):
        return val
    if (android_version or "").strip().lower().startswith("windows") or (device_id or "").strip().lower().startswith("win-"):
        return "windows"
    return "android"


@dataclass
class DeviceSession:
    owner_code: str
    device_id: str
    device_name: str
    websocket: WebSocket
    android_version: str = "unknown"
    platform: str = "android"
    two_factor_enabled: bool = False
    screen_width: int = 0
    screen_height: int = 0
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    pending: dict[str, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)
    active_commands: int = 0
    idle_notify_task: asyncio.Task[None] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "device_name": self.device_name,
            "android_version": self.android_version,
            "platform": self.platform,
            "two_factor_enabled": self.two_factor_enabled,
            "screen_width": self.screen_width,
            "screen_height": self.screen_height,
            "connected_at": self.connected_at,
            "last_seen": self.last_seen,
            "online": True,
        }


class DeviceHub:
    def __init__(self) -> None:
        # Keyed by (owner_code, device_id) so different codes can never collide or leak
        self._devices: dict[tuple[str, str], DeviceSession] = {}
        self._lock = asyncio.Lock()

    async def register(
        self,
        owner_code: str,
        device_id: str,
        device_name: str,
        websocket: WebSocket,
        android_version: str = "unknown",
        screen_width: int = 0,
        screen_height: int = 0,
    ) -> DeviceSession:
        key = (owner_code, device_id)
        async with self._lock:
            old = self._devices.get(key)
            if old is not None:
                for fut in old.pending.values():
                    if not fut.done():
                        fut.set_exception(ConnectionError("Device reconnected"))
                try:
                    await old.websocket.close(code=1000, reason="Replaced by new connection")
                except Exception:
                    pass

            session = DeviceSession(
                owner_code=owner_code,
                device_id=device_id,
                device_name=device_name or device_id,
                websocket=websocket,
                android_version=android_version,
                platform=_infer_platform(device_id, android_version),
                two_factor_enabled=two_factor_manager.is_enabled(owner_code, device_id),
                screen_width=screen_width,
                screen_height=screen_height,
            )
            self._devices[key] = session
            return session

    async def unregister(self, owner_code: str, device_id: str, websocket: WebSocket) -> None:
        key = (owner_code, device_id)
        async with self._lock:
            session = self._devices.get(key)
            if session is not None and session.websocket is websocket:
                for fut in session.pending.values():
                    if not fut.done():
                        fut.set_exception(ConnectionError("Device disconnected"))
                del self._devices[key]
                two_factor_manager.cancel_for_device(owner_code, device_id)

    def set_device_two_factor(self, owner_code: str, enabled: bool, device_id: str | None = None) -> None:
        for (owner, did), sess in self._devices.items():
            if owner == owner_code and (not device_id or did == device_id):
                sess.two_factor_enabled = bool(enabled)

    def total_connected(self) -> int:
        return len(self._devices)

    async def ping_health(self, timeout: float = 1.0) -> bool:
        """Verify the DeviceHub asyncio lock and registry are responsive."""
        try:
            async with asyncio.timeout(timeout):
                async with self._lock:
                    _ = len(self._devices)
            return True
        except Exception:
            return False

    def in_flight_count(self) -> int:
        """Return total number of currently in-flight commands across all connected devices."""
        return sum(max(sess.active_commands, len(sess.pending)) for sess in self._devices.values())

    async def wait_for_drain(self, timeout: float = 60.0, poll_interval: float = 0.05) -> bool:
        """Wait until all in-flight device commands finish before restarting. Returns True if drained."""
        deadline = time.monotonic() + max(0.1, float(timeout))
        while self.in_flight_count() > 0:
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(max(0.01, float(poll_interval)))
        return True

    async def broadcast_update_notice(
        self,
        get_notice_fn: Any,
        mark_delivered_fn: Any,
    ) -> int:
        """Push a post-restart `server_updated` notice to any already-connected devices."""
        async with self._lock:
            sessions = list(self._devices.values())
        delivered = 0
        for sess in sessions:
            notice = get_notice_fn(sess.device_id)
            if notice is None:
                continue
            try:
                await sess.websocket.send_json(notice)
                mark_delivered_fn(sess.device_id)
                delivered += 1
            except Exception:
                pass
        return delivered

    async def notify_all_restarting(
        self,
        reason: str = "server_update",
        version: str = "",
        reconnect_delay_ms: int = 1500,
    ) -> int:
        """Notify all connected Android/Windows clients of an imminent server restart and close with 1012."""
        async with self._lock:
            sessions = list(self._devices.values())

        notified = 0
        payload = {
            "type": "server_restarting",
            "reason": reason,
            "version": version,
            "reconnect_delay_ms": max(500, int(reconnect_delay_ms)),
        }
        for sess in sessions:
            for fut in list(sess.pending.values()):
                if not fut.done():
                    fut.set_exception(ConnectionError("Server is restarting to apply an update"))
            sess.pending.clear()
            try:
                await sess.websocket.send_json(payload)
                notified += 1
            except Exception:
                pass
            try:
                await sess.websocket.close(code=1012, reason="Server restarting for update")
            except Exception:
                pass
        return notified

    def list_devices(self, owner_code: str) -> list[dict[str, Any]]:
        return [
            d.to_dict()
            for (owner, _), d in self._devices.items()
            if owner == owner_code
        ]

    def resolve_device(self, owner_code: str, device_id: str | None = None) -> DeviceSession:
        if device_id:
            session = self._devices.get((owner_code, device_id))
            if session is None:
                # Check if that device_id belongs to another owner -> explicit PermissionError
                if any(did == device_id and owner != owner_code for (owner, did) in self._devices):
                    raise PermissionError(f"Access denied to device '{device_id}'.")
                raise LookupError(f"Device '{device_id}' is not connected under your code.")
            return session

        owned = [d for (owner, _), d in self._devices.items() if owner == owner_code]
        if not owned:
            raise LookupError("No Android device is currently connected under your code.")
        return max(owned, key=lambda d: d.last_seen)

    def handle_incoming(self, session: DeviceSession, payload: dict[str, Any]) -> None:
        session.last_seen = time.time()
        msg_type = payload.get("type")
        if msg_type == "hello":
            session.device_name = payload.get("device_name", session.device_name)
            session.android_version = str(payload.get("android_version", session.android_version))
            session.platform = _infer_platform(
                session.device_id,
                session.android_version,
                str(payload.get("platform", "")),
            )
            session.screen_width = int(payload.get("screen_width", session.screen_width))
            session.screen_height = int(payload.get("screen_height", session.screen_height))
            # 2FA state is strictly controlled via device-credential REST (POST /api/2fa/settings),
            # never mutable over WebSocket hello or set_2fa frames.
            return
        if msg_type == "two_factor_response":
            two_factor_manager.resolve_challenge(
                owner_code=session.owner_code,
                challenge_id=str(payload.get("challenge_id", "")),
                decision=str(payload.get("decision", "")),
                duration_value=payload.get("duration_value"),
                duration_unit=str(payload.get("duration_unit", "")),
            )
            return
        if msg_type == "pong":
            return
        req_id = payload.get("id")
        if req_id and req_id in session.pending:
            fut = session.pending.pop(req_id)
            if not fut.done():
                fut.set_result(payload)

    async def _send_control_state(
        self,
        session: DeviceSession,
        active: bool,
        command: str = "",
        agent_name: str = "",
    ) -> None:
        try:
            await session.websocket.send_json({
                "type": "agent_control_state",
                "active": active,
                "command": command,
                "agent_name": agent_name,
                "timestamp": int(time.time()),
            })
        except Exception:
            pass

    def _schedule_idle_control_clear(self, session: DeviceSession, delay_sec: float = 4.0) -> None:
        if session.idle_notify_task is not None and not session.idle_notify_task.done():
            session.idle_notify_task.cancel()

        async def _clear_later() -> None:
            try:
                await asyncio.sleep(delay_sec)
                if session.active_commands == 0:
                    await self._send_control_state(session, active=False)
            except asyncio.CancelledError:
                pass

        session.idle_notify_task = asyncio.create_task(_clear_later())

    async def send_command(
        self,
        owner_code: str,
        command: str,
        params: dict[str, Any] | None = None,
        device_id: str | None = None,
        timeout: float = 20.0,
        agent_name: str = "",
    ) -> dict[str, Any]:
        session = self.resolve_device(owner_code=owner_code, device_id=device_id)
        req_id = uuid.uuid4().hex
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        session.pending[req_id] = fut

        if session.idle_notify_task is not None and not session.idle_notify_task.done():
            session.idle_notify_task.cancel()
        session.active_commands += 1
        await self._send_control_state(session, active=True, command=command, agent_name=agent_name)

        message = {
            "id": req_id,
            "type": "command",
            "command": command,
            "params": params or {},
        }
        try:
            await session.websocket.send_json(message)
            result = await asyncio.wait_for(fut, timeout=timeout)
            return attach_grant_if_timed(result)
        except asyncio.TimeoutError:
            session.pending.pop(req_id, None)
            raise TimeoutError(f"Command '{command}' timed out after {timeout}s")
        except Exception:
            session.pending.pop(req_id, None)
            raise
        finally:
            session.active_commands = max(0, session.active_commands - 1)
            if session.active_commands == 0:
                self._schedule_idle_control_clear(session)


hub = DeviceHub()
