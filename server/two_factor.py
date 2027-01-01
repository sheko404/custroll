"""
Two-Factor Authentication (2FA) manager for Custroll.
- Per-device & per-code 2FA toggle synced exclusively via device credentials
- Immediate push notification over the persistent WebSocket (/ws/device)
- Cached, fast GeoIP lookup (with instant private/loopback detection)
- Request-scoped challenges keyed by (owner_code, device_id, method, path, nonce):
  one `allow_once` approval releases EXACTLY ONE request (no IP-level dedupe decoy bypass)
- Dedicated `agent_name` field (from X-Custroll-Agent-Name) alongside `user_agent`
- 4 approval modes:
    * allow_once   — approve this exact single request once
    * allow_always — trust this client IP for a bounded expiry (default 30 days)
    * allow_for    — trust this client IP for a user-chosen duration (minutes/hours/days/weeks)
    * deny         — reject immediately (HTTP 403)
- Single-rule revocation (`revoke_rule`) as well as clear-all (`clear_rules`)
- Atomic JSON persistence (two_factor.json)
"""
from __future__ import annotations

import asyncio
import contextvars
import datetime
import ipaddress
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

TWO_FACTOR_FILE = Path(__file__).parent / "two_factor.json"
DEFAULT_TIMEOUT_SEC = float(os.getenv("TWO_FACTOR_TIMEOUT_SEC", "60"))
MAX_DURATION_SECONDS = 365 * 86400  # 1 year cap
DEFAULT_ALLOW_ALWAYS_TTL_SECONDS = min(
    MAX_DURATION_SECONDS,
    max(60, int(os.getenv("TWO_FACTOR_ALLOW_ALWAYS_TTL_SECONDS", str(30 * 86400)))),
)

# Per-async-request active timed 2FA grant (populated when client is allowed for a certain time)
current_two_factor_grant: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "current_two_factor_grant", default=None
)


def format_remaining_time(seconds: float) -> str:
    rem = max(0, int(round(seconds)))
    days, rem = divmod(rem, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if mins:
        parts.append(f"{mins}m")
    if secs or not parts:
        parts.append(f"{secs}s")
    return " ".join(parts)


def build_timed_grant(expires_at: float) -> dict[str, Any]:
    now = time.time()
    rem_sec = max(0, int(expires_at - now))
    rem_human = format_remaining_time(rem_sec)
    iso_utc = datetime.datetime.fromtimestamp(expires_at, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "mode": "timed",
        "remaining_seconds": rem_sec,
        "remaining_human": rem_human,
        "expires_at": int(expires_at),
        "expires_at_iso": iso_utc,
        "notice": f"Temporary 2FA access: {rem_human} left before disconnect.",
    }


def attach_grant_if_timed(payload: dict[str, Any]) -> dict[str, Any]:
    grant = current_two_factor_grant.get()
    if grant and isinstance(payload, dict) and "two_factor_access" not in payload:
        payload["two_factor_access"] = dict(grant)
    return payload


UNIT_MULTIPLIERS: dict[str, int] = {
    "s": 1,
    "sec": 1,
    "secs": 1,
    "second": 1,
    "seconds": 1,
    "m": 60,
    "min": 60,
    "mins": 60,
    "minute": 60,
    "minutes": 60,
    "h": 3600,
    "hr": 3600,
    "hrs": 3600,
    "hour": 3600,
    "hours": 3600,
    "d": 86400,
    "day": 86400,
    "days": 86400,
    "w": 7 * 86400,
    "wk": 7 * 86400,
    "wks": 7 * 86400,
    "week": 7 * 86400,
    "weeks": 7 * 86400,
}


class TwoFactorError(PermissionError):
    """Raised when a login is rejected, timed out, or cannot be verified by 2FA."""

    def __init__(self, code: str, message: str, status_code: int = 403) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def compute_duration_seconds(value: Any, unit: str) -> int:
    if isinstance(value, bool):
        raise ValueError("Duration value must be a positive number.")
    try:
        num = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Duration value must be a positive integer.") from exc
    if num <= 0:
        raise ValueError("Duration value must be greater than 0.")
    key = (unit or "").strip().lower()
    if key not in UNIT_MULTIPLIERS:
        raise ValueError(f"Unsupported duration unit '{unit}'. Use minutes, hours, days, or weeks.")
    seconds = num * UNIT_MULTIPLIERS[key]
    if seconds > MAX_DURATION_SECONDS:
        raise ValueError("Duration cannot exceed 365 days.")
    return seconds


def clean_user_agent(ua: str) -> str:
    raw = (ua or "").strip()
    if not raw:
        return "Unknown Client"
    if len(raw) > 120:
        return raw[:117] + "..."
    return raw


def clean_agent_name(name: str) -> str:
    raw = "".join(ch for ch in (name or "").strip() if ch.isprintable())
    if not raw:
        return "Unidentified Agent"
    if len(raw) > 80:
        return raw[:77] + "..."
    return raw


def _split_method_path(endpoint: str, method: str = "", path: str = "") -> tuple[str, str]:
    m = (method or "").strip().upper()
    p = (path or "").strip()
    if m and p:
        return m, p
    ep = (endpoint or "").strip()
    parts = ep.split()
    if len(parts) >= 2 and parts[0].upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        return m or parts[0].upper(), p or parts[1]
    if len(parts) >= 3 and parts[0].upper() == "MCP":
        return m or parts[1].upper(), p or parts[2]
    return m or "REQUEST", p or (ep or "/")


@dataclass
class PendingChallenge:
    challenge_id: str
    owner_code: str
    device_id: str
    platform: str
    client_ip: str
    location: str
    user_agent: str
    endpoint: str
    created_at: float
    timeout_sec: float
    future: asyncio.Future[dict[str, Any]]
    agent_name: str = "Unidentified Agent"
    method: str = ""
    path: str = ""
    nonce: str = field(default_factory=lambda: uuid.uuid4().hex)
    request_key: tuple[str, str, str, str, str] = field(default=("", "", "", "", ""))

    def to_ws_payload(self) -> dict[str, Any]:
        return {
            "type": "two_factor_request",
            "challenge_id": self.challenge_id,
            "client_ip": self.client_ip,
            "location": self.location,
            "agent_name": self.agent_name,
            "user_agent": self.user_agent,
            "endpoint": self.endpoint,
            "method": self.method,
            "path": self.path,
            "nonce": self.nonce,
            "platform": self.platform,
            "timestamp": int(self.created_at),
            "timeout_sec": int(self.timeout_sec),
        }


class TwoFactorManager:
    def __init__(self, path: Path = TWO_FACTOR_FILE, allow_always_ttl_seconds: int | None = None) -> None:
        self.path = path
        self.allow_always_ttl_seconds = (
            DEFAULT_ALLOW_ALWAYS_TTL_SECONDS
            if allow_always_ttl_seconds is None
            else max(1, min(MAX_DURATION_SECONDS, int(allow_always_ttl_seconds)))
        )
        self._enabled_codes: dict[str, bool] = {}
        self._enabled_devices: dict[str, bool] = {}  # "{owner_code}::{device_id}" -> bool
        self._rules: dict[str, dict[str, dict[str, Any]]] = {}  # owner_code -> client_ip -> rule
        self._challenges: dict[str, PendingChallenge] = {}
        self._challenges_by_request_key: dict[tuple[str, str, str, str, str], PendingChallenge] = {}
        self._geo_cache: dict[str, tuple[float, str]] = {}
        self._load()

    def _dev_key(self, owner_code: str, device_id: str) -> str:
        return f"{owner_code}::{device_id}"

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._enabled_codes = {
                    str(k): bool(v) for k, v in data.get("enabled_codes", {}).items()
                }
                self._enabled_devices = {
                    str(k): bool(v) for k, v in data.get("enabled_devices", {}).items()
                }
                rules = data.get("rules", {})
                if isinstance(rules, dict):
                    now = time.time()
                    for code, ip_map in rules.items():
                        if not isinstance(ip_map, dict):
                            continue
                        cleaned_map: dict[str, dict[str, Any]] = {}
                        for ip, rule in ip_map.items():
                            if not isinstance(rule, dict):
                                continue
                            r = dict(rule)
                            r.setdefault("rule_id", uuid.uuid4().hex[:12])
                            r.setdefault("client_ip", str(ip))
                            # Enforce bounded expiry on any legacy allow_always rule without expires_at
                            if r.get("expires_at") is None:
                                created = float(r.get("created_at") or now)
                                r["expires_at"] = created + self.allow_always_ttl_seconds
                            cleaned_map[str(ip)] = r
                        self._rules[str(code)] = cleaned_map
        except Exception:
            self._enabled_codes = {}
            self._enabled_devices = {}
            self._rules = {}

    def _save(self) -> None:
        payload = {
            "enabled_codes": self._enabled_codes,
            "enabled_devices": self._enabled_devices,
            "rules": self._rules,
        }
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def _prune_expired_rules(self, owner_code: str) -> bool:
        now = time.time()
        ip_map = self._rules.get(owner_code)
        if not ip_map:
            return False
        expired = [
            ip
            for ip, rule in ip_map.items()
            if rule.get("expires_at") is not None and float(rule["expires_at"]) <= now
        ]
        if not expired:
            return False
        for ip in expired:
            ip_map.pop(ip, None)
        if not ip_map:
            self._rules.pop(owner_code, None)
        self._save()
        return True

    def set_enabled(self, owner_code: str, enabled: bool, device_id: str | None = None) -> None:
        flag = bool(enabled)
        if device_id:
            self._enabled_devices[self._dev_key(owner_code, device_id)] = flag
            prefix = f"{owner_code}::"
            device_flags = [
                v for k, v in self._enabled_devices.items() if k.startswith(prefix)
            ]
            self._enabled_codes[owner_code] = any(device_flags) if device_flags else flag
        else:
            self._enabled_codes[owner_code] = flag
        self._save()

    def is_enabled(self, owner_code: str, device_id: str | None = None) -> bool:
        if device_id:
            dk = self._dev_key(owner_code, device_id)
            if dk in self._enabled_devices:
                return bool(self._enabled_devices[dk])
        return bool(self._enabled_codes.get(owner_code, False))

    def is_known_device(self, owner_code: str, device_id: str | None) -> bool:
        if not device_id:
            return False
        return self._dev_key(owner_code, device_id) in self._enabled_devices

    def get_active_rule(self, owner_code: str, client_ip: str) -> dict[str, Any] | None:
        self._prune_expired_rules(owner_code)
        rule = self._rules.get(owner_code, {}).get(client_ip)
        if not rule:
            return None
        exp = rule.get("expires_at")
        if exp is not None and float(exp) <= time.time():
            self._prune_expired_rules(owner_code)
            return None
        if rule.get("mode") in ("always", "timed"):
            return rule
        return None

    def add_allow_always(
        self,
        owner_code: str,
        client_ip: str,
        location: str = "",
        agent_name: str = "",
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        ttl = self.allow_always_ttl_seconds if ttl_seconds is None else max(1, min(MAX_DURATION_SECONDS, int(ttl_seconds)))
        rule = {
            "rule_id": uuid.uuid4().hex[:12],
            "client_ip": client_ip,
            "mode": "always",
            "expires_at": now + ttl,
            "duration_seconds": ttl,
            "created_at": int(now),
            "location": location,
            "agent_name": clean_agent_name(agent_name) if agent_name else "",
        }
        self._rules.setdefault(owner_code, {})[client_ip] = rule
        self._save()
        return rule

    def add_allow_for(
        self,
        owner_code: str,
        client_ip: str,
        duration_seconds: int,
        duration_value: int | None = None,
        duration_unit: str = "",
        location: str = "",
        agent_name: str = "",
    ) -> dict[str, Any]:
        now = time.time()
        rule = {
            "rule_id": uuid.uuid4().hex[:12],
            "client_ip": client_ip,
            "mode": "timed",
            "expires_at": now + duration_seconds,
            "duration_seconds": duration_seconds,
            "duration_value": duration_value,
            "duration_unit": duration_unit,
            "created_at": int(now),
            "location": location,
            "agent_name": clean_agent_name(agent_name) if agent_name else "",
        }
        self._rules.setdefault(owner_code, {})[client_ip] = rule
        self._save()
        return rule

    def revoke_rule(self, owner_code: str, rule_key: str) -> bool:
        """Revoke a single approval rule by its rule_id or client_ip."""
        self._prune_expired_rules(owner_code)
        ip_map = self._rules.get(owner_code)
        if not ip_map:
            return False
        target = (rule_key or "").strip()
        if not target:
            return False
        removed = False
        if target in ip_map:
            ip_map.pop(target, None)
            removed = True
        else:
            for ip, rule in list(ip_map.items()):
                if str(rule.get("rule_id", "")) == target:
                    ip_map.pop(ip, None)
                    removed = True
                    break
        if removed:
            if not ip_map:
                self._rules.pop(owner_code, None)
            self._save()
        return removed

    def clear_rules(self, owner_code: str) -> int:
        old = self._rules.pop(owner_code, {})
        self._save()
        return len(old)

    def list_rules(self, owner_code: str) -> dict[str, dict[str, Any]]:
        self._prune_expired_rules(owner_code)
        return dict(self._rules.get(owner_code, {}))

    def on_code_rotated(self, old_code: str, new_code: str) -> None:
        was_enabled = self._enabled_codes.pop(old_code, False)
        prefix = f"{old_code}::"
        moved_devices: dict[str, bool] = {}
        for k in list(self._enabled_devices.keys()):
            if k.startswith(prefix):
                dev_id = k[len(prefix):]
                moved_devices[self._dev_key(new_code, dev_id)] = self._enabled_devices.pop(k)
        self._enabled_codes[new_code] = was_enabled
        self._enabled_devices.update(moved_devices)
        self._rules.pop(old_code, None)
        self._save()
        # Fail any in-flight challenges on the revoked code
        for _, ch in list(self._challenges.items()):
            if ch.owner_code == old_code:
                self._remove_challenge(ch)
                if not ch.future.done():
                    ch.future.set_result({"decision": "deny", "reason": "code_rotated"})

    def cancel_for_device(self, owner_code: str, device_id: str) -> None:
        for ch in list(self._challenges.values()):
            if ch.owner_code == owner_code and ch.device_id == device_id:
                self._remove_challenge(ch)
                if not ch.future.done():
                    ch.future.set_result({"decision": "device_disconnected"})

    def on_device_revoked(self, owner_code: str, device_id: str) -> None:
        """Clean up 2FA rules, device flags, and in-flight challenges for a revoked device."""
        if owner_code:
            self._enabled_devices.pop(self._dev_key(owner_code, device_id), None)
            prefix = f"{owner_code}::"
            if not any(k.startswith(prefix) for k in self._enabled_devices):
                self._enabled_codes.pop(owner_code, None)
            self._rules.pop(owner_code, None)
            self._save()
        for ch in list(self._challenges.values()):
            if ch.device_id == device_id or (owner_code and ch.owner_code == owner_code):
                self._remove_challenge(ch)
                if not ch.future.done():
                    ch.future.set_result({"decision": "deny", "reason": "device_revoked"})

    def _remove_challenge(self, ch: PendingChallenge) -> None:
        self._challenges.pop(ch.challenge_id, None)
        if ch.request_key and self._challenges_by_request_key.get(ch.request_key) is ch:
            self._challenges_by_request_key.pop(ch.request_key, None)

    async def resolve_ip_location(self, client_ip: str) -> str:
        ip_str = (client_ip or "").strip()
        if not ip_str or ip_str == "unknown":
            return "Unknown location"

        # Handle IPv6-mapped IPv4 addresses like ::ffff:1.2.3.4
        if ip_str.lower().startswith("::ffff:"):
            ip_str = ip_str[7:]

        try:
            addr = ipaddress.ip_address(ip_str)
            if addr.is_loopback:
                return "Localhost (This Server)"
            if addr.is_private or addr.is_link_local or addr.is_reserved:
                return "Local / Private Network"
        except ValueError:
            return "Unknown location"

        now = time.time()
        cached = self._geo_cache.get(ip_str)
        if cached and (now - cached[0]) < 3600.0:
            return cached[1]

        if os.getenv("TWO_FACTOR_GEOIP_ENABLED", "1").strip() in ("0", "false", "False"):
            return "Unknown location"

        location = "Unknown location"
        try:
            async with httpx.AsyncClient(timeout=1.5) as client:
                resp = await client.get(
                    f"http://ip-api.com/json/{ip_str}",
                    params={"fields": "status,country,regionName,city,isp,org"},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get("status") == "success":
                        parts = [
                            p
                            for p in (
                                data.get("city"),
                                data.get("regionName"),
                                data.get("country"),
                            )
                            if p
                        ]
                        loc_base = ", ".join(parts) if parts else "Unknown location"
                        isp = data.get("isp") or data.get("org") or ""
                        location = f"{loc_base} ({isp})" if isp else loc_base
        except Exception:
            location = "Unknown location"

        self._geo_cache[ip_str] = (now, location)
        return location

    def resolve_challenge(
        self,
        owner_code: str,
        challenge_id: str,
        decision: str,
        duration_value: Any = None,
        duration_unit: str = "",
    ) -> dict[str, Any]:
        ch = self._challenges.get(challenge_id)
        if ch is None or ch.owner_code != owner_code:
            return {"ok": False, "error": "Challenge not found or already expired."}

        norm = (decision or "").strip().lower()
        if norm not in ("allow_once", "allow_always", "allow_for", "deny"):
            return {"ok": False, "error": f"Invalid decision '{decision}'."}

        duration_seconds: int | None = None
        if norm == "allow_for":
            try:
                duration_seconds = compute_duration_seconds(duration_value, duration_unit)
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}

        if norm == "allow_always":
            self.add_allow_always(owner_code, ch.client_ip, location=ch.location, agent_name=ch.agent_name)
        elif norm == "allow_for" and duration_seconds is not None:
            self.add_allow_for(
                owner_code,
                ch.client_ip,
                duration_seconds=duration_seconds,
                duration_value=int(duration_value),
                duration_unit=(duration_unit or "").strip().lower(),
                location=ch.location,
                agent_name=ch.agent_name,
            )

        self._remove_challenge(ch)
        result = {
            "decision": norm,
            "duration_seconds": duration_seconds,
            "duration_value": int(duration_value) if norm == "allow_for" else None,
            "duration_unit": (duration_unit or "").strip().lower() if norm == "allow_for" else "",
        }
        if not ch.future.done():
            ch.future.set_result(result)
        return {"ok": True, "challenge_id": challenge_id, **result}

    async def verify_access(
        self,
        hub_instance: Any,
        owner_code: str,
        client_ip: str,
        user_agent: str,
        endpoint: str,
        device_id: str | None = None,
        timeout_sec: float | None = None,
        agent_name: str = "",
        method: str = "",
        path: str = "",
    ) -> dict[str, Any]:
        """
        Verify whether a request from `client_ip` using `owner_code` is allowed.
        - Challenges are keyed strictly by (owner_code, device_id, method, path, nonce)
          so one `allow_once` approval releases EXACTLY ONE request.
        """
        session = None
        try:
            session = hub_instance.resolve_device(owner_code=owner_code, device_id=device_id)
        except PermissionError as exc:
            raise TwoFactorError("forbidden", str(exc), status_code=403) from exc
        except LookupError:
            session = None

        target_device_id = session.device_id if session is not None else device_id
        enabled = self.is_enabled(owner_code, target_device_id)
        if not enabled:
            current_two_factor_grant.set(None)
            return {"allowed": True, "reason": "2fa_disabled"}

        existing_rule = self.get_active_rule(owner_code, client_ip)
        if existing_rule is not None:
            if existing_rule.get("mode") == "timed" and existing_rule.get("expires_at") is not None:
                grant = build_timed_grant(float(existing_rule["expires_at"]))
                current_two_factor_grant.set(grant)
                return {"allowed": True, "reason": "rule_timed", "grant": grant}
            current_two_factor_grant.set(None)
            return {"allowed": True, "reason": f"rule_{existing_rule.get('mode')}"}

        if session is None:
            raise TwoFactorError(
                "2fa_device_offline",
                "Two-Factor Authentication is enabled, but your target device is offline and cannot approve this login.",
                status_code=403,
            )

        effective_timeout = float(timeout_sec if timeout_sec is not None else DEFAULT_TIMEOUT_SEC)
        req_method, req_path = _split_method_path(endpoint, method=method, path=path)
        nonce = uuid.uuid4().hex
        req_key = (owner_code, session.device_id, req_method, req_path, nonce)

        location = await self.resolve_ip_location(client_ip)
        loop = asyncio.get_running_loop()
        ch = PendingChallenge(
            challenge_id=uuid.uuid4().hex,
            owner_code=owner_code,
            device_id=session.device_id,
            platform=getattr(session, "platform", "unknown"),
            client_ip=client_ip,
            location=location,
            agent_name=clean_agent_name(agent_name),
            user_agent=clean_user_agent(user_agent),
            endpoint=endpoint,
            method=req_method,
            path=req_path,
            nonce=nonce,
            request_key=req_key,
            created_at=time.time(),
            timeout_sec=effective_timeout,
            future=loop.create_future(),
        )
        self._challenges[ch.challenge_id] = ch
        self._challenges_by_request_key[req_key] = ch

        try:
            await session.websocket.send_json(ch.to_ws_payload())
        except Exception as exc:
            self._remove_challenge(ch)
            if not ch.future.done():
                ch.future.set_result({"decision": "device_disconnected"})
            raise TwoFactorError(
                "2fa_delivery_failed",
                f"Failed to deliver Two-Factor Authentication notification to your device: {exc}",
                status_code=403,
            ) from exc

        try:
            decision_data = await asyncio.wait_for(asyncio.shield(ch.future), timeout=effective_timeout)
        except asyncio.TimeoutError as exc:
            if ch.challenge_id in self._challenges:
                self._remove_challenge(ch)
                if not ch.future.done():
                    ch.future.set_result({"decision": "timeout"})
                try:
                    await session.websocket.send_json(
                        {"type": "two_factor_cancel", "challenge_id": ch.challenge_id, "reason": "timeout"}
                    )
                except Exception:
                    pass
            raise TwoFactorError(
                "2fa_timeout",
                "Two-Factor Authentication approval timed out. Please try again and approve the notification on your device.",
                status_code=403,
            ) from exc

        decision = decision_data.get("decision", "deny")
        if decision in ("allow_once", "allow_always", "allow_for"):
            grant: dict[str, Any] | None = None
            if decision == "allow_for":
                saved = self.get_active_rule(owner_code, client_ip)
                if saved and saved.get("expires_at") is not None:
                    grant = build_timed_grant(float(saved["expires_at"]))
                elif decision_data.get("duration_seconds"):
                    grant = build_timed_grant(time.time() + float(decision_data["duration_seconds"]))
            current_two_factor_grant.set(grant)
            res: dict[str, Any] = {"allowed": True, "reason": decision, **decision_data}
            if grant is not None:
                res["grant"] = grant
            return res
        if decision == "device_disconnected":
            raise TwoFactorError(
                "2fa_device_offline",
                "Device disconnected before approving the Two-Factor Authentication request.",
                status_code=403,
            )
        if decision == "timeout":
            raise TwoFactorError(
                "2fa_timeout",
                "Two-Factor Authentication approval timed out.",
                status_code=403,
            )
        raise TwoFactorError(
            "2fa_denied",
            "Login denied by the device owner via Two-Factor Authentication.",
            status_code=403,
        )


two_factor_manager = TwoFactorManager()
