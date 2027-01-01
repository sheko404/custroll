"""
Credential & pairing manager for Custroll:
- Agent pairing codes: 8-character alphanumeric codes (e.g. K7M9P2X4) strictly isolating
  connected devices across REST API, Web UI, and MCP.
- Device credentials: long random 256-bit secrets (`cdev_...`) generated at pair time,
  stored hashed (SHA-256) in the server device record and held privately on the device.
  Only the device credential may connect to /ws/device, manage 2FA settings/challenges,
  or mint/rotate agent codes.
"""
from __future__ import annotations

import contextvars
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

# Unambiguous uppercase letters + digits (31 chars -> 31^8 = 852,891,037,441 combinations)
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_LENGTH = 8
DEVICE_SECRET_PREFIX = "cdev_"
PAIRING_SECRET_PREFIX = "cpair_"
WS_TICKET_PREFIX = "cwt_"
WS_TICKET_TTL_SECONDS = 30

CODES_FILE = Path(__file__).parent / "codes.json"

# Per-async-request owner code (used by FastAPI routes and MCP tools)
current_owner_code: contextvars.ContextVar[str] = contextvars.ContextVar(
    "current_owner_code", default=""
)

# In-memory rate limiter for failed auth attempts per client IP + per-code lockout
_failed_attempts: dict[str, list[float]] = {}
_code_failures: dict[str, list[float]] = {}
_code_lockouts: dict[str, float] = {}
MAX_FAILS_PER_MIN = 25
MAX_TRACKED_IPS = max(100, int(os.getenv("CUSTROLL_MAX_TRACKED_IPS", "5000")))
MAX_TRACKED_CODES = max(100, int(os.getenv("CUSTROLL_MAX_TRACKED_CODES", "5000")))
MAX_CODE_FAILS_LOCKOUT = max(3, int(os.getenv("CUSTROLL_CODE_LOCKOUT_FAILS", "10")))
CODE_LOCKOUT_SECONDS = max(10, int(os.getenv("CUSTROLL_CODE_LOCKOUT_SECONDS", "300")))


def normalize_code(raw: str) -> str:
    return raw.strip().upper().replace("-", "").replace(" ", "")


def generate_code() -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))


def generate_device_secret() -> str:
    return f"{DEVICE_SECRET_PREFIX}{secrets.token_urlsafe(32)}"


def generate_pairing_secret() -> str:
    return f"{PAIRING_SECRET_PREFIX}{secrets.token_urlsafe(24)}"


def hash_secret(raw_secret: str) -> str:
    return hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()


class CodeStore:
    def __init__(self, path: Path = CODES_FILE) -> None:
        self.path = path
        self._codes: dict[str, dict[str, Any]] = {}
        self._devices: dict[str, dict[str, Any]] = {}  # device_id -> {owner_code, secret_hash, label, created_at}
        self._ws_tickets: dict[str, dict[str, Any]] = {}  # ticket -> {device_id, owner_code, label, expires_at}
        self._pairing_secret: str = ""
        self._pairing_env_seed: str = ""
        self.pairing_secret_auto_generated: bool = False
        self.loaded_from_existing_file: bool = False
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            self.loaded_from_existing_file = True
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    if "_codes" in data or "_devices" in data:
                        self._codes = dict(data.get("_codes", {}))
                        self._devices = dict(data.get("_devices", {}))
                        self._pairing_secret = str(data.get("_pairing_secret", "") or "")
                        self._pairing_env_seed = str(data.get("_pairing_env_seed", "") or "")
                    else:
                        # Legacy flat format: {CODE: {label, created_at}}
                        self._codes = {
                            k: v for k, v in data.items()
                            if isinstance(v, dict) and not k.startswith("_")
                        }
            except Exception:
                self._codes = {}
                self._devices = {}
                self._pairing_secret = ""
                self._pairing_env_seed = ""

        env_pairing = (os.getenv("CUSTROLL_PAIRING_SECRET") or "").strip()
        if env_pairing:
            env_hash = hash_secret(env_pairing)
            if not self._pairing_secret or env_hash != self._pairing_env_seed:
                self._pairing_secret = env_pairing
                self._pairing_env_seed = env_hash
                self._save()
        elif not self._pairing_secret:
            self._pairing_secret = generate_pairing_secret()
            self.pairing_secret_auto_generated = True
            self._save()
            print(
                f"\n[CUSTROLL] Auto-generated server pairing secret: {self._pairing_secret}\n"
                f"[CUSTROLL] Saved in: {self.path.resolve()}\n"
                f"[CUSTROLL] Enter this secret once in the Custroll app Settings to pair a device "
                f"(or set CUSTROLL_PAIRING_SECRET in .env).\n",
                flush=True,
            )

        if not self._codes:
            self.create_code(label="default")

    def _save(self) -> None:
        payload = {
            "_pairing_secret": self._pairing_secret,
            "_pairing_env_seed": self._pairing_env_seed,
            "_codes": self._codes,
            "_devices": self._devices,
        }
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def get_pairing_secret(self) -> str:
        return self._pairing_secret

    def rotate_pairing_secret(self, env_file: Path | None = None) -> dict[str, Any]:
        """
        Generate a new pairing secret and immediately invalidate the old one.
        If `server/.env` contains `CUSTROLL_PAIRING_SECRET=...`, updates it in place
        (0600 permissions); otherwise returns a clear warning if the env var still holds
        an old value externally.
        """
        new_secret = generate_pairing_secret()
        self._pairing_secret = new_secret
        env_path = env_file if env_file is not None else (self.path.parent / ".env")
        env_updated = False
        warning = ""
        had_env_var = bool((os.getenv("CUSTROLL_PAIRING_SECRET") or "").strip())

        if env_path.exists():
            try:
                lines = env_path.read_text(encoding="utf-8").splitlines()
                replaced = False
                out_lines: list[str] = []
                for ln in lines:
                    if ln.lstrip().startswith("CUSTROLL_PAIRING_SECRET="):
                        out_lines.append(f"CUSTROLL_PAIRING_SECRET={new_secret}")
                        replaced = True
                    else:
                        out_lines.append(ln)
                if replaced:
                    tmp_env = env_path.with_name(env_path.name + ".tmp")
                    tmp_env.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
                    try:
                        os.chmod(tmp_env, 0o600)
                    except OSError:
                        pass
                    os.replace(tmp_env, env_path)
                    env_updated = True
                    if had_env_var:
                        os.environ["CUSTROLL_PAIRING_SECRET"] = new_secret
            except OSError as exc:
                warning = f"Could not update {env_path}: {exc}. It may still hold the old CUSTROLL_PAIRING_SECRET."

        if had_env_var and not env_updated and not warning:
            warning = (
                "CUSTROLL_PAIRING_SECRET is set in the process environment (outside server/.env) "
                "and still holds the previous secret. Update your environment/systemd config to match."
            )

        cur_env = (os.getenv("CUSTROLL_PAIRING_SECRET") or "").strip()
        if cur_env:
            self._pairing_env_seed = hash_secret(cur_env)
        self._save()
        return {
            "pairing_secret": new_secret,
            "env_updated": env_updated,
            "warning": warning,
        }

    def verify_pairing_secret(self, raw_secret: str) -> bool:
        provided = (raw_secret or "").strip()
        expected = self.get_pairing_secret()
        if not provided or not expected:
            return False
        return hmac.compare_digest(provided, expected)

    def has_legacy_unpaired_codes(self) -> bool:
        """Return True ONLY when codes were loaded from an existing codes.json with zero paired devices."""
        return self.loaded_from_existing_file and bool(self._codes) and len(self._devices) == 0

    def format_legacy_upgrade_warning(self) -> str:
        if not self.has_legacy_unpaired_codes():
            return ""
        return (
            "\n"
            "========================================================================\n"
            "[CUSTROLL UPGRADE NOTICE] Legacy agent codes found, but 0 paired devices.\n"
            "Existing 8-character codes still work for REST during the transition,\n"
            "but devices must be paired once with the server pairing secret to attach\n"
            "to /ws/device.\n"
            "\n"
            "Exact re-pair steps:\n"
            "  1. Set CUSTROLL_PAIRING_SECRET in server/.env (or read `_pairing_secret`\n"
            f"     from {self.path.resolve()}).\n"
            "  2. Open Custroll on Android or Windows -> Settings.\n"
            "  3. Enter your Server URL and Server Pairing Secret, then tap Save.\n"
            "  4. See MIGRATION.md for full details.\n"
            "========================================================================\n"
        )

    def _mint_unique_code(self) -> str:
        for _ in range(30):
            code = generate_code()
            if code not in self._codes:
                return code
        raise RuntimeError("Failed to generate unique code")

    def create_code(self, label: str = "", device_id: str | None = None) -> str:
        code = self._mint_unique_code()
        entry: dict[str, Any] = {
            "label": label or f"user-{code[:4]}",
            "created_at": int(time.time()),
        }
        if device_id:
            entry["device_id"] = device_id
        self._codes[code] = entry
        self._save()
        return code

    def pair_device(self, label: str = "", device_id: str | None = None) -> dict[str, str]:
        """Pair a new device: mint a long random device_secret and an isolated 8-char agent code."""
        dev_id = (device_id or "").strip() or f"dev-{secrets.token_hex(6)}"
        code = self._mint_unique_code()
        device_secret = generate_device_secret()
        now = int(time.time())
        clean_label = (label or "").strip() or f"device-{code[:4]}"
        self._codes[code] = {
            "label": clean_label,
            "device_id": dev_id,
            "created_at": now,
        }
        self._devices[dev_id] = {
            "device_id": dev_id,
            "owner_code": code,
            "secret_hash": hash_secret(device_secret),
            "label": clean_label,
            "created_at": now,
        }
        self._save()
        return {
            "code": code,
            "device_secret": device_secret,
            "device_id": dev_id,
            "label": clean_label,
        }

    def verify_device_secret(self, raw_secret: str) -> dict[str, Any] | None:
        """Verify a device credential (never accepts an 8-char agent code)."""
        secret = (raw_secret or "").strip()
        if not secret or not secret.startswith(DEVICE_SECRET_PREFIX):
            return None
        candidate_hash = hash_secret(secret)
        matched: dict[str, Any] | None = None
        for dev in self._devices.values():
            stored_hash = str(dev.get("secret_hash", ""))
            if stored_hash and hmac.compare_digest(candidate_hash, stored_hash):
                matched = dev
        if matched is None:
            return None
        owner_code = str(matched.get("owner_code", ""))
        if owner_code not in self._codes:
            return None
        return {
            "device_id": str(matched["device_id"]),
            "owner_code": owner_code,
            "label": str(matched.get("label", "")),
        }

    def mint_code_for_device(self, device_id: str, label: str = "") -> tuple[str, str]:
        """Issue a fresh agent code for an already-paired device and revoke its prior code."""
        dev = self._devices.get(device_id)
        if dev is None:
            raise KeyError(f"Unknown device '{device_id}'")
        old_code = str(dev.get("owner_code", ""))
        new_label = (label or "").strip() or str(dev.get("label", ""))
        new_code = self._mint_unique_code()
        self._codes[new_code] = {
            "label": new_label or f"device-{new_code[:4]}",
            "device_id": device_id,
            "created_at": int(time.time()),
        }
        if old_code and old_code in self._codes:
            del self._codes[old_code]
        dev["owner_code"] = new_code
        if new_label:
            dev["label"] = new_label
        self._save()
        return old_code, new_code

    def ensure_code(self, raw_code: str, label: str = "") -> str:
        code = normalize_code(raw_code)
        if code not in self._codes:
            self._codes[code] = {
                "label": label or f"user-{code[:4]}",
                "created_at": int(time.time()),
            }
            self._save()
        return code

    def is_valid(self, raw_code: str) -> str | None:
        raw = (raw_code or "").strip()
        if raw.startswith(DEVICE_SECRET_PREFIX) or raw.startswith(PAIRING_SECRET_PREFIX):
            return None
        code = normalize_code(raw)
        if len(code) != CODE_LENGTH:
            return None
        if code in self._codes:
            return code
        return None

    def revoke_device(self, device_id: str) -> dict[str, Any] | None:
        """
        Revoke a paired device:
        - Removes the device record (invalidating its device_secret permanently)
        - Unbinds and revokes its agent code
        - Kills all pending WebSocket tickets for that device
        """
        dev_id = (device_id or "").strip()
        if not dev_id:
            return None
        dev = self._devices.pop(dev_id, None)
        if dev is None:
            return None
        owner_code = str(dev.get("owner_code", ""))
        code_revoked = False
        if owner_code and owner_code in self._codes:
            del self._codes[owner_code]
            code_revoked = True
        tickets_killed = 0
        for t in [k for k, v in self._ws_tickets.items() if str(v.get("device_id", "")) == dev_id]:
            self._ws_tickets.pop(t, None)
            tickets_killed += 1
        self._save()
        return {
            "device_id": dev_id,
            "owner_code": owner_code,
            "code_revoked": code_revoked,
            "tickets_killed": tickets_killed,
        }

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        dev = self._devices.get((device_id or "").strip())
        return dict(dev) if dev is not None else None

    def get_device_id_for_code(self, owner_code: str) -> str:
        rec = self._codes.get(normalize_code(owner_code))
        if isinstance(rec, dict) and rec.get("device_id"):
            return str(rec["device_id"])
        return ""

    def revoke(self, raw_code: str) -> bool:
        code = normalize_code(raw_code)
        if code in self._codes:
            del self._codes[code]
            self._save()
            return True
        return False

    def issue_ws_ticket(self, device_id: str, ttl_seconds: int = WS_TICKET_TTL_SECONDS) -> dict[str, Any]:
        """Issue a short-lived, single-use WebSocket ticket for an authenticated device."""
        now = time.time()
        # Prune expired tickets
        for t in [k for k, v in self._ws_tickets.items() if float(v.get("expires_at", 0)) <= now]:
            self._ws_tickets.pop(t, None)
        dev = self._devices.get(device_id)
        if dev is None:
            raise KeyError(f"Unknown device '{device_id}'")
        ticket = f"{WS_TICKET_PREFIX}{secrets.token_urlsafe(32)}"
        ttl = max(5, min(120, int(ttl_seconds)))
        self._ws_tickets[ticket] = {
            "device_id": str(dev["device_id"]),
            "owner_code": str(dev["owner_code"]),
            "label": str(dev.get("label", "")),
            "expires_at": now + ttl,
        }
        return {"ticket": ticket, "expires_in": ttl}

    def consume_ws_ticket(self, raw_ticket: str) -> dict[str, Any] | None:
        """Atomically consume a single-use WebSocket ticket (cannot be replayed)."""
        ticket = (raw_ticket or "").strip()
        if not ticket or not ticket.startswith(WS_TICKET_PREFIX):
            return None
        rec = self._ws_tickets.pop(ticket, None)
        if rec is None:
            return None
        if float(rec.get("expires_at", 0)) <= time.time():
            return None
        owner_code = str(rec.get("owner_code", ""))
        if owner_code not in self._codes:
            return None
        return {
            "device_id": str(rec["device_id"]),
            "owner_code": owner_code,
            "label": str(rec.get("label", "")),
        }

    def list_codes(self) -> dict[str, dict[str, Any]]:
        return dict(self._codes)

    def check_storage_health(self) -> tuple[bool, str]:
        """Verify codes.json exists, is readable valid JSON, and is writable."""
        try:
            if not self.path.exists():
                return False, f"{self.path.name} does not exist"
            with open(self.path, "r+", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                return False, f"{self.path.name} does not contain a JSON object"
            return True, "ok"
        except Exception as exc:
            return False, str(exc)

    def default_code(self) -> str:
        return next(iter(self._codes.keys()))


def _enforce_ip_map_cap(now: float) -> None:
    """Prune expired entries and enforce a hard cap on `_failed_attempts` size."""
    if len(_failed_attempts) <= MAX_TRACKED_IPS:
        return
    for ip_k in [k for k, v in _failed_attempts.items() if not v or (now - v[-1]) >= 60.0]:
        _failed_attempts.pop(ip_k, None)
    if len(_failed_attempts) > MAX_TRACKED_IPS:
        overflow = len(_failed_attempts) - MAX_TRACKED_IPS
        oldest = sorted(
            _failed_attempts.items(),
            key=lambda kv: kv[1][-1] if kv[1] else 0.0,
        )[:overflow]
        for ip_k, _ in oldest:
            _failed_attempts.pop(ip_k, None)


def check_rate_limit(client_ip: str) -> bool:
    now = time.time()
    recent = [t for t in _failed_attempts.get(client_ip, []) if now - t < 60.0]
    if recent:
        _failed_attempts[client_ip] = recent
    else:
        _failed_attempts.pop(client_ip, None)
    _enforce_ip_map_cap(now)
    return len(recent) < MAX_FAILS_PER_MIN


def record_failed_attempt(client_ip: str) -> None:
    now = time.time()
    recent = [t for t in _failed_attempts.get(client_ip, []) if now - t < 60.0]
    recent.append(now)
    _failed_attempts[client_ip] = recent
    _enforce_ip_map_cap(now)


def _enforce_code_map_caps(now: float) -> None:
    if len(_code_failures) > MAX_TRACKED_CODES:
        for ck in [k for k, v in _code_failures.items() if not v or (now - v[-1]) >= 300.0]:
            _code_failures.pop(ck, None)
        if len(_code_failures) > MAX_TRACKED_CODES:
            overflow = len(_code_failures) - MAX_TRACKED_CODES
            for ck, _ in sorted(_code_failures.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)[:overflow]:
                _code_failures.pop(ck, None)
    if len(_code_lockouts) > MAX_TRACKED_CODES:
        for ck in [k for k, until in _code_lockouts.items() if until <= now]:
            _code_lockouts.pop(ck, None)
        if len(_code_lockouts) > MAX_TRACKED_CODES:
            overflow = len(_code_lockouts) - MAX_TRACKED_CODES
            for ck, _ in sorted(_code_lockouts.items(), key=lambda kv: kv[1])[:overflow]:
                _code_lockouts.pop(ck, None)


def _lockout_key(raw_key: str) -> str:
    clean = (raw_key or "").strip()
    if not clean:
        return ""
    return hashlib.sha256(clean.upper().encode("utf-8")).hexdigest()[:24]


def get_code_lockout_remaining(raw_key: str) -> float:
    key = _lockout_key(raw_key)
    if not key:
        return 0.0
    until = _code_lockouts.get(key, 0.0)
    rem = until - time.time()
    if rem <= 0:
        _code_lockouts.pop(key, None)
        return 0.0
    return rem


def record_code_failure(
    raw_key: str,
    max_fails: int | None = None,
    lockout_seconds: int | None = None,
) -> float:
    """Record a failed attempt targeting a specific code/credential; returns lockout remaining seconds."""
    key = _lockout_key(raw_key)
    if not key:
        return 0.0
    now = time.time()
    window = [t for t in _code_failures.get(key, []) if now - t < 300.0]
    window.append(now)
    _code_failures[key] = window
    limit = MAX_CODE_FAILS_LOCKOUT if max_fails is None else max(1, int(max_fails))
    duration = CODE_LOCKOUT_SECONDS if lockout_seconds is None else max(1, int(lockout_seconds))
    if len(window) >= limit:
        _code_lockouts[key] = now + duration
        _code_failures.pop(key, None)
        _enforce_code_map_caps(now)
        return float(duration)
    _enforce_code_map_caps(now)
    return 0.0


def clear_code_failures(raw_key: str) -> None:
    key = _lockout_key(raw_key)
    if key:
        _code_failures.pop(key, None)
        _code_lockouts.pop(key, None)


code_store = CodeStore()
