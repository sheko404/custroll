"""
8-character alphanumeric pairing code manager and per-request owner context.
Each 8-char code (e.g. K7M9P2X4) strictly isolates its connected Android device(s)
across WebSocket, REST API, Web UI, and MCP.
"""
from __future__ import annotations

import contextvars
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

# Unambiguous uppercase letters + digits (32 chars -> 32^8 = 1.09 trillion combinations)
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_LENGTH = 8

CODES_FILE = Path(__file__).parent / "codes.json"

# Per-async-request owner code (used by FastAPI routes and MCP tools)
current_owner_code: contextvars.ContextVar[str] = contextvars.ContextVar(
    "current_owner_code", default=""
)

# Simple in-memory rate limiter for failed auth attempts per client IP
_failed_attempts: dict[str, list[float]] = {}
MAX_FAILS_PER_MIN = 25


def normalize_code(raw: str) -> str:
    return raw.strip().upper().replace("-", "").replace(" ", "")


def generate_code() -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))


class CodeStore:
    def __init__(self, path: Path = CODES_FILE) -> None:
        self.path = path
        self._codes: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._codes = data
            except Exception:
                self._codes = {}
        if not self._codes:
            # Create an initial default 8-char code on first run
            self.create_code(label="default")

    def _save(self) -> None:
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._codes, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def create_code(self, label: str = "") -> str:
        for _ in range(20):
            code = generate_code()
            if code not in self._codes:
                self._codes[code] = {
                    "label": label or f"user-{code[:4]}",
                    "created_at": int(time.time()),
                }
                self._save()
                return code
        raise RuntimeError("Failed to generate unique code")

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
        code = normalize_code(raw_code)
        if len(code) != CODE_LENGTH:
            return None
        if code in self._codes:
            return code
        return None

    def revoke(self, raw_code: str) -> bool:
        code = normalize_code(raw_code)
        if code in self._codes:
            del self._codes[code]
            self._save()
            return True
        return False

    def list_codes(self) -> dict[str, dict[str, Any]]:
        return dict(self._codes)

    def default_code(self) -> str:
        return next(iter(self._codes.keys()))


def check_rate_limit(client_ip: str) -> bool:
    now = time.time()
    recent = [t for t in _failed_attempts.get(client_ip, []) if now - t < 60.0]
    _failed_attempts[client_ip] = recent
    return len(recent) < MAX_FAILS_PER_MIN


def record_failed_attempt(client_ip: str) -> None:
    now = time.time()
    recent = [t for t in _failed_attempts.get(client_ip, []) if now - t < 60.0]
    recent.append(now)
    _failed_attempts[client_ip] = recent


code_store = CodeStore()
