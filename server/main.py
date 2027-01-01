"""
Custroll — Android AI Bridge Server v3.0.0
- Persistent WebSocket endpoint (/ws/device) for Android 11+ Accessibility clients
- Per-user 8-character alphanumeric pairing codes (strict device isolation!)
- Solution 1 (Non-MCP, for Instinct & any HTTP/browser agent):
    * Full G1-G7 REST API (/api/*)
    * Plain-text /agent-guide endpoint with coordinate semantics & text-first workflow
    * Agent-friendly interactive Web UI (/)
- Solution 2 (MCP, for OpenClaw, Hermes, Claude, etc.):
    * Streamable HTTP MCP server mounted at /mcp/
"""
from __future__ import annotations

import base64
import contextlib
import json
import os
import uuid
from pathlib import Path
from typing import Any

# Boot sentinel runs BEFORE third-party / app module imports so a commit that crashes
# during startup before reaching lifespan is automatically rolled back on the next start.
import boot_sentinel

_BOOT_SENTINEL_RESULT = boot_sentinel.check_and_mark_boot(Path(__file__).resolve().parent)

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from auth import (
    check_rate_limit,
    clear_code_failures,
    code_store,
    current_owner_code,
    get_code_lockout_remaining,
    record_code_failure,
    record_failed_attempt,
)
from audit_log import audit_log
from call_scheduler import call_scheduler, parse_schedule_delay
from device_hub import hub
from file_cache import file_cache
from mcp_server import _format_tree_text, mcp
from self_updater import server_updater
from two_factor import (
    TwoFactorError,
    attach_grant_if_timed,
    current_two_factor_grant,
    two_factor_manager,
)

load_dotenv()

APP_VERSION = "4.0.0"
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "http://localhost:8765").rstrip("/")
GITHUB_REPO = os.getenv("GITHUB_REPO", "sheko404/custroll").strip()
STATIC_DIR = Path(__file__).parent / "static"


def _client_ip(request: Request) -> str:
    host = request.client.host if request.client else "unknown"
    if host in ("127.0.0.1", "::1", "localhost"):
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            return xff.split(",")[0].strip()
        xri = request.headers.get("x-real-ip", "").strip()
        if xri:
            return xri
    return host


def _public_base_url(request: Request) -> str:
    base = str(request.base_url).rstrip("/")
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if proto == "https" and base.startswith("http://"):
        return "https://" + base[len("http://"):]
    return base


def _extract_code(request: Request) -> str:
    """Extract the 8-char agent code strictly from HTTP headers (never query strings)."""
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    api_key = request.headers.get("x-api-key", "").strip()
    if api_key:
        return api_key
    return ""


def _extract_device_secret(request: Request) -> str:
    dev_hdr = request.headers.get("x-custroll-device-secret", "").strip()
    if dev_hdr:
        return dev_hdr
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _extract_pairing_secret(request: Request) -> str:
    pair_hdr = request.headers.get("x-custroll-pairing-secret", "").strip()
    if pair_hdr:
        return pair_hdr
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _ws_client_ip(websocket: WebSocket) -> str:
    host = websocket.client.host if websocket.client else "unknown"
    if host in ("127.0.0.1", "::1", "localhost"):
        xff = websocket.headers.get("x-forwarded-for", "").strip()
        if xff:
            return xff.split(",")[0].strip()
        xri = websocket.headers.get("x-real-ip", "").strip()
        if xri:
            return xri
    return host


def require_device_credential(request: Request) -> dict[str, Any]:
    ip = _client_ip(request)
    if not check_rate_limit(ip):
        raise HTTPException(
            status_code=429,
            detail="Locked out: too many invalid credential attempts. Try again in 60s.",
            headers={"Retry-After": "60", "X-Custroll-Lockout": "1"},
        )
    raw = _extract_device_secret(request)
    lock_rem = get_code_lockout_remaining(raw)
    if lock_rem > 0:
        retry_sec = max(1, int(lock_rem))
        raise HTTPException(
            status_code=429,
            detail=f"Locked out due to repeated failed attempts. Retry in {retry_sec}s.",
            headers={"Retry-After": str(retry_sec), "X-Custroll-Lockout": "1"},
        )
    dev = code_store.verify_device_secret(raw)
    if not dev:
        record_failed_attempt(ip)
        record_code_failure(raw)
        raise HTTPException(status_code=401, detail="Invalid or missing device credential")
    clear_code_failures(raw)
    return dev


def require_code_only(request: Request) -> str:
    ip = _client_ip(request)
    if not check_rate_limit(ip):
        raise HTTPException(
            status_code=429,
            detail="Too many invalid code attempts. Try again in 1 minute.",
            headers={"Retry-After": "60", "X-Custroll-Lockout": "1"},
        )
    raw = _extract_code(request)
    lock_rem = get_code_lockout_remaining(raw)
    if lock_rem > 0:
        retry_sec = max(1, int(lock_rem))
        raise HTTPException(
            status_code=429,
            detail=f"Code temporarily locked due to repeated failures. Retry in {retry_sec}s.",
            headers={"Retry-After": str(retry_sec), "X-Custroll-Lockout": "1"},
        )
    valid = code_store.is_valid(raw)
    if not valid:
        record_failed_attempt(ip)
        record_code_failure(raw)
        raise HTTPException(status_code=401, detail="Invalid or missing 8-character pairing code")
    clear_code_failures(raw)
    return valid


async def _extract_target_device_id(request: Request) -> str | None:
    dev = (request.query_params.get("device_id") or "").strip()
    if dev:
        return dev
    ctype = request.headers.get("content-type", "").lower()
    if request.method in ("POST", "PUT", "PATCH") and "application/json" in ctype:
        try:
            body = await request.body()
            if body:
                parsed = json.loads(body)
                if isinstance(parsed, dict) and parsed.get("device_id"):
                    return str(parsed["device_id"]).strip() or None
        except Exception:
            pass
    return None


def _extract_agent_name(request: Request) -> str:
    return (
        request.headers.get("x-custroll-agent-name")
        or request.headers.get("x-agent-name")
        or ""
    ).strip()


async def _enforce_2fa(request: Request, owner_code: str, device_id: str | None = None) -> None:
    target_device = device_id if device_id is not None else await _extract_target_device_id(request)
    resolved_dev = target_device or ""
    if not resolved_dev:
        try:
            resolved_dev = hub.resolve_device(owner_code=owner_code, device_id=None).device_id
        except Exception:
            resolved_dev = code_store.get_device_id_for_code(owner_code) or "offline"
    client_ip = _client_ip(request)
    agent_name = _extract_agent_name(request)
    endpoint = f"{request.method} {request.url.path}"
    try:
        ver = await two_factor_manager.verify_access(
            hub_instance=hub,
            owner_code=owner_code,
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent", ""),
            agent_name=agent_name,
            endpoint=endpoint,
            method=request.method,
            path=request.url.path,
            device_id=target_device,
        )
        decision = str(ver.get("reason", "allowed"))
        request.state.two_factor_grant = ver.get("grant")
        request.state.two_factor_decision = decision
        audit_log.append(
            owner_code=owner_code,
            device_id=resolved_dev,
            client_ip=client_ip,
            agent_name=agent_name,
            endpoint=endpoint,
            two_factor_decision=decision,
            status_code=200,
        )
    except TwoFactorError as exc:
        # 2FA denials and timeouts MUST NOT count toward per-code credential lockout.
        audit_log.append(
            owner_code=owner_code,
            device_id=resolved_dev,
            client_ip=client_ip,
            agent_name=agent_name,
            endpoint=endpoint,
            two_factor_decision=exc.code,
            status_code=exc.status_code,
        )
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
        ) from exc


async def require_code(request: Request) -> str:
    valid = require_code_only(request)
    await _enforce_2fa(request, valid)
    return valid


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    legacy_warn = code_store.format_legacy_upgrade_warning()
    if legacy_warn:
        print(legacy_warn, flush=True)

    def _audit_server_update(
        commit: str,
        subject: str,
        changed_files: list[str],
        version: str,
        decision: str = "server_updated",
    ) -> None:
        audit_log.append(
            owner_code="SYSTEM",
            device_id="server",
            client_ip="127.0.0.1",
            agent_name=f"auto-updater ({commit})",
            endpoint=f"SYSTEM auto_update v{version}: {subject}",
            two_factor_decision=decision,
            status_code=200,
            details={
                "commit": commit,
                "subject": subject,
                "changed_files": changed_files,
                "version": version,
            },
        )

    async def _broadcast_notice() -> int:
        return await hub.broadcast_update_notice(
            get_notice_fn=lambda did: server_updater.get_pending_update_notice(did, current_version=APP_VERSION),
            mark_delivered_fn=server_updater.mark_update_notice_delivered,
        )

    server_updater.configure_callbacks(
        on_notify_clients=hub.notify_all_restarting,
        on_wait_for_drain=hub.wait_for_drain,
        on_audit_update=_audit_server_update,
        on_flush_audit=audit_log.flush,
        on_broadcast_update_notice=_broadcast_notice,
    )
    server_updater.start()
    try:
        async with mcp.session_manager.run():
            yield
    finally:
        await server_updater.stop()
        audit_log.shutdown()


app = FastAPI(
    title="Custroll — Android AI Bridge",
    description="Bridge server connecting AI agents (REST, Web UI, and MCP) to Android 11+ Accessibility Service clients with G1-G7 reliability guarantees and 8-character per-user code isolation.",
    version=APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=[
        "X-Custroll-2FA-Mode",
        "X-Custroll-2FA-Remaining-Seconds",
        "X-Custroll-2FA-Remaining",
        "X-Custroll-2FA-Expires-At",
        "X-Custroll-2FA-Notice",
    ],
)


def _apply_2fa_headers(response: Response, grant: dict[str, Any] | None) -> None:
    if grant and grant.get("mode") == "timed":
        response.headers["X-Custroll-2FA-Mode"] = "timed"
        response.headers["X-Custroll-2FA-Remaining-Seconds"] = str(grant["remaining_seconds"])
        response.headers["X-Custroll-2FA-Remaining"] = str(grant["remaining_human"])
        response.headers["X-Custroll-2FA-Expires-At"] = str(grant["expires_at_iso"])
        response.headers["X-Custroll-2FA-Notice"] = str(grant["notice"])


@app.middleware("http")
async def mcp_auth_middleware(request: Request, call_next):
    """Protect /mcp with 8-char code auth and bind current_owner_code for strict MCP isolation."""
    if request.url.path.startswith("/mcp"):
        ip = _client_ip(request)
        if not check_rate_limit(ip):
            return JSONResponse(status_code=429, content={"detail": "Too many invalid attempts"})
        raw = _extract_code(request)
        lock_rem = get_code_lockout_remaining(raw)
        if lock_rem > 0:
            return JSONResponse(status_code=429, content={"detail": f"Code temporarily locked. Retry in {int(lock_rem)}s."})
        valid = code_store.is_valid(raw)
        if not valid:
            record_failed_attempt(ip)
            record_code_failure(raw)
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid or missing 8-character pairing code for /mcp"},
            )
        mcp_dev = (request.query_params.get("device_id") or "").strip() or None
        resolved_mcp_dev = mcp_dev or code_store.get_device_id_for_code(valid) or "mcp"
        mcp_agent = _extract_agent_name(request)
        mcp_endpoint = f"MCP {request.method} {request.url.path}"
        try:
            ver = await two_factor_manager.verify_access(
                hub_instance=hub,
                owner_code=valid,
                client_ip=ip,
                user_agent=request.headers.get("user-agent", ""),
                agent_name=mcp_agent,
                endpoint=mcp_endpoint,
                method=request.method,
                path=request.url.path,
                device_id=mcp_dev,
            )
            decision = str(ver.get("reason", "allowed"))
            request.state.two_factor_grant = ver.get("grant")
            request.state.two_factor_decision = decision
            audit_log.append(
                owner_code=valid,
                device_id=resolved_mcp_dev,
                client_ip=ip,
                agent_name=mcp_agent,
                endpoint=mcp_endpoint,
                two_factor_decision=decision,
                status_code=200,
            )
        except TwoFactorError as exc:
            audit_log.append(
                owner_code=valid,
                device_id=resolved_mcp_dev,
                client_ip=ip,
                agent_name=mcp_agent,
                endpoint=mcp_endpoint,
                two_factor_decision=exc.code,
                status_code=exc.status_code,
            )
            return JSONResponse(
                status_code=exc.status_code,
                content={"detail": exc.message, "code": exc.code},
            )
        ctx_token = current_owner_code.set(valid)
        grant_token = current_two_factor_grant.set(ver.get("grant"))
        try:
            resp = await call_next(request)
            _apply_2fa_headers(resp, ver.get("grant"))
            return resp
        finally:
            current_two_factor_grant.reset(grant_token)
            current_owner_code.reset(ctx_token)
    return await call_next(request)


@app.middleware("http")
async def two_factor_grant_header_middleware(request: Request, call_next):
    """Capture the real bound server port and attach timed 2FA remaining-time headers."""
    srv = request.scope.get("server")
    if isinstance(srv, (tuple, list)) and len(srv) >= 2 and isinstance(srv[1], int):
        server_updater.set_bound_port(srv[1])
    request.state.two_factor_grant = None
    tok = current_two_factor_grant.set(None)
    try:
        response = await call_next(request)
        grant = getattr(request.state, "two_factor_grant", None) or current_two_factor_grant.get()
        _apply_2fa_headers(response, grant)
        return response
    finally:
        current_two_factor_grant.reset(tok)


# Mount Solution 2: Streamable HTTP MCP server at /mcp
app.mount("/mcp", mcp.streamable_http_app())


# ---------------------------------------------------------------------------
# WebSocket endpoint for Android client(s)
# ---------------------------------------------------------------------------
@app.post("/api/ws/ticket")
async def api_issue_ws_ticket(device: dict[str, Any] = Depends(require_device_credential)):
    """Issue a short-lived (30s), single-use ticket for connecting to /ws/device without secrets in query strings."""
    return code_store.issue_ws_ticket(device["device_id"])


@app.websocket("/ws/device")
async def ws_device(
    websocket: WebSocket,
    device_name: str = Query(default="Android Device"),
    ticket: str = Query(default=""),
):
    ip = _ws_client_ip(websocket)
    if not check_rate_limit(ip):
        # Accept then send a structured lockout error + WS close code 4029 so clients
        # can distinguish lockout from a bad credential (closing before accept yields HTTP 403).
        await websocket.accept()
        try:
            await websocket.send_json({
                "type": "auth_error",
                "code": "locked_out",
                "retry_after_seconds": 60,
                "message": "Locked out: too many failed authentication attempts. Retry in 60s.",
            })
        except Exception:
            pass
        await websocket.close(code=4029, reason="Locked out: too many failed attempts")
        return

    dev_rec = None
    if ticket.strip():
        dev_rec = code_store.consume_ws_ticket(ticket.strip())
    else:
        header_dev = websocket.headers.get("x-custroll-device-secret", "").strip()
        header_auth = websocket.headers.get("authorization", "")
        provided = header_dev or (header_auth[7:].strip() if header_auth.lower().startswith("bearer ") else "")
        lock_rem = get_code_lockout_remaining(provided)
        if lock_rem > 0:
            retry_sec = max(1, int(lock_rem))
            await websocket.accept()
            try:
                await websocket.send_json({
                    "type": "auth_error",
                    "code": "locked_out",
                    "retry_after_seconds": retry_sec,
                    "message": f"Locked out due to failed attempts. Retry in {retry_sec}s.",
                })
            except Exception:
                pass
            await websocket.close(code=4029, reason=f"Locked out ({retry_sec}s)")
            return
        dev_rec = code_store.verify_device_secret(provided)
        if not dev_rec:
            record_code_failure(provided)

    if not dev_rec:
        record_failed_attempt(ip)
        await websocket.close(code=4001, reason="Invalid or missing device credential / ticket")
        return

    owner_code = dev_rec["owner_code"]
    bound_device_id = dev_rec["device_id"]

    await websocket.accept()
    session = await hub.register(
        owner_code=owner_code,
        device_id=bound_device_id,
        device_name=device_name or dev_rec.get("label") or bound_device_id,
        websocket=websocket,
    )
    pending_update = server_updater.get_pending_update_notice(bound_device_id, current_version=APP_VERSION)
    if pending_update is not None:
        try:
            await websocket.send_json(pending_update)
            server_updater.mark_update_notice_delivered(bound_device_id)
        except Exception:
            pass
    try:
        while True:
            data = await websocket.receive_json()
            if isinstance(data, dict):
                if data.get("type") == "ping":
                    await websocket.send_json({"type": "pong"})
                else:
                    hub.handle_incoming(session, data)
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        await hub.unregister(owner_code, bound_device_id, websocket)


# ---------------------------------------------------------------------------
# Device Pairing, Agent Code Generation/Rotation, 2FA (Device-Only), Health
# ---------------------------------------------------------------------------
class PairDeviceReq(BaseModel):
    label: str = ""
    device_id: str = ""


class NewCodeReq(BaseModel):
    label: str = ""


class RotatePairingReq(BaseModel):
    current_pairing_secret: str = ""


@app.post("/api/devices/pair")
async def api_pair_device(request: Request, req: PairDeviceReq | None = None):
    """Pair a new device using the server pairing secret. Returns a long random device_secret and 8-char agent code."""
    ip = _client_ip(request)
    if not check_rate_limit(ip):
        raise HTTPException(status_code=429, detail="Too many invalid pairing attempts. Try again in 1 minute.")
    provided = _extract_pairing_secret(request)
    if not code_store.verify_pairing_secret(provided):
        record_failed_attempt(ip)
        raise HTTPException(status_code=401, detail="Invalid or missing server pairing secret")
    label = req.label if req else ""
    device_id = req.device_id if req else ""
    paired = code_store.pair_device(label=label, device_id=device_id)
    # Enable 2FA by default on newly paired devices
    two_factor_manager.set_enabled(paired["code"], True, device_id=paired["device_id"])
    audit_log.append(
        owner_code=paired["code"],
        device_id=paired["device_id"],
        client_ip=ip,
        agent_name=paired["label"],
        endpoint="POST /api/devices/pair",
        two_factor_decision="device_paired",
        status_code=200,
    )
    return {
        "code": paired["code"],
        "device_secret": paired["device_secret"],
        "device_id": paired["device_id"],
        "web_ui_url": f"{PUBLIC_BASE_URL}/control",
        "agent_guide_url": f"{PUBLIC_BASE_URL}/agent-guide",
        "mcp_url": f"{PUBLIC_BASE_URL}/mcp/",
        "note": "Keep device_secret private on this device. Give only the 8-character code to your AI agent.",
    }


@app.delete("/api/devices/{device_id}")
async def api_revoke_device(
    device_id: str,
    request: Request,
    device: dict[str, Any] = Depends(require_device_credential),
):
    """
    Revoke a paired device (device-credential only; a device may ONLY revoke itself):
    removes its device record, unbinds/revokes its code, kills its WS tickets,
    and disconnects any active WebSocket session.
    """
    if device["device_id"] != device_id:
        raise HTTPException(
            status_code=403,
            detail="A device credential may only revoke its own device record.",
        )
    revoked = code_store.revoke_device(device_id)
    if revoked is None:
        raise HTTPException(status_code=404, detail=f"Device '{device_id}' not found")
    revoked_owner = revoked["owner_code"]
    two_factor_manager.on_device_revoked(revoked_owner, device_id)
    if revoked_owner:
        for dev in list(hub.list_devices(revoked_owner)):
            if dev["device_id"] == device_id:
                try:
                    sess = hub.resolve_device(revoked_owner, device_id)
                    await sess.websocket.close(code=4003, reason="Device revoked")
                except Exception:
                    pass
    audit_log.append(
        owner_code=revoked_owner or device["owner_code"],
        device_id=device_id,
        client_ip=_client_ip(request),
        agent_name=device.get("label") or device["device_id"],
        endpoint=f"DELETE /api/devices/{device_id}",
        two_factor_decision="device_unpaired",
        status_code=200,
    )
    return {
        "ok": True,
        "revoked": True,
        "device_id": device_id,
        "code_revoked": revoked["code_revoked"],
        "tickets_killed": revoked["tickets_killed"],
    }


@app.post("/api/pairing/rotate")
async def api_rotate_pairing_secret(
    request: Request,
    req: RotatePairingReq | None = None,
    device: dict[str, Any] = Depends(require_device_credential),
):
    """
    Rotate the server pairing secret (requires BOTH a valid device credential AND
    the current server pairing secret via X-Custroll-Pairing-Secret or body
    `current_pairing_secret`), so one stolen device secret cannot lock out pairing.
    """
    ip = _client_ip(request)
    provided_pairing = (
        request.headers.get("x-custroll-pairing-secret", "").strip()
        or (req.current_pairing_secret.strip() if req else "")
    )
    if not code_store.verify_pairing_secret(provided_pairing):
        record_failed_attempt(ip)
        raise HTTPException(
            status_code=401,
            detail="Current server pairing secret is required (via X-Custroll-Pairing-Secret header or current_pairing_secret body field).",
        )
    rot = code_store.rotate_pairing_secret()
    new_secret = rot["pairing_secret"]
    audit_log.append(
        owner_code=device["owner_code"],
        device_id=device["device_id"],
        client_ip=ip,
        agent_name=device.get("label") or device["device_id"],
        endpoint="POST /api/pairing/rotate",
        two_factor_decision="pairing_secret_rotated",
        status_code=200,
        details={"env_updated": rot["env_updated"]},
    )
    resp: dict[str, Any] = {
        "ok": True,
        "pairing_secret": new_secret,
        "previous_invalidated": True,
        "env_updated": rot["env_updated"],
        "codes_file": str(code_store.path.resolve()),
    }
    if rot.get("warning"):
        resp["warning"] = rot["warning"]
    return resp


@app.post("/api/codes/new")
async def api_new_code(
    request: Request,
    req: NewCodeReq | None = None,
    device: dict[str, Any] = Depends(require_device_credential),
):
    """Mint a fresh 8-character agent code for an already-paired device (requires device credential)."""
    label = req.label if req else ""
    old_code, new_code = code_store.mint_code_for_device(device["device_id"], label=label)
    if old_code:
        two_factor_manager.on_code_rotated(old_code, new_code)
        for dev in list(hub.list_devices(old_code)):
            try:
                sess = hub.resolve_device(old_code, dev["device_id"])
                await sess.websocket.close(code=4002, reason="Code rotated")
            except Exception:
                pass
    audit_log.append(
        owner_code=new_code,
        device_id=device["device_id"],
        client_ip=_client_ip(request),
        agent_name=device.get("label") or device["device_id"],
        endpoint="POST /api/codes/new",
        two_factor_decision="code_rotated",
        status_code=200,
    )
    return {
        "code": new_code,
        "device_id": device["device_id"],
        "web_ui_url": f"{PUBLIC_BASE_URL}/control",
        "agent_guide_url": f"{PUBLIC_BASE_URL}/agent-guide",
        "mcp_url": f"{PUBLIC_BASE_URL}/mcp/",
        "note": "Give only this 8-character code to your AI agent. Devices are strictly isolated per code.",
    }


@app.post("/api/codes/rotate")
async def api_rotate_code(
    request: Request,
    device: dict[str, Any] = Depends(require_device_credential),
):
    """Create a brand-new 8-char agent code and revoke the old one (requires device credential)."""
    old_code, new_code = code_store.mint_code_for_device(device["device_id"])
    two_factor_manager.on_code_rotated(old_code, new_code)
    for dev in list(hub.list_devices(old_code)):
        try:
            sess = hub.resolve_device(old_code, dev["device_id"])
            await sess.websocket.close(code=4002, reason="Code rotated")
        except Exception:
            pass
    audit_log.append(
        owner_code=new_code,
        device_id=device["device_id"],
        client_ip=_client_ip(request),
        agent_name=device.get("label") or device["device_id"],
        endpoint="POST /api/codes/rotate",
        two_factor_decision="code_rotated",
        status_code=200,
    )
    return {"old_code": old_code, "code": new_code, "revoked": True}


class TwoFactorSettingsReq(BaseModel):
    enabled: bool
    device_id: str | None = None


class TwoFactorRespondReq(BaseModel):
    challenge_id: str
    decision: str
    duration_value: int | None = None
    duration_unit: str = ""


@app.get("/api/2fa/settings")
async def api_get_2fa_settings(
    device_id: str | None = None,
    device: dict[str, Any] = Depends(require_device_credential),
):
    owner_code = device["owner_code"]
    target_dev = device["device_id"]
    rules = two_factor_manager.list_rules(owner_code)
    return {
        "ok": True,
        "enabled": two_factor_manager.is_enabled(owner_code, target_dev),
        "device_id": target_dev,
        "rules_count": len(rules),
        "rules": rules,
    }


@app.post("/api/2fa/settings")
async def api_set_2fa_settings(
    req: TwoFactorSettingsReq,
    device: dict[str, Any] = Depends(require_device_credential),
):
    owner_code = device["owner_code"]
    target_dev = device["device_id"]
    two_factor_manager.set_enabled(owner_code, req.enabled, device_id=target_dev)
    hub.set_device_two_factor(owner_code, req.enabled, device_id=target_dev)
    return {
        "ok": True,
        "enabled": two_factor_manager.is_enabled(owner_code, target_dev),
        "device_id": target_dev,
    }


@app.post("/api/2fa/respond")
async def api_respond_2fa(
    req: TwoFactorRespondReq,
    device: dict[str, Any] = Depends(require_device_credential),
):
    owner_code = device["owner_code"]
    res = two_factor_manager.resolve_challenge(
        owner_code=owner_code,
        challenge_id=req.challenge_id,
        decision=req.decision,
        duration_value=req.duration_value,
        duration_unit=req.duration_unit,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Invalid 2FA response"))
    return res


@app.delete("/api/2fa/rules/{rule_key:path}")
async def api_revoke_single_2fa_rule(
    rule_key: str,
    device: dict[str, Any] = Depends(require_device_credential),
):
    """Revoke a single saved 2FA approval rule by rule_id or client IP (device-only)."""
    revoked = two_factor_manager.revoke_rule(device["owner_code"], rule_key)
    if not revoked:
        raise HTTPException(status_code=404, detail="Approval rule not found")
    return {"ok": True, "revoked": True, "rule_key": rule_key}


@app.post("/api/2fa/clear")
async def api_clear_2fa_rules(device: dict[str, Any] = Depends(require_device_credential)):
    cleared = two_factor_manager.clear_rules(device["owner_code"])
    return {"ok": True, "cleared": cleared}


@app.get("/api/2fa/status")
async def api_2fa_session_status(device: dict[str, Any] = Depends(require_device_credential)):
    """Device-only endpoint returning current 2FA state and active approval rules."""
    owner_code = device["owner_code"]
    target_dev = device["device_id"]
    rules = two_factor_manager.list_rules(owner_code)
    return {
        "ok": True,
        "enabled": two_factor_manager.is_enabled(owner_code, target_dev),
        "device_id": target_dev,
        "rules_count": len(rules),
        "rules": rules,
    }


@app.get("/api/audit")
async def api_get_audit_log(
    limit: int = Query(default=50, ge=1, le=200),
    device: dict[str, Any] = Depends(require_device_credential),
):
    """Return the last N append-only control audit entries for this paired device (device-only, keyed by device_id)."""
    entries = await audit_log.read_recent_async(device_id=device["device_id"], limit=limit)
    return {"ok": True, "count": len(entries), "entries": entries}


async def _evaluate_health_checks() -> tuple[bool, dict[str, dict[str, Any]]]:
    codes_ok, codes_msg = code_store.check_storage_health()
    audit_ok = audit_log.is_alive()
    updater_ok, updater_msg = server_updater.is_healthy()
    hub_ok = await hub.ping_health(timeout=1.0)
    mcp_ok = any(getattr(r, "path", "") == "/mcp" for r in app.routes)

    checks: dict[str, dict[str, Any]] = {
        "codes_store": {"ok": codes_ok, "detail": codes_msg},
        "audit_writer": {"ok": audit_ok, "detail": "alive" if audit_ok else "writer thread not alive"},
        "updater_task": {"ok": updater_ok, "detail": updater_msg},
        "device_hub": {"ok": hub_ok, "detail": "responsive" if hub_ok else "hub lock unresponsive"},
        "mcp_mount": {"ok": mcp_ok, "detail": "mounted" if mcp_ok else "/mcp mount missing"},
    }
    all_ok = all(c["ok"] for c in checks.values())
    return all_ok, checks


@app.get("/health")
async def health():
    all_ok, checks = await _evaluate_health_checks()
    if all_ok:
        boot_sentinel.clear_boot_sentinel(Path(__file__).resolve().parent)
        return {
            "status": "ok",
            "version": APP_VERSION,
            "connected_devices": hub.total_connected(),
            "isolation": "per-8-char-code",
            "mcp_endpoint": "/mcp/",
            "rest_endpoint": "/api",
            "web_ui": "/control",
            "landing_page": "/",
            "checks": checks,
            "auto_update": server_updater.status(),
        }
    failed = [name for name, c in checks.items() if not c["ok"]]
    return JSONResponse(
        status_code=503,
        content={
            "status": "unhealthy",
            "version": APP_VERSION,
            "failed_checks": failed,
            "checks": checks,
            "auto_update": server_updater.status(),
        },
    )


@app.get("/api/server/update/status")
async def api_server_update_status():
    """Return read-only status of the server's periodic source auto-updater."""
    return {"ok": True, **server_updater.status()}


@app.post("/api/server/update/check")
async def api_server_update_check(request: Request):
    """Trigger an immediate source update check (restricted to local loopback requests)."""
    peer = request.client.host if request.client else ""
    if peer not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Manual server update checks are only permitted from localhost.")
    return await server_updater.check_and_update(trigger_restart=True)


@app.delete("/api/server/update/bad-commits")
async def api_server_clear_bad_commits(
    request: Request,
    commit: str = Query(default=""),
):
    """Clear blacklisted commits from bad_commits.json (restricted to local loopback requests)."""
    peer = request.client.host if request.client else ""
    if peer not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Clearing bad commits is only permitted from localhost.")
    cleared = server_updater.clear_bad_commits(commit=commit)
    return {"ok": True, "cleared": cleared, "remaining": sorted(server_updater._load_bad_commits())}


def _read_version_name(filename: str, fallback: str) -> str:
    vf = Path(__file__).parent / filename
    if vf.exists():
        try:
            return str(json.loads(vf.read_text(encoding="utf-8")).get("version_name", fallback))
        except Exception:
            pass
    return fallback


def _serve_control_html() -> HTMLResponse:
    html_path = STATIC_DIR / "control.html"
    return HTMLResponse(
        content=html_path.read_text(encoding="utf-8"),
        headers={"X-Robots-Tag": "noindex, nofollow", "Cache-Control": "no-store"},
    )


@app.get("/")
async def landing_page(request: Request):
    html_path = STATIC_DIR / "landing.html"
    html = html_path.read_text(encoding="utf-8")
    html = html.replace("{{WINDOWS_VERSION}}", _read_version_name("windows_version.json", APP_VERSION))
    html = html.replace("{{ANDROID_VERSION}}", _read_version_name("version.json", APP_VERSION))
    html = html.replace("{{GITHUB_REPO}}", GITHUB_REPO)
    return HTMLResponse(content=html)


@app.get("/control")
async def hidden_control_ui(request: Request):
    ip = _client_ip(request)
    if not check_rate_limit(ip):
        raise HTTPException(status_code=429, detail="Too many invalid code attempts. Try again in 1 minute.")
    raw = _extract_code(request)
    if raw:
        lock_rem = get_code_lockout_remaining(raw)
        if lock_rem > 0:
            raise HTTPException(status_code=429, detail=f"Code temporarily locked. Retry in {int(lock_rem)}s.")
        valid = code_store.is_valid(raw)
        if not valid:
            record_failed_attempt(ip)
            record_code_failure(raw)
            raise HTTPException(status_code=401, detail="Invalid 8-character pairing code")
        await _enforce_2fa(request, valid)
    return _serve_control_html()


@app.get("/api/version")
async def api_version(request: Request):
    """Public version endpoint (redirects defaults to GitHub Releases)."""
    gh_apk_url = f"https://github.com/{GITHUB_REPO}/releases/latest/download/custroll.apk"
    ver_file = Path(__file__).parent / "version.json"
    if ver_file.exists():
        data = json.loads(ver_file.read_text(encoding="utf-8"))
        data.setdefault("apk_url", gh_apk_url)
        return data
    return {
        "version_code": 18,
        "version_name": APP_VERSION,
        "apk_url": gh_apk_url,
        "notes": "Custroll for Android — updates are delivered via GitHub Releases.",
    }


@app.get("/download/apk")
async def download_apk():
    apk_path = Path(__file__).parent / "custroll.apk"
    if not apk_path.exists():
        apk_path = Path(__file__).parent / "android-ai-bridge-debug.apk"
    if apk_path.exists():
        return FileResponse(
            path=str(apk_path),
            filename="custroll.apk",
            media_type="application/vnd.android.package-archive",
        )
    return RedirectResponse(
        url=f"https://github.com/{GITHUB_REPO}/releases/latest/download/custroll.apk",
        status_code=302,
    )


@app.get("/api/windows/version")
async def api_windows_version(request: Request):
    """Public version endpoint for Custroll Windows EXE (defaults to GitHub Releases)."""
    gh_exe_url = f"https://github.com/{GITHUB_REPO}/releases/latest/download/Custroll.exe"
    ver_file = Path(__file__).parent / "windows_version.json"
    if ver_file.exists():
        data = json.loads(ver_file.read_text(encoding="utf-8"))
        data.setdefault("exe_url", gh_exe_url)
        return data
    return {
        "version_code": 22,
        "version_name": APP_VERSION,
        "exe_url": gh_exe_url,
        "notes": "Custroll for Windows — updates are delivered via GitHub Releases.",
    }


@app.get("/download/windows")
async def download_windows_exe():
    exe_path = Path(__file__).parent / "Custroll.exe"
    if exe_path.exists():
        return FileResponse(
            path=str(exe_path),
            filename="Custroll.exe",
            media_type="application/octet-stream",
        )
    return RedirectResponse(
        url=f"https://github.com/{GITHUB_REPO}/releases/latest/download/Custroll.exe",
        status_code=302,
    )


@app.get("/agent-guide", response_class=PlainTextResponse)
async def agent_guide(request: Request, owner_code: str = Depends(require_code)):
    base = _public_base_url(request)
    grant = current_two_factor_grant.get()
    grant_banner = f"> {grant['notice']}\n\n" if grant and grant.get("notice") else ""
    guide = grant_banner + f"""# Custroll v{APP_VERSION} — Agent Control Guide

Base URL: {base}
Pairing Code: {owner_code}
Auth Header: Authorization: Bearer {owner_code} (never pass the code in URL query strings)

## Coordinate & Node ID Semantics (IMPORTANT)
- All coordinates (x, y) and bounds [left, top, right, bottom] are **raw device pixels**,
  origin **(0, 0) at top-left**, in the **current screen rotation**, **unscaled**.
- **Node IDs are positional per read** — they can shift whenever the screen updates. Always re-read `/api/screen` or `/api/tree` after an action; never cache node IDs across screens.
- `injected` reports whether Android accepted/dispatched the gesture or accessibility action; `changed` (`screen_changed`/`tree_changed`) is derived strictly from `screen_hash`; `delivered` is `true` whenever injected and not blocked by a touch-protected OS dialog; `effect` is `app_changed|ime_or_system_changed|no_change`.
- Call `GET /api/about` first to learn exact screen_width, screen_height, density_dpi, rotation, and capabilities.
- Prefer **text-first observation** (`GET /api/screen?format=text`, supports `&full=true` for full terminal buffers and `&filter=clickable|interactive` to reduce tokens) + **node clicks** (`POST /api/click`) + **deterministic waits** (`GET /api/wait`) over fixed sleeps and screenshots.
- `POST /api/type` automatically tries `ACTION_SET_TEXT` (with `text_after` read-back) -> `Clipboard + ACTION_PASTE` -> `IME key-node clicking` (for Termux/custom views) -> explicit error.

## Browser Control (No curl / API needed)
Open: {base}/control (enter your 8-character code in the page input — never pass it in the URL)

## REST API Reference
### Observation & Discovery (G2, G7)
- `GET {base}/api/about` — version, device model, SDK level, geometry, coordinate system, capabilities
- `GET {base}/api/devices` — connected devices under your code
- `GET {base}/api/screen?format=text` (or `json`, supports `&full=true`, `&filter=clickable|interactive|app`, `&exclude_packages=pkg1,pkg2`) — **PRIMARY**: foreground package, keyguard state, `ime_up`, focused node, window stack, `tree_generation`, and merged multi-window nodes with stable `key` and scroll extent (`more_below`/`more_above`)
- `GET {base}/api/find?text=Allow&exact=false` — find elements by text (bidi-stripped) and return stable `key`s, bounds, and match count
- `GET {base}/api/tree?format=text` (or `json`) — merged multi-window accessibility tree
- `GET {base}/api/state` (or `/api/foreground`) — foreground package, window stack, `keyguard_locked`, `ime_up`, rotation, `screen_hash`, `app_hash`, `tree_generation`
- `GET {base}/api/packages?q=termux` — check installed packages without launching them
- `GET {base}/api/device_info` — battery %, charging, network type, volumes, ringer mode, screen_on, keyguard, rotation, listener status
- `GET {base}/api/notifications?package=&q=&since_ms=0&limit=50` — recent/active Android notifications (alerts, messages; OTP/verification codes are automatically redacted as `[OTP_REDACTED]` for security) without pulling down the shade
- `GET {base}/api/toasts?package=&q=&since_ms=0&limit=50` — recent transient Android toasts
- `GET {base}/api/screenshot?raw=true&format=webp&grid=true` — fallback pixels when no accessibility items are visible; **by default (`grid=true`) overlays a labeled raw-pixel coordinate grid** so you can read exact `(x, y)` coordinates directly off the image without guessing or scaling! Pass `grid=false` for an unannotated image. Supports `&scale=0.5`, `&region=0,0,1080,600`, and returns `scale_x` / `scale_y` (and `X-Scale-X` / `X-Scale-Y` headers when `raw=true`). Any write action also accepts `"thumbnail": true` for an inline scaled thumbnail (with a red tap-marker crosshair on `/api/tap`).

### Deterministic Waits (G3 — stop using fixed sleeps!)
- `GET {base}/api/wait?until=idle&idle_ms=500&timeout_ms=3000`
- `GET {base}/api/wait?until=text&value=Allow&timeout_ms=8000`
- `GET {base}/api/wait?until=text_gone&value=Loading&timeout_ms=8000`
- `GET {base}/api/wait?until=screen_change&since=<screen_hash>&timeout_ms=8000`
- `GET {base}/api/wait?until=package&value=com.termux&timeout_ms=8000`
- `GET {base}/api/wait?until=notification&value=code&timeout_ms=15000` (or `until=toast`, use `value=*` for any)

### Actions, Text, Clipboard, Scrolling & File Opening (G1, G4)
- `POST {base}/api/click` — `{{"key": "...", "text": "Allow", "index": 0, "node_id": 5, "window_id": 42, "tree_generation": 3}}` (strictly enforces `tree_generation` before resolving; returns HTTP 409 `stale_node` on any mismatch, `effect: app_changed|ime_or_system_changed|no_change`, and `fallback_used`)
- `POST {base}/api/tap` — `{{"x": 540, "y": 1200, "coord_space": "raw|image|normalized", "long_click": false, "thumbnail": true, "tree_generation": 3}}` (supports raw device pixels matching the screenshot grid, `image` pixels of the last screenshot auto-scaled + region-offset, or `normalized` 0..1000 / 0..1)
- `POST {base}/api/type` — `{{"text": "hello", "key": "...", "node_id": 2, "tree_generation": 3, "clear_first": true, "submit": false, "clear_clipboard": false}}` (strictly enforces `tree_generation` even without target; verified `ACTION_SET_TEXT` -> `Clipboard + PASTE` -> `IME key nodes` -> HTTP 422 `input_rejected`)
- `POST {base}/api/clipboard` (`{{"text": "..."}}` or `{{"clear": true}}`) | `GET {base}/api/clipboard` | `DELETE {base}/api/clipboard`
- `POST {base}/api/paste` — `{{"key": "...", "node_id": 2, "tree_generation": 3}}`
- `POST {base}/api/scroll_until` — `{{"text": "Settings", "direction": "down", "max_scrolls": 10}}`
- `POST {base}/api/open` — `{{"path": "Download/Custroll/app.apk"}}` (opens via Android `ACTION_VIEW` with normal human confirmation)
- `POST {base}/api/open_url` — `{{"url": "https://example.com", "package": ""}}` (opens any URL or deep link via `ACTION_VIEW`)
- `POST {base}/api/swipe` — `{{"start_x": 540, "start_y": 1600, "end_x": 540, "end_y": 400, "duration_ms": 300, "tree_generation": 3}}`
- `POST {base}/api/hold_and_drag` — `{{"start_x": 960, "start_y": 2150, "end_x": 960, "end_y": 1700, "hold_ms": 600, "move_ms": 350, "tree_generation": 3}}`
- `POST {base}/api/gesture` — continuous `points` or simultaneous multi-finger `strokes` (supports optional `tree_generation`)
- `POST {base}/api/action` — `{{"action": "home|back|recents|notifications|quick_settings|scroll_down|scroll_up", "tree_generation": 3}}`
- `POST {base}/api/launch` — `{{"package_or_name": "com.termux"}}`

### Batch Sequencing (G5 — one round trip)
- `POST {base}/api/batch` — `{{"ops": [{{"launch": "com.termux"}}, {{"wait": {{"until": "package", "value": "com.termux", "timeout_ms": 5000}}}}, {{"clipboard": "ls -la"}}, {{"paste": true}}, {{"key": "ENTER"}}], "tree_generation": 3, "stop_on_failure": true}}`

### Recoverability (G6)
- `POST {base}/api/reset` — dismiss notification shade / transient UI and return Home
- `POST {base}/api/key` — `{{"key": "ENTER", "tree_generation": 3}}` or `{{"keys": ["CTRL", "C"], "tree_generation": 3}}`
- `POST {base}/api/force-stop` — `{{"package": "com.example.app", "open_settings": false}}`

### Agent Incoming Calls (Rings Phone & Plays Audio / TTS When Answered)
- `POST {base}/api/call` — `{{"caller_name": "Your AI Agent", "message": "Your build is ready!", "audio_base64": "...", "audio_url": "...", "delay_seconds": 0, "at": "", "ring_timeout_s": 35, "wait_for_answer": true}}` (rings the phone like a real incoming call; when answered, plays agent audio or speaks `message` via TTS; supports scheduling via `delay_seconds` or ISO-8601 `at`)
- `POST {base}/api/call/audio` — multipart upload (`-F "file=@voice.mp3" -F "caller_name=AI Agent" -F "delay_seconds=0"`)
- `GET {base}/api/calls` — list scheduled and recent calls
- `DELETE {base}/api/calls/{{call_id}}` — cancel a scheduled call or hang up an active call

### Two-Way File Relay (Auto-Deleting Cache)
- `POST {base}/api/files/upload` — `curl -X POST -H "Authorization: Bearer {owner_code}" -F "file=@file.pdf" "{base}/api/files/upload"` (saved to `Downloads/Custroll/` and immediately deleted from server)
- `GET {base}/api/files/list?subdir=Custroll&q=&limit=50` — list files in phone Downloads
- `POST {base}/api/files/pull` — `{{"path": "Download/Custroll/file.pdf", "raw": false}}` (phone uploads to temporary cache, server returns bytes/base64 and deletes immediately)

## MCP Endpoint (OpenClaw, Hermes, Claude, Cursor)
Streamable HTTP URL: {base}/mcp/
Header: Authorization: Bearer {owner_code}
"""
    return PlainTextResponse(content=guide)


# ---------------------------------------------------------------------------
# REST API Models & Routes (G1-G7, strictly isolated per owner_code)
# ---------------------------------------------------------------------------
class ClickReq(BaseModel):
    node_id: int | None = None
    key: str = ""
    text: str = ""
    index: int | None = None
    exact: bool = False
    filter: str = ""
    package: str = ""
    window_id: int | None = None
    tree_generation: int | None = None
    long_click: bool = False
    fast: bool = False
    verify: bool = True
    thumbnail: bool = False
    thumbnail_scale: float = Field(default=0.35, ge=0.1, le=0.9)
    thumbnail_quality: int = Field(default=55, ge=10, le=95)
    timeout_ms: int = Field(default=20000, ge=500, le=60000)
    device_id: str | None = None


class TapReq(BaseModel):
    x: float
    y: float
    coord_space: str = "raw"  # "raw" | "image" | "normalized"
    tree_generation: int | None = None
    long_click: bool = False
    fast: bool = False
    verify: bool = True
    thumbnail: bool = False
    thumbnail_scale: float = Field(default=0.35, ge=0.1, le=0.9)
    thumbnail_quality: int = Field(default=55, ge=10, le=95)
    device_id: str | None = None


class TypeReq(BaseModel):
    text: str
    node_id: int | None = None
    key: str = ""
    tree_generation: int | None = None
    clear_first: bool = True
    submit: bool = False
    clear_clipboard: bool = False
    fast: bool = False
    verify: bool = True
    thumbnail: bool = False
    thumbnail_scale: float = Field(default=0.35, ge=0.1, le=0.9)
    thumbnail_quality: int = Field(default=55, ge=10, le=95)
    timeout_ms: int = Field(default=20000, ge=500, le=60000)
    device_id: str | None = None


class ClipboardReq(BaseModel):
    text: str = ""
    clear: bool = False
    device_id: str | None = None


class PasteReq(BaseModel):
    node_id: int | None = None
    key: str = ""
    tree_generation: int | None = None
    fast: bool = False
    verify: bool = True
    thumbnail: bool = False
    thumbnail_scale: float = Field(default=0.35, ge=0.1, le=0.9)
    thumbnail_quality: int = Field(default=55, ge=10, le=95)
    device_id: str | None = None


class OpenFileReq(BaseModel):
    path: str
    mime_type: str = ""
    device_id: str | None = None


class OpenUrlReq(BaseModel):
    url: str
    package: str = ""
    tree_generation: int | None = None
    fast: bool = False
    verify: bool = True
    thumbnail: bool = False
    thumbnail_scale: float = Field(default=0.35, ge=0.1, le=0.9)
    thumbnail_quality: int = Field(default=55, ge=10, le=95)
    device_id: str | None = None


class PullFileReq(BaseModel):
    path: str
    max_bytes: int = Field(default=25 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    raw: bool = False
    device_id: str | None = None


class CallReq(BaseModel):
    caller_name: str = "Custroll AI Agent"
    message: str = ""
    audio_base64: str = ""
    audio_filename: str = "agent_voice.mp3"
    audio_mime_type: str = "audio/mpeg"
    audio_url: str = ""
    language: str = ""
    speech_rate: float = Field(default=1.0, ge=0.5, le=2.0)
    ring_timeout_s: int = Field(default=35, ge=5, le=120)
    wait_for_answer: bool = True
    auto_hang_up: bool = True
    delay_seconds: float = Field(default=0.0, ge=0.0, le=604800.0)
    at: str = ""
    device_id: str | None = None


class ScrollUntilReq(BaseModel):
    text: str = ""
    key: str = ""
    direction: str = Field(default="down", pattern="^(down|up)$")
    max_scrolls: int = Field(default=10, ge=1, le=30)
    device_id: str | None = None


class SwipeReq(BaseModel):
    start_x: int
    start_y: int
    end_x: int
    end_y: int
    duration_ms: int = Field(default=300, ge=50, le=3000)
    tree_generation: int | None = None
    thumbnail: bool = False
    thumbnail_scale: float = Field(default=0.35, ge=0.1, le=0.9)
    thumbnail_quality: int = Field(default=55, ge=10, le=95)
    device_id: str | None = None


class ActionReq(BaseModel):
    action: str
    tree_generation: int | None = None
    thumbnail: bool = False
    thumbnail_scale: float = Field(default=0.35, ge=0.1, le=0.9)
    thumbnail_quality: int = Field(default=55, ge=10, le=95)
    device_id: str | None = None


class KeyReq(BaseModel):
    key: str = ""
    keys: list[str] | None = None
    tree_generation: int | None = None
    fast: bool = False
    verify: bool = True
    thumbnail: bool = False
    thumbnail_scale: float = Field(default=0.35, ge=0.1, le=0.9)
    thumbnail_quality: int = Field(default=55, ge=10, le=95)
    device_id: str | None = None


class ForceStopReq(BaseModel):
    package: str
    open_settings: bool = False
    device_id: str | None = None


class LaunchReq(BaseModel):
    package_or_name: str
    timeout_ms: int = Field(default=20000, ge=500, le=60000)
    device_id: str | None = None


class HoldAndDragReq(BaseModel):
    start_x: int
    start_y: int
    end_x: int
    end_y: int
    hold_ms: int = Field(default=600, ge=50, le=5000)
    move_ms: int = Field(default=350, ge=50, le=5000)
    end_hold_ms: int = Field(default=0, ge=0, le=5000)
    tree_generation: int | None = None
    thumbnail: bool = False
    thumbnail_scale: float = Field(default=0.35, ge=0.1, le=0.9)
    thumbnail_quality: int = Field(default=55, ge=10, le=95)
    device_id: str | None = None


class GestureReq(BaseModel):
    points: list[dict[str, Any]] | None = None
    strokes: list[list[dict[str, Any]]] | None = None
    duration_ms: int = Field(default=400, ge=50, le=5000)
    tree_generation: int | None = None
    thumbnail: bool = False
    thumbnail_scale: float = Field(default=0.35, ge=0.1, le=0.9)
    thumbnail_quality: int = Field(default=55, ge=10, le=95)
    device_id: str | None = None


class BatchReq(BaseModel):
    ops: list[dict[str, Any]]
    stop_on_failure: bool = True
    tree_generation: int | None = None
    device_id: str | None = None


class UploadBase64Req(BaseModel):
    filename: str
    content_base64: str
    mime_type: str = "application/octet-stream"
    device_id: str | None = None


_ERROR_STATUS_MAP = {
    "stale_node": 409,
    "stale_key": 409,
    "ambiguous": 409,
    "busy": 409,
    "node_gone": 404,
    "not_found": 404,
    "clipboard_restricted": 403,
    "blocked": 403,
    "not_editable": 422,
    "input_rejected": 422,
    "invalid_params": 422,
    "no_handler": 422,
    "unsupported": 501,
    "download_failed": 502,
    "no_window": 503,
    "service_disabled": 503,
    "timeout": 504,
    "clipboard_error": 500,
    "storage_error": 500,
    "screenshot_failed": 500,
    "internal_error": 500,
}


def _structured_error_response(res: dict[str, Any]) -> JSONResponse:
    raw_err = res.get("error")
    if isinstance(raw_err, dict):
        code = str(raw_err.get("code") or "device_error")
        err_obj = {
            "code": code,
            "message": str(raw_err.get("message") or "Device command failed."),
        }
        if raw_err.get("hint"):
            err_obj["hint"] = str(raw_err["hint"])
    else:
        code = "device_error"
        err_obj = {"code": code, "message": str(raw_err or "Device command failed.")}
    status = _ERROR_STATUS_MAP.get(code, 400)
    body: dict[str, Any] = {"ok": False, "error": err_obj}
    if "data" in res:
        body["data"] = res["data"]
    return JSONResponse(status_code=status, content=body)


async def _run_device_cmd(
    owner_code: str,
    command: str,
    params: dict[str, Any],
    device_id: str | None = None,
    timeout: float = 20.0,
) -> dict[str, Any] | JSONResponse:
    try:
        res = await hub.send_command(
            owner_code=owner_code,
            command=command,
            params=params,
            device_id=device_id,
            timeout=timeout,
        )
    except PermissionError as exc:
        return JSONResponse(status_code=403, content={"ok": False, "error": {"code": "forbidden", "message": str(exc)}})
    except LookupError as exc:
        return JSONResponse(status_code=503, content={"ok": False, "error": {"code": "no_device", "message": str(exc)}})
    except TimeoutError as exc:
        return JSONResponse(status_code=504, content={"ok": False, "error": {"code": "timeout", "message": str(exc)}})
    except ConnectionError as exc:
        return JSONResponse(status_code=502, content={"ok": False, "error": {"code": "disconnected", "message": str(exc)}})

    if isinstance(res, dict) and not res.get("ok", False):
        return _structured_error_response(res)
    return res


def _attach_thumb_params(params: dict[str, Any], req: Any) -> None:
    if getattr(req, "thumbnail", False):
        params["thumbnail"] = True
        params["thumbnail_scale"] = req.thumbnail_scale
        params["thumbnail_quality"] = req.thumbnail_quality


@app.get("/api/devices")
async def api_devices(owner_code: str = Depends(require_code)):
    return attach_grant_if_timed({"code": owner_code, "devices": hub.list_devices(owner_code)})


@app.get("/api/about")
async def api_about(device_id: str | None = None, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(owner_code, "about", {}, device_id=device_id)


@app.get("/api/device_info")
async def api_device_info(device_id: str | None = None, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(owner_code, "device_info", {}, device_id=device_id)


@app.get("/api/notifications")
async def api_notifications(
    package: str = Query(default=""),
    q: str = Query(default=""),
    since_ms: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    device_id: str | None = None,
    owner_code: str = Depends(require_code),
):
    return await _run_device_cmd(
        owner_code,
        "notifications",
        {"package": package, "q": q, "since_ms": since_ms, "limit": limit},
        device_id=device_id,
    )


@app.get("/api/toasts")
async def api_toasts(
    package: str = Query(default=""),
    q: str = Query(default=""),
    since_ms: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=50),
    device_id: str | None = None,
    owner_code: str = Depends(require_code),
):
    return await _run_device_cmd(
        owner_code,
        "toasts",
        {"package": package, "q": q, "since_ms": since_ms, "limit": limit},
        device_id=device_id,
    )


@app.get("/api/state")
@app.get("/api/foreground")
async def api_state(device_id: str | None = None, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(owner_code, "state", {}, device_id=device_id)


@app.get("/api/packages")
async def api_packages(
    q: str = Query(default=""),
    device_id: str | None = None,
    owner_code: str = Depends(require_code),
):
    return await _run_device_cmd(owner_code, "packages", {"q": q}, device_id=device_id)


@app.get("/api/find")
async def api_find(
    text: str = Query(..., min_length=1),
    exact: bool = Query(default=False),
    filter: str = Query(default="", pattern="^(|clickable|interactive|app)$"),
    package: str = Query(default=""),
    exclude_packages: str = Query(default=""),
    device_id: str | None = None,
    owner_code: str = Depends(require_code),
):
    return await _run_device_cmd(
        owner_code,
        "find",
        {
            "text": text,
            "exact": exact,
            "filter": filter,
            "package": package,
            "exclude_packages": exclude_packages,
        },
        device_id=device_id,
    )


@app.get("/api/screen")
async def api_screen(
    device_id: str | None = None,
    format: str = Query(default="text", pattern="^(json|text)$"),
    full: bool = Query(default=False),
    filter: str = Query(default="", pattern="^(|clickable|interactive|app)$"),
    exclude_packages: str = Query(default=""),
    owner_code: str = Depends(require_code),
):
    res = await _run_device_cmd(
        owner_code,
        "screen",
        {"full": full, "filter": filter, "exclude_packages": exclude_packages},
        device_id=device_id,
    )
    if isinstance(res, JSONResponse):
        return res
    if format == "text":
        return PlainTextResponse(content=_format_tree_text(res))
    return res


@app.get("/api/tree")
async def api_tree(
    device_id: str | None = None,
    format: str = Query(default="json", pattern="^(json|text)$"),
    full: bool = Query(default=False),
    filter: str = Query(default="", pattern="^(|clickable|interactive|app)$"),
    exclude_packages: str = Query(default=""),
    owner_code: str = Depends(require_code),
):
    res = await _run_device_cmd(
        owner_code,
        "get_tree",
        {"full": full, "filter": filter, "exclude_packages": exclude_packages},
        device_id=device_id,
    )
    if isinstance(res, JSONResponse):
        return res
    if format == "text":
        return PlainTextResponse(content=_format_tree_text(res))
    return res


@app.get("/api/wait")
async def api_wait(
    until: str = Query(default="idle", pattern="^(idle|text|text_gone|screen_change|package|notification|toast)$"),
    value: str = Query(default=""),
    since: str = Query(default=""),
    package: str = Query(default=""),
    since_ms: int = Query(default=0, ge=0),
    timeout_ms: int = Query(default=5000, ge=100, le=30000),
    idle_ms: int = Query(default=500, ge=100, le=5000),
    device_id: str | None = None,
    owner_code: str = Depends(require_code),
):
    return await _run_device_cmd(
        owner_code,
        "wait",
        {
            "until": until,
            "value": value,
            "since": since,
            "package": package,
            "since_ms": since_ms,
            "timeout_ms": timeout_ms,
            "idle_ms": idle_ms,
        },
        device_id=device_id,
        timeout=(timeout_ms / 1000.0) + 10.0,
    )


@app.get("/api/screenshot")
async def api_screenshot(
    device_id: str | None = None,
    quality: int = Query(default=75, ge=10, le=100),
    max_width: int = Query(default=1080, ge=160, le=2160),
    scale: float = Query(default=0.0, ge=0.0, le=1.0),
    region: str = Query(default=""),
    format: str = Query(default="jpeg", pattern="^(jpeg|webp)$"),
    grid: bool = Query(default=True),
    raw: bool = Query(default=False),
    owner_code: str = Depends(require_code),
):
    res = await _run_device_cmd(
        owner_code,
        "screenshot",
        {
            "quality": quality,
            "max_width": max_width,
            "scale": scale,
            "region": region,
            "format": format,
            "grid": grid,
        },
        device_id=device_id,
        timeout=25.0,
    )
    if isinstance(res, JSONResponse):
        return res
    if raw:
        data = res.get("data", {})
        img_bytes = base64.b64decode(data.get("image_base64", ""))
        mime = data.get("mime_type", "image/jpeg")
        resp_headers = {
            "X-Screen-Width": str(data.get("screen_width", 0)),
            "X-Screen-Height": str(data.get("screen_height", 0)),
            "X-Image-Width": str(data.get("image_width", 0)),
            "X-Image-Height": str(data.get("image_height", 0)),
            "X-Scale-X": str(data.get("scale_x", 1.0)),
            "X-Scale-Y": str(data.get("scale_y", 1.0)),
        }
        return Response(content=img_bytes, media_type=mime, headers=resp_headers)
    return res


@app.post("/api/click")
async def api_click(req: ClickReq, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {
        "long_click": req.long_click,
        "exact": req.exact,
        "fast": req.fast,
        "verify": req.verify,
    }
    if req.node_id is not None:
        params["node_id"] = req.node_id
    if req.key:
        params["key"] = req.key
    if req.text:
        params["text"] = req.text
    if req.filter:
        params["filter"] = req.filter
    if req.package:
        params["package"] = req.package
    if req.index is not None:
        params["index"] = req.index
    if req.window_id is not None:
        params["window_id"] = req.window_id
    if req.tree_generation is not None:
        params["tree_generation"] = req.tree_generation
    _attach_thumb_params(params, req)
    return await _run_device_cmd(
        owner_code,
        "click",
        params,
        device_id=req.device_id,
        timeout=req.timeout_ms / 1000.0,
    )


@app.post("/api/tap")
async def api_tap(req: TapReq, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {
        "x": req.x,
        "y": req.y,
        "coord_space": req.coord_space,
        "long_click": req.long_click,
        "fast": req.fast,
        "verify": req.verify,
    }
    if req.tree_generation is not None:
        params["tree_generation"] = req.tree_generation
    _attach_thumb_params(params, req)
    return await _run_device_cmd(owner_code, "tap", params, device_id=req.device_id)


@app.post("/api/type")
async def api_type(req: TypeReq, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {
        "text": req.text,
        "clear_first": req.clear_first,
        "submit": req.submit,
        "clear_clipboard": req.clear_clipboard,
        "fast": req.fast,
        "verify": req.verify,
    }
    if req.node_id is not None:
        params["node_id"] = req.node_id
    if req.key:
        params["key"] = req.key
    if req.tree_generation is not None:
        params["tree_generation"] = req.tree_generation
    _attach_thumb_params(params, req)
    return await _run_device_cmd(
        owner_code,
        "type",
        params,
        device_id=req.device_id,
        timeout=req.timeout_ms / 1000.0,
    )


@app.post("/api/clipboard")
async def api_clipboard_set(req: ClipboardReq, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(
        owner_code,
        "clipboard_set",
        {"text": req.text, "clear": req.clear},
        device_id=req.device_id,
    )


@app.get("/api/clipboard")
async def api_clipboard_get(device_id: str | None = None, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(owner_code, "clipboard_get", {}, device_id=device_id)


@app.delete("/api/clipboard")
async def api_clipboard_clear(device_id: str | None = None, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(owner_code, "clipboard_clear", {}, device_id=device_id)


@app.post("/api/paste")
async def api_paste(req: PasteReq | None = None, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {}
    dev = None
    if req is not None:
        params["fast"] = req.fast
        params["verify"] = req.verify
        if req.node_id is not None:
            params["node_id"] = req.node_id
        if req.key:
            params["key"] = req.key
        if req.tree_generation is not None:
            params["tree_generation"] = req.tree_generation
        _attach_thumb_params(params, req)
        dev = req.device_id
    return await _run_device_cmd(owner_code, "paste", params, device_id=dev)


@app.post("/api/open")
async def api_open_file(req: OpenFileReq, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(
        owner_code,
        "open_file",
        {"path": req.path, "mime_type": req.mime_type},
        device_id=req.device_id,
    )


@app.post("/api/open_url")
async def api_open_url(req: OpenUrlReq, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {
        "url": req.url,
        "package": req.package,
        "fast": req.fast,
        "verify": req.verify,
    }
    if req.tree_generation is not None:
        params["tree_generation"] = req.tree_generation
    _attach_thumb_params(params, req)
    return await _run_device_cmd(owner_code, "open_url", params, device_id=req.device_id)


@app.post("/api/scroll_until")
async def api_scroll_until(req: ScrollUntilReq, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(
        owner_code,
        "scroll_until",
        {
            "text": req.text,
            "key": req.key,
            "direction": req.direction,
            "max_scrolls": req.max_scrolls,
        },
        device_id=req.device_id,
        timeout=45.0,
    )


@app.post("/api/batch")
async def api_batch(req: BatchReq, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {"ops": req.ops, "stop_on_failure": req.stop_on_failure}
    if req.tree_generation is not None:
        params["tree_generation"] = req.tree_generation
    return await _run_device_cmd(
        owner_code,
        "batch",
        params,
        device_id=req.device_id,
        timeout=60.0,
    )


@app.post("/api/key")
async def api_key(req: KeyReq, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {"fast": req.fast, "verify": req.verify}
    if req.keys:
        params["keys"] = req.keys
    elif req.key:
        params["key"] = req.key
    if req.tree_generation is not None:
        params["tree_generation"] = req.tree_generation
    _attach_thumb_params(params, req)
    return await _run_device_cmd(owner_code, "key", params, device_id=req.device_id)


@app.post("/api/reset")
async def api_reset(device_id: str | None = None, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(owner_code, "reset", {}, device_id=device_id)


@app.post("/api/force-stop")
async def api_force_stop(req: ForceStopReq, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(
        owner_code,
        "force_stop",
        {"package": req.package, "open_settings": req.open_settings},
        device_id=req.device_id,
    )


@app.post("/api/swipe")
async def api_swipe(req: SwipeReq, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {
        "start_x": req.start_x,
        "start_y": req.start_y,
        "end_x": req.end_x,
        "end_y": req.end_y,
        "duration_ms": req.duration_ms,
    }
    if req.tree_generation is not None:
        params["tree_generation"] = req.tree_generation
    _attach_thumb_params(params, req)
    return await _run_device_cmd(owner_code, "swipe", params, device_id=req.device_id)


@app.post("/api/action")
async def api_action(req: ActionReq, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {"action": req.action}
    if req.tree_generation is not None:
        params["tree_generation"] = req.tree_generation
    _attach_thumb_params(params, req)
    return await _run_device_cmd(owner_code, "action", params, device_id=req.device_id)


@app.post("/api/launch")
async def api_launch(req: LaunchReq, owner_code: str = Depends(require_code)):
    return await _run_device_cmd(
        owner_code,
        "launch",
        {"package_or_name": req.package_or_name},
        device_id=req.device_id,
        timeout=req.timeout_ms / 1000.0,
    )


@app.post("/api/hold_and_drag")
async def api_hold_and_drag(req: HoldAndDragReq, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {
        "start_x": req.start_x,
        "start_y": req.start_y,
        "end_x": req.end_x,
        "end_y": req.end_y,
        "hold_ms": req.hold_ms,
        "move_ms": req.move_ms,
        "end_hold_ms": req.end_hold_ms,
    }
    if req.tree_generation is not None:
        params["tree_generation"] = req.tree_generation
    _attach_thumb_params(params, req)
    return await _run_device_cmd(owner_code, "hold_and_drag", params, device_id=req.device_id, timeout=25.0)


@app.post("/api/gesture")
async def api_gesture(req: GestureReq, owner_code: str = Depends(require_code)):
    params: dict[str, Any] = {"duration_ms": req.duration_ms}
    if req.points is not None:
        params["points"] = req.points
    if req.strokes is not None:
        params["strokes"] = req.strokes
    if req.tree_generation is not None:
        params["tree_generation"] = req.tree_generation
    _attach_thumb_params(params, req)
    return await _run_device_cmd(owner_code, "gesture", params, device_id=req.device_id, timeout=25.0)


@app.post("/api/files/upload")
async def api_upload_file(
    request: Request,
    file: UploadFile = File(...),
    device_id: str | None = Form(default=None),
    owner_code: str = Depends(require_code),
):
    """Upload a file to the temporary relay cache; phone downloads it and server deletes it immediately."""
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(content) > 50 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File too large (max 50 MB)")

    cached = file_cache.put(
        owner_code=owner_code,
        filename=file.filename or "file.bin",
        content=content,
        mime_type=file.content_type or "application/octet-stream",
    )
    base = _public_base_url(request)
    fetch_url = f"{base}/api/files/fetch/{cached.file_id}"
    try:
        res = await _run_device_cmd(
            owner_code,
            "receive_file",
            {
                "file_id": cached.file_id,
                "filename": cached.filename,
                "mime_type": cached.mime_type,
                "size_bytes": cached.size_bytes,
                "fetch_url": fetch_url,
            },
            device_id=device_id,
            timeout=60.0,
        )
        file_cache.delete(cached.file_id)
        return res
    except Exception:
        file_cache.delete(cached.file_id)
        raise


@app.post("/api/files/upload_base64")
async def api_upload_file_base64(
    request: Request,
    req: UploadBase64Req,
    owner_code: str = Depends(require_code),
):
    try:
        content = base64.b64decode(req.content_base64)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid base64: {exc}") from exc
    if not content:
        raise HTTPException(status_code=400, detail="File content is empty")
    if len(content) > 50 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File too large (max 50 MB)")

    cached = file_cache.put(
        owner_code=owner_code,
        filename=req.filename,
        content=content,
        mime_type=req.mime_type,
    )
    base = _public_base_url(request)
    fetch_url = f"{base}/api/files/fetch/{cached.file_id}"
    try:
        res = await _run_device_cmd(
            owner_code,
            "receive_file",
            {
                "file_id": cached.file_id,
                "filename": cached.filename,
                "mime_type": cached.mime_type,
                "size_bytes": cached.size_bytes,
                "fetch_url": fetch_url,
            },
            device_id=req.device_id,
            timeout=60.0,
        )
        file_cache.delete(cached.file_id)
        return res
    except Exception:
        file_cache.delete(cached.file_id)
        raise


@app.get("/api/files/fetch/{file_id}")
async def api_fetch_cached_file(file_id: str, device: dict[str, Any] = Depends(require_device_credential)):
    """One-time download endpoint for the paired device (authenticated via device credential header)."""
    popped = file_cache.pop_for_owner(file_id, device["owner_code"])
    if popped is None:
        raise HTTPException(status_code=404, detail="Cached file not found or already deleted")
    item, data = popped
    return Response(
        content=data,
        media_type=item.mime_type,
        headers={"Content-Disposition": f'attachment; filename="{item.filename}"'},
    )

@app.get("/api/files/list")
async def api_list_files(
    subdir: str = Query(default=""),
    q: str = Query(default=""),
    limit: int = Query(default=50, ge=1, le=200),
    device_id: str | None = None,
    owner_code: str = Depends(require_code),
):
    """List files in the paired Android phone's Downloads directory."""
    return await _run_device_cmd(
        owner_code,
        "list_files",
        {"subdir": subdir, "q": q, "limit": limit},
        device_id=device_id,
    )


@app.post("/api/files/push/{transfer_id}")
async def api_push_cached_file(
    transfer_id: str,
    request: Request,
    device: dict[str, Any] = Depends(require_device_credential),
):
    """One-time upload endpoint used by the paired device to fulfill /api/files/pull."""
    data = await request.body()
    if len(data) > 50 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File too large (max 50 MB)")
    filename = request.headers.get("x-filename", "file.bin")
    mime_type = request.headers.get("x-mime-type") or request.headers.get("content-type") or "application/octet-stream"
    item = file_cache.complete_pull(transfer_id, device["owner_code"], filename, data, mime_type)
    if item is None:
        raise HTTPException(status_code=404, detail="Transfer slot not found or expired")
    return {"ok": True, "size_bytes": item.size_bytes}


@app.post("/api/files/pull")
async def api_pull_file(
    request: Request,
    req: PullFileReq,
    owner_code: str = Depends(require_code),
):
    """Pull a file from the paired Android phone's Downloads via the auto-deleting relay cache."""
    transfer_id = file_cache.reserve_pull(owner_code)
    base = _public_base_url(request)
    push_url = f"{base}/api/files/push/{transfer_id}"
    try:
        res = await _run_device_cmd(
            owner_code,
            "pull_file",
            {
                "path": req.path,
                "push_url": push_url,
                "max_bytes": req.max_bytes,
            },
            device_id=req.device_id,
            timeout=60.0,
        )
        if isinstance(res, JSONResponse):
            return res
        popped = file_cache.pop_for_owner(transfer_id, owner_code)
        if popped is None:
            return JSONResponse(
                status_code=502,
                content={"ok": False, "error": {"code": "download_failed", "message": "Phone did not complete file upload to relay."}},
            )
        item, data = popped
        if req.raw:
            return Response(
                content=data,
                media_type=item.mime_type,
                headers={
                    "Content-Disposition": f'attachment; filename="{item.filename}"',
                    "X-File-Size": str(len(data)),
                },
            )
        meta = res.get("data", {}) if isinstance(res, dict) else {}
        return {
            "ok": True,
            "data": {
                "filename": item.filename,
                "path": meta.get("path", req.path),
                "mime_type": item.mime_type,
                "size_bytes": len(data),
                "content_base64": base64.b64encode(data).decode("ascii"),
                "auto_deleted_verified": True,
            },
        }
    finally:
        file_cache.delete(transfer_id)

# ---------------------------------------------------------------------------
# Agent Incoming Calls (Immediate & Scheduled, Audio or TTS)
# ---------------------------------------------------------------------------
async def _dispatch_agent_call(
    *,
    owner_code: str,
    base_url: str,
    device_id: str | None,
    caller_name: str,
    message: str,
    audio_bytes: bytes | None,
    audio_filename: str,
    audio_mime_type: str,
    audio_url: str,
    language: str,
    speech_rate: float,
    ring_timeout_s: int,
    wait_for_answer: bool,
    auto_hang_up: bool,
    delay_seconds: float,
    at: str,
) -> dict[str, Any] | JSONResponse:
    if not message.strip() and not audio_bytes and not audio_url.strip():
        return JSONResponse(
            status_code=422,
            content={
                "ok": False,
                "error": {
                    "code": "invalid_params",
                    "message": "Provide 'message' (for TTS) or audio ('audio_base64', 'audio_url', or uploaded file).",
                },
            },
        )
    try:
        delay_s, fire_at = parse_schedule_delay(delay_seconds=delay_seconds, at=at)
    except ValueError as exc:
        return JSONResponse(
            status_code=422,
            content={"ok": False, "error": {"code": "invalid_params", "message": str(exc)}},
        )

    if delay_s > 0.0:
        entry = call_scheduler.schedule_call(
            owner_code=owner_code,
            device_id=device_id,
            public_base_url=base_url,
            caller_name=caller_name or "Custroll AI Agent",
            message=message,
            audio_bytes=audio_bytes,
            audio_filename=audio_filename,
            audio_mime_type=audio_mime_type,
            audio_url=audio_url,
            language=language,
            speech_rate=speech_rate,
            ring_timeout_s=ring_timeout_s,
            auto_hang_up=auto_hang_up,
            delay_seconds=delay_s,
            fire_at=fire_at,
        )
        return {
            "ok": True,
            "data": {
                **entry.to_dict(),
                "delay_seconds": round(delay_s, 3),
            },
        }

    call_id = uuid.uuid4().hex[:12]
    playback_mode = "audio" if (audio_bytes or audio_url.strip()) else "tts"
    cached_id: str | None = None
    cmd_params: dict[str, Any] = {
        "call_id": call_id,
        "caller_name": caller_name or "Custroll AI Agent",
        "message": message,
        "language": language,
        "speech_rate": speech_rate,
        "ring_timeout_s": ring_timeout_s,
        "wait_for_answer": wait_for_answer,
        "auto_hang_up": auto_hang_up,
    }
    try:
        if audio_bytes:
            cached = file_cache.put(
                owner_code=owner_code,
                filename=audio_filename or f"call_{call_id}.mp3",
                content=audio_bytes,
                mime_type=audio_mime_type or "audio/mpeg",
            )
            cached_id = cached.file_id
            cmd_params["audio_fetch_url"] = f"{base_url}/api/files/fetch/{cached.file_id}"
        elif audio_url.strip():
            cmd_params["audio_url"] = audio_url.strip()

        timeout = (float(ring_timeout_s) + 130.0) if wait_for_answer else 25.0
        res = await _run_device_cmd(
            owner_code,
            "incoming_call",
            cmd_params,
            device_id=device_id,
            timeout=timeout,
        )
        if isinstance(res, dict) and res.get("ok"):
            status = str(res.get("data", {}).get("status", "ringing"))
            call_scheduler.record_immediate(
                call_id=call_id,
                owner_code=owner_code,
                device_id=device_id,
                caller_name=cmd_params["caller_name"],
                playback_mode=playback_mode,
                status=status,
                result=res,
            )
        return res
    finally:
        if cached_id:
            file_cache.delete(cached_id)


@app.post("/api/call")
async def api_call_user(
    request: Request,
    req: CallReq,
    owner_code: str = Depends(require_code),
):
    """Ring the user's phone like an incoming call and play agent audio or TTS when answered."""
    audio_bytes: bytes | None = None
    if req.audio_base64:
        try:
            audio_bytes = base64.b64decode(req.audio_base64)
        except Exception as exc:
            return JSONResponse(
                status_code=422,
                content={"ok": False, "error": {"code": "invalid_params", "message": f"Invalid audio_base64: {exc}"}},
            )
        if len(audio_bytes) > 25 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Call audio too large (max 25 MB)")

    return await _dispatch_agent_call(
        owner_code=owner_code,
        base_url=_public_base_url(request),
        device_id=req.device_id,
        caller_name=req.caller_name,
        message=req.message,
        audio_bytes=audio_bytes,
        audio_filename=req.audio_filename,
        audio_mime_type=req.audio_mime_type,
        audio_url=req.audio_url,
        language=req.language,
        speech_rate=req.speech_rate,
        ring_timeout_s=req.ring_timeout_s,
        wait_for_answer=req.wait_for_answer,
        auto_hang_up=req.auto_hang_up,
        delay_seconds=req.delay_seconds,
        at=req.at,
    )


@app.post("/api/call/audio")
async def api_call_user_audio_upload(
    request: Request,
    file: UploadFile = File(...),
    caller_name: str = Form(default="Custroll AI Agent"),
    message: str = Form(default=""),
    language: str = Form(default=""),
    speech_rate: float = Form(default=1.0),
    ring_timeout_s: int = Form(default=35),
    wait_for_answer: bool = Form(default=True),
    auto_hang_up: bool = Form(default=True),
    delay_seconds: float = Form(default=0.0),
    at: str = Form(default=""),
    device_id: str | None = Form(default=None),
    owner_code: str = Depends(require_code),
):
    """Multipart upload variant of /api/call: upload an MP3/WAV/OGG/M4A file and ring the user's phone."""
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded audio file is empty")
    if len(content) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Call audio too large (max 25 MB)")

    return await _dispatch_agent_call(
        owner_code=owner_code,
        base_url=_public_base_url(request),
        device_id=device_id,
        caller_name=caller_name,
        message=message,
        audio_bytes=content,
        audio_filename=file.filename or "agent_voice.mp3",
        audio_mime_type=file.content_type or "audio/mpeg",
        audio_url="",
        language=language,
        speech_rate=max(0.5, min(2.0, speech_rate)),
        ring_timeout_s=max(5, min(120, ring_timeout_s)),
        wait_for_answer=wait_for_answer,
        auto_hang_up=auto_hang_up,
        delay_seconds=delay_seconds,
        at=at,
    )


@app.get("/api/calls")
async def api_list_calls(owner_code: str = Depends(require_code)):
    """List scheduled and recent agent calls under your pairing code."""
    calls = call_scheduler.list_for_owner(owner_code)
    return attach_grant_if_timed({"ok": True, "data": {"count": len(calls), "calls": calls}})


@app.delete("/api/calls/{call_id}")
async def api_cancel_call(
    call_id: str,
    device_id: str | None = None,
    owner_code: str = Depends(require_code),
):
    """Cancel a scheduled call or hang up an actively ringing/playing call on the phone."""
    try:
        found, was_scheduled = call_scheduler.cancel_scheduled(owner_code, call_id)
    except PermissionError as exc:
        return JSONResponse(status_code=403, content={"ok": False, "error": {"code": "forbidden", "message": str(exc)}})

    if was_scheduled:
        return {"ok": True, "data": {"call_id": call_id, "cancelled": True, "was_scheduled": True}}

    # Not a pending scheduled call — ask the phone to cancel if it's currently ringing/active
    res = await _run_device_cmd(owner_code, "cancel_call", {"call_id": call_id}, device_id=device_id)
    if isinstance(res, JSONResponse):
        if found:
            return {"ok": True, "data": {"call_id": call_id, "cancelled": True, "was_scheduled": False}}
        return res
    return res
