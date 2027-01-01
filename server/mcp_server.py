"""
Solution 2: MCP (Model Context Protocol) Server for Custroll (Android AI Bridge).
Works with OpenClaw, Hermes, Claude, Cursor, and any MCP-compatible agent.
Exposed over Streamable HTTP at /mcp/, strictly isolated per 8-char code.
"""
from __future__ import annotations

import base64
import json
import os
import re
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ImageContent, TextContent

from auth import current_owner_code
from call_scheduler import call_scheduler, parse_schedule_delay
from device_hub import hub
from file_cache import file_cache
from two_factor import attach_grant_if_timed, current_two_factor_grant

_BIDI_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]+")


def _clean_bidi(s: str) -> str:
    return _BIDI_RE.sub("", s or "")

mcp = FastMCP(
    "custroll",
    instructions=(
        "Controls a connected Android 11+ device via its merged multi-window Accessibility Tree "
        "(including system dialogs, permission prompts, package installer, and notification shade), "
        "with deterministic wait conditions, clipboard/paste text fallback, batch ops, finger gestures, "
        "and WebP/scaled screenshot fallback. Always prefer get_screen_summary / get_accessibility_tree "
        "and wait_for over fixed sleeps and screenshots."
    ),
    stateless_http=True,
    streamable_http_path="/",
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


def _owner() -> str:
    code = current_owner_code.get()
    if not code:
        raise PermissionError("Missing authenticated 8-char pairing code")
    return code


def _format_tree_text(result: dict[str, Any]) -> str:
    if not result.get("ok", False):
        err = result.get("error", "Unknown error")
        if isinstance(err, dict):
            return f"ERROR [{err.get('code', 'error')}]: {err.get('message', '')}"
        return f"ERROR: {err}"
    data = result.get("data", {})
    pkg = data.get("foreground_package") or data.get("package", "unknown")
    w = data.get("screen_width", 0)
    h = data.get("screen_height", 0)
    rot = data.get("rotation", 0)
    sh = data.get("screen_hash", "")
    sv = data.get("screen_version", 0)
    gen = data.get("tree_generation", 0)
    ime_up = data.get("ime_up", False)
    nodes = data.get("nodes", [])
    windows = data.get("windows", [])
    lines = []
    grant = result.get("two_factor_access") or current_two_factor_grant.get()
    if isinstance(grant, dict) and grant.get("mode") == "timed":
        lines.append(f"[2FA Session: {grant.get('remaining_human', '')} left before disconnect]")
    lines.append(
        f"Foreground: {pkg} | Screen: {w}x{h} rot={rot} | Hash: {sh} (v{sv}, gen={gen}) | IME: {ime_up} | Windows: {len(windows)} | Nodes: {len(nodes)}"
    )
    if "keyguard_locked" in data:
        lines.append(
            f"KeyguardLocked: {data.get('keyguard_locked')} | Interactive: {data.get('screen_interactive')}"
        )
    if windows:
        win_str = ", ".join(
            f"win={win.get('window_id')}:{win.get('package')}({win.get('type')},L{win.get('layer')})"
            for win in windows
        )
        lines.append(f"WindowStack: {win_str}")
    focused = data.get("focused_node")
    if isinstance(focused, dict):
        lines.append(
            f"Focused: [{focused.get('id')}] key={focused.get('key', '')} win={focused.get('window_id')} {focused.get('role')} "
            f"text=\"{_clean_bidi(focused.get('text', ''))}\" hint=\"{_clean_bidi(focused.get('hint', ''))}\" editable={focused.get('editable')}"
        )
    for n in nodes:
        nid = n.get("id")
        wid = n.get("window_id")
        nkey = n.get("key", "")
        role = n.get("role", "View")
        raw_label = _clean_bidi(n.get("text") or n.get("desc") or n.get("hint") or "")
        label = raw_label.replace("\r\n", "\\n").replace("\n", "\\n")
        text_len = n.get("text_length", len(raw_label))
        len_note = f" [len={text_len}]" if text_len > len(raw_label) else ""
        cx = n.get("cx", 0)
        cy = n.get("cy", 0)
        bounds = n.get("bounds")
        b_str = f" [{bounds[0]},{bounds[1]},{bounds[2]},{bounds[3]}]" if isinstance(bounds, list) and len(bounds) == 4 else ""
        flags = []
        if n.get("clickable"):
            flags.append("clickable")
        if n.get("editable"):
            flags.append("editable")
        if n.get("scrollable"):
            s_flag = "scrollable"
            if n.get("more_below"):
                s_flag += ":more_below"
            if n.get("more_above"):
                s_flag += ":more_above"
            flags.append(s_flag)
        if n.get("checked"):
            flags.append("checked")
        if n.get("focused"):
            flags.append("focused")
        flag_str = f" ({', '.join(flags)})" if flags else ""
        label_str = f' "{label}"{len_note}' if label else ""
        win_tag = f" w={wid}" if wid is not None else ""
        key_tag = f" key={nkey}" if nkey else ""
        lines.append(f"[{nid}]{win_tag}{key_tag} {role}{label_str} @({cx},{cy}){b_str}{flag_str}")
    return "\n".join(lines)


@mcp.tool()
async def list_devices() -> str:
    """List all Android devices currently connected under your 8-character pairing code."""
    devices = hub.list_devices(owner_code=_owner())
    return json.dumps(attach_grant_if_timed({"devices": devices}), indent=2)


@mcp.tool()
async def get_about(device_id: str | None = None) -> str:
    """Return Custroll version, device model, Android SDK level, geometry, coordinate system, and capabilities."""
    res = await hub.send_command(_owner(), "about", {}, device_id=device_id)
    return json.dumps(res, indent=2)


@mcp.tool()
async def get_state(device_id: str | None = None) -> str:
    """Return foreground package, window stack, keyguard state, rotation, screen_hash, and screen_version."""
    res = await hub.send_command(_owner(), "state", {}, device_id=device_id)
    return json.dumps(res, indent=2)


@mcp.tool()
async def list_packages(q: str = "", device_id: str | None = None) -> str:
    """List installed Android packages (optionally filtered by substring q on package name or app label)."""
    res = await hub.send_command(_owner(), "packages", {"q": q}, device_id=device_id)
    return json.dumps(res, indent=2)


@mcp.tool()
async def get_screen_summary(
    device_id: str | None = None,
    raw_json: bool = False,
    full: bool = False,
    filter: str = "",
    exclude_packages: str = "",
) -> str:
    """
    Text-first screen summary covering ALL windows (including system dialogs, permission prompts,
    package installer, notification shade): foreground package, keyguard state, ime_up, focused node,
    window stack, and indexed visible nodes with stable key, window_id, bounds, and scroll extent.
    Pass full=True for up to 32k chars per text buffer, filter='clickable'|'interactive'|'app', or exclude_packages.
    """
    res = await hub.send_command(
        _owner(),
        "screen",
        {"full": full, "filter": filter, "exclude_packages": exclude_packages},
        device_id=device_id,
    )
    if raw_json:
        return json.dumps(res, indent=2)
    return _format_tree_text(res)


@mcp.tool()
async def find_elements(
    text: str,
    exact: bool = False,
    filter: str = "",
    package: str = "",
    device_id: str | None = None,
) -> str:
    """Find UI elements matching text (bidi-stripped, ranked app-first) with optional filter='app' or package= scoping."""
    res = await hub.send_command(
        _owner(),
        "find",
        {"text": text, "exact": exact, "filter": filter, "package": package},
        device_id=device_id,
    )
    return json.dumps(res, indent=2)


@mcp.tool()
async def open_file(
    path: str,
    mime_type: str = "",
    device_id: str | None = None,
) -> str:
    """
    Open a file in Downloads (e.g. 'Download/Custroll/app.apk') via Android ACTION_VIEW,
    putting the user in front of the normal system installer / viewer confirmation.
    """
    res = await hub.send_command(_owner(), "open_file", {"path": path, "mime_type": mime_type}, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def scroll_until(
    text: str = "",
    key: str = "",
    direction: str = "down",
    max_scrolls: int = 10,
    device_id: str | None = None,
) -> str:
    """Scroll up/down until an element matching text or key appears, or until the end of the list is reached."""
    res = await hub.send_command(
        _owner(),
        "scroll_until",
        {"text": text, "key": key, "direction": direction, "max_scrolls": max_scrolls},
        device_id=device_id,
        timeout=45.0,
    )
    return json.dumps(res)


@mcp.tool()
async def clear_clipboard(device_id: str | None = None) -> str:
    """Clear the Android clipboard so pasted secrets/codes do not linger."""
    res = await hub.send_command(_owner(), "clipboard_clear", {}, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def get_accessibility_tree(
    device_id: str | None = None,
    raw_json: bool = False,
    full: bool = False,
    filter: str = "",
) -> str:
    """
    Fetch the merged, multi-window Android Accessibility Tree across all interactive windows.
    Node IDs are positional per read (do not cache IDs across screen changes).
    """
    res = await hub.send_command(_owner(), "get_tree", {"full": full, "filter": filter}, device_id=device_id)
    if raw_json:
        return json.dumps(res, indent=2)
    return _format_tree_text(res)


@mcp.tool()
async def wait_for(
    until: str = "idle",
    value: str = "",
    since: str = "",
    package: str = "",
    since_ms: int = 0,
    timeout_ms: int = 5000,
    idle_ms: int = 500,
    device_id: str | None = None,
) -> str:
    """
    Deterministically wait for a condition instead of sleeping:
    - until="idle": wait until no accessibility events occur for idle_ms
    - until="text" | "text_gone": wait until visible node contains (or no longer contains) value
    - until="screen_change": wait until screen_hash differs from since
    - until="package": wait until foreground_package matches/contains value
    - until="notification" | "toast": wait until a matching notification or toast arrives (value='*' for any)
    """
    res = await hub.send_command(
        _owner(),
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
    return json.dumps(res)


@mcp.tool()
async def take_screenshot(
    device_id: str | None = None,
    quality: int = 75,
    max_width: int = 1080,
    scale: float = 0.0,
    region: str = "",
    format: str = "webp",
    grid: bool = True,
) -> list[TextContent | ImageContent]:
    """
    Capture a native screenshot as a fallback when no accessibility items are visible.
    By default (grid=True), overlays a labeled coordinate grid in exact RAW DEVICE PIXELS
    so you can read exact (x, y) coordinates directly off the image without guessing or scaling.
    Supports scale (0.1..0.99), region ("x,y,w,h" crop in raw device pixels), format ("webp" or "jpeg"), and grid (True/False).
    """
    res = await hub.send_command(
        _owner(),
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
    if not res.get("ok", False):
        return [TextContent(type="text", text=f"ERROR: {res.get('error', 'Screenshot failed')}")]
    data = res.get("data", {})
    b64 = data.get("image_base64", "")
    mime = data.get("mime_type", "image/webp")
    w = data.get("screen_width", 0)
    h = data.get("screen_height", 0)
    img_w = data.get("image_width", w)
    img_h = data.get("image_height", h)
    grid_used = bool(data.get("grid", grid))
    grid_step = data.get("grid_step_px", 0)
    grid_note = (
        f" A labeled raw-pixel coordinate grid (step={grid_step}px) is drawn directly on the image: read the printed X/Y numbers and pass them straight to tap_coordinates(x, y, coord_space='raw')."
        if grid_used
        else " Pass coord_space='raw' for device pixels, 'image' for screenshot pixels, or 'normalized' for 0..1000 / 0..1."
    )
    grant = res.get("two_factor_access") or current_two_factor_grant.get()
    grant_note = f" {grant['notice']}" if isinstance(grant, dict) and grant.get("notice") else ""
    return [
        TextContent(
            type="text",
            text=(
                f"Screenshot captured ({mime}). Device screen: {w}x{h} (image: {img_w}x{img_h})."
                + grid_note
                + grant_note
            ),
        ),
        ImageContent(type="image", data=b64, mimeType=mime),
    ]


@mcp.tool()
async def click_node(
    node_id: int | None = None,
    key: str = "",
    text: str = "",
    index: int | None = None,
    exact: bool = False,
    filter: str = "",
    package: str = "",
    window_id: int | None = None,
    tree_generation: int | None = None,
    long_click: bool = False,
    fast: bool = False,
    verify: bool = True,
    thumbnail: bool = False,
    device_id: str | None = None,
) -> str:
    """
    Click (or long-click) a node by stable key, by text (+ optional index/filter/package), or by node_id (+ optional tree_generation).
    Pass fast=True (or verify=False) to skip post-action tree verification; thumbnail=True to include an inline scaled WebP screenshot.
    """
    params: dict[str, Any] = {"long_click": long_click, "exact": exact, "fast": fast, "verify": verify}
    if thumbnail:
        params["thumbnail"] = True
    if node_id is not None:
        params["node_id"] = node_id
    if key:
        params["key"] = key
    if text:
        params["text"] = text
    if filter:
        params["filter"] = filter
    if package:
        params["package"] = package
    if index is not None:
        params["index"] = index
    if window_id is not None:
        params["window_id"] = window_id
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    res = await hub.send_command(_owner(), "click", params, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def tap_coordinates(
    x: float,
    y: float,
    coord_space: str = "raw",
    tree_generation: int | None = None,
    long_click: bool = False,
    fast: bool = False,
    verify: bool = True,
    thumbnail: bool = False,
    device_id: str | None = None,
) -> str:
    """
    Tap (or long-press) at (x, y).
    coord_space: 'raw' (default, raw device pixels matching the screenshot grid labels),
    'image' (pixels of the last screenshot, auto-scaled + region-offset to device pixels),
    or 'normalized' (0..1000 or 0.0..1.0).
    Pass thumbnail=True to get a post-tap thumbnail with a red crosshair marking the exact tapped pixel.
    """
    params: dict[str, Any] = {
        "x": x,
        "y": y,
        "coord_space": coord_space,
        "long_click": long_click,
        "fast": fast,
        "verify": verify,
    }
    if thumbnail:
        params["thumbnail"] = True
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    res = await hub.send_command(_owner(), "tap", params, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def type_text(
    text: str,
    node_id: int | None = None,
    key: str = "",
    tree_generation: int | None = None,
    clear_first: bool = True,
    submit: bool = False,
    clear_clipboard: bool = False,
    fast: bool = False,
    verify: bool = True,
    device_id: str | None = None,
) -> str:
    """
    Type text using verified fallback chain (with hint detection and masked verification='length_only').
    Pass fast=True (or verify=False) to skip full post-action screen hash verification.
    """
    params: dict[str, Any] = {
        "text": text,
        "clear_first": clear_first,
        "submit": submit,
        "clear_clipboard": clear_clipboard,
        "fast": fast,
        "verify": verify,
    }
    if node_id is not None:
        params["node_id"] = node_id
    if key:
        params["key"] = key
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    res = await hub.send_command(_owner(), "type", params, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def set_clipboard(text: str, device_id: str | None = None) -> str:
    """Write text directly to the Android clipboard (fast path for terminals and long strings)."""
    res = await hub.send_command(_owner(), "clipboard_set", {"text": text}, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def get_clipboard(device_id: str | None = None) -> str:
    """Read the current Android clipboard text."""
    res = await hub.send_command(_owner(), "clipboard_get", {}, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def paste(
    node_id: int | None = None,
    key: str = "",
    tree_generation: int | None = None,
    fast: bool = False,
    verify: bool = True,
    device_id: str | None = None,
) -> str:
    """Paste the Android clipboard into the focused input or specified key/node_id (with optional tree_generation check)."""
    params: dict[str, Any] = {"fast": fast, "verify": verify}
    if node_id is not None:
        params["node_id"] = node_id
    if key:
        params["key"] = key
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    res = await hub.send_command(_owner(), "paste", params, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def run_batch(
    ops: list[dict[str, Any]],
    stop_on_failure: bool = True,
    tree_generation: int | None = None,
    device_id: str | None = None,
) -> str:
    """
    Execute an ordered sequence of operations on-device in a single round trip.
    Supported op keys: tap, click, wait, text, clipboard, paste, key, keys, action, launch, swipe, hold_and_drag, gesture, delay_ms.
    """
    params: dict[str, Any] = {"ops": ops, "stop_on_failure": stop_on_failure}
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    res = await hub.send_command(
        _owner(),
        "batch",
        params,
        device_id=device_id,
        timeout=60.0,
    )
    return json.dumps(res)


@mcp.tool()
async def press_key(
    key: str = "",
    keys: list[str] | None = None,
    tree_generation: int | None = None,
    fast: bool = False,
    verify: bool = True,
    device_id: str | None = None,
) -> str:
    """Press a key (ENTER, BACK, HOME, RECENTS, ESC, TAB) or modifier combo (e.g. keys=['CTRL','C']) with optional tree_generation check."""
    params: dict[str, Any] = {"fast": fast, "verify": verify}
    if keys:
        params["keys"] = keys
    elif key:
        params["key"] = key
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    res = await hub.send_command(_owner(), "key", params, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def reset_device(device_id: str | None = None) -> str:
    """Escape modal/system states: dismiss notification shade and return to Home screen."""
    res = await hub.send_command(_owner(), "reset", {}, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def force_stop_app(
    package: str,
    open_settings: bool = False,
    device_id: str | None = None,
) -> str:
    """Kill background processes for a package (and optionally open its App Info page to click Force stop)."""
    res = await hub.send_command(
        _owner(),
        "force_stop",
        {"package": package, "open_settings": open_settings},
        device_id=device_id,
    )
    return json.dumps(res)


@mcp.tool()
async def swipe(
    start_x: int,
    start_y: int,
    end_x: int,
    end_y: int,
    duration_ms: int = 300,
    tree_generation: int | None = None,
    device_id: str | None = None,
) -> str:
    """Perform a swipe gesture from (start_x, start_y) to (end_x, end_y)."""
    params: dict[str, Any] = {
        "start_x": start_x,
        "start_y": start_y,
        "end_x": end_x,
        "end_y": end_y,
        "duration_ms": duration_ms,
    }
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    res = await hub.send_command(_owner(), "swipe", params, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def perform_action(
    action: str,
    tree_generation: int | None = None,
    device_id: str | None = None,
) -> str:
    """
    Perform a system or navigation action on Android.
    Supported actions: back, home, recents, notifications, quick_settings, scroll_down, scroll_up.
    """
    params: dict[str, Any] = {"action": action}
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    res = await hub.send_command(_owner(), "action", params, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def launch_app(package_or_name: str, device_id: str | None = None) -> str:
    """Launch an installed Android app by package name (e.g. com.whatsapp) or app label (e.g. WhatsApp)."""
    res = await hub.send_command(
        _owner(),
        "launch",
        {"package_or_name": package_or_name},
        device_id=device_id,
    )
    return json.dumps(res)


@mcp.tool()
async def send_file_to_phone(
    filename: str,
    content_base64: str,
    mime_type: str = "application/octet-stream",
    device_id: str | None = None,
) -> str:
    """
    Send a file to the Android phone's Downloads/Custroll folder via the temporary server cache.
    The server automatically deletes the cached file immediately after the phone receives it.
    """
    owner = _owner()
    content = base64.b64decode(content_base64)
    cached = file_cache.put(owner_code=owner, filename=filename, content=content, mime_type=mime_type)
    base = os.getenv("PUBLIC_BASE_URL", "http://localhost:8765").rstrip("/")
    fetch_url = f"{base}/api/files/fetch/{cached.file_id}"
    try:
        res = await hub.send_command(
            owner,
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
        return json.dumps(res)
    finally:
        file_cache.delete(cached.file_id)


@mcp.tool()
async def hold_and_drag(
    start_x: int,
    start_y: int,
    end_x: int,
    end_y: int,
    hold_ms: int = 600,
    move_ms: int = 350,
    end_hold_ms: int = 0,
    tree_generation: int | None = None,
    device_id: str | None = None,
) -> str:
    """
    Press down at (start_x, start_y), hold for hold_ms, then slide smoothly to (end_x, end_y)
    over move_ms WITHOUT lifting the finger (e.g. WhatsApp voice-note lock, drag-and-drop).
    """
    params: dict[str, Any] = {
        "start_x": start_x,
        "start_y": start_y,
        "end_x": end_x,
        "end_y": end_y,
        "hold_ms": hold_ms,
        "move_ms": move_ms,
        "end_hold_ms": end_hold_ms,
    }
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    res = await hub.send_command(
        _owner(),
        "hold_and_drag",
        params,
        device_id=device_id,
        timeout=25.0,
    )
    return json.dumps(res)


@mcp.tool()
async def finger_gesture(
    points: list[dict[str, Any]] | None = None,
    strokes: list[list[dict[str, Any]]] | None = None,
    duration_ms: int = 400,
    tree_generation: int | None = None,
    device_id: str | None = None,
) -> str:
    """
    Perform an advanced finger gesture on Android:
    - Single continuous finger path: pass points=[{"x": 960, "y": 2150, "hold_ms": 600}, {"x": 960, "y": 1700, "move_ms": 350}]
    - Simultaneous multi-finger (e.g. pinch/zoom): pass strokes=[[{"x": 400, "y": 1000}, {"x": 200, "y": 1000}], [{"x": 600, "y": 1000}, {"x": 800, "y": 1000}]]
    """
    params: dict[str, Any] = {"duration_ms": duration_ms}
    if points is not None:
        params["points"] = points
    if strokes is not None:
        params["strokes"] = strokes
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    res = await hub.send_command(
        _owner(),
        "gesture",
        params,
        device_id=device_id,
        timeout=25.0,
    )
    return json.dumps(res)

@mcp.tool()
async def get_device_info(device_id: str | None = None) -> str:
    """Return device telemetry: battery %, charging, network type, audio volumes, ringer mode, screen_on, keyguard, rotation."""
    res = await hub.send_command(_owner(), "device_info", {}, device_id=device_id)
    return json.dumps(res, indent=2)


@mcp.tool()
async def get_notifications(
    package: str = "",
    q: str = "",
    since_ms: int = 0,
    limit: int = 50,
    device_id: str | None = None,
) -> str:
    """Read recent/active Android notifications (alerts, messages; OTP/verification codes are redacted for security) without pulling down the shade."""
    res = await hub.send_command(
        _owner(),
        "notifications",
        {"package": package, "q": q, "since_ms": since_ms, "limit": limit},
        device_id=device_id,
    )
    return json.dumps(res, indent=2)


@mcp.tool()
async def get_toasts(
    package: str = "",
    q: str = "",
    since_ms: int = 0,
    limit: int = 50,
    device_id: str | None = None,
) -> str:
    """Read recent transient Android toast messages."""
    res = await hub.send_command(
        _owner(),
        "toasts",
        {"package": package, "q": q, "since_ms": since_ms, "limit": limit},
        device_id=device_id,
    )
    return json.dumps(res, indent=2)


@mcp.tool()
async def open_url(
    url: str,
    package: str = "",
    tree_generation: int | None = None,
    fast: bool = False,
    verify: bool = True,
    thumbnail: bool = False,
    device_id: str | None = None,
) -> str:
    """Open a URL or deep link (https://, tel:, mailto:, whatsapp://, etc.) via Android ACTION_VIEW."""
    params: dict[str, Any] = {"url": url, "package": package, "fast": fast, "verify": verify}
    if tree_generation is not None:
        params["tree_generation"] = tree_generation
    if thumbnail:
        params["thumbnail"] = True
    res = await hub.send_command(_owner(), "open_url", params, device_id=device_id)
    return json.dumps(res)


@mcp.tool()
async def list_phone_files(
    subdir: str = "",
    q: str = "",
    limit: int = 50,
    device_id: str | None = None,
) -> str:
    """List files in the Android phone's Downloads directory (optionally filtered by subdir or query q)."""
    res = await hub.send_command(
        _owner(),
        "list_files",
        {"subdir": subdir, "q": q, "limit": limit},
        device_id=device_id,
    )
    return json.dumps(res, indent=2)


@mcp.tool()
async def pull_file_from_phone(
    path: str,
    max_bytes: int = 26214400,
    device_id: str | None = None,
) -> str:
    """Pull a file from the phone's Downloads folder via the auto-deleting relay cache (returns base64 + metadata)."""
    owner = _owner()
    transfer_id = file_cache.reserve_pull(owner)
    base = os.getenv("PUBLIC_BASE_URL", "http://localhost:8765").rstrip("/")
    push_url = f"{base}/api/files/push/{transfer_id}"
    try:
        res = await hub.send_command(
            owner,
            "pull_file",
            {"path": path, "push_url": push_url, "max_bytes": max_bytes},
            device_id=device_id,
            timeout=60.0,
        )
        if not res.get("ok", False):
            return json.dumps(res)
        popped = file_cache.pop_for_owner(transfer_id, owner)
        if popped is None:
            return json.dumps({"ok": False, "error": {"code": "download_failed", "message": "Phone did not upload file to relay."}})
        item, data = popped
        return json.dumps({
            "ok": True,
            "data": {
                "filename": item.filename,
                "path": res.get("data", {}).get("path", path),
                "mime_type": item.mime_type,
                "size_bytes": len(data),
                "content_base64": base64.b64encode(data).decode("ascii"),
                "auto_deleted_verified": True,
            },
        })
    finally:
        file_cache.delete(transfer_id)

@mcp.tool()
async def call_user(
    caller_name: str = "Custroll AI Agent",
    message: str = "",
    audio_base64: str = "",
    audio_mime_type: str = "audio/mpeg",
    audio_url: str = "",
    language: str = "",
    speech_rate: float = 1.0,
    ring_timeout_s: int = 35,
    wait_for_answer: bool = True,
    auto_hang_up: bool = True,
    delay_seconds: float = 0.0,
    at: str = "",
    device_id: str | None = None,
) -> str:
    """
    Ring the user's phone like a real incoming call and play agent audio (or speak message via TTS) when answered.
    Set delay_seconds (e.g. 300) or at (ISO-8601 timestamp) to schedule the call for a specific time.
    """
    owner = _owner()
    audio_bytes = base64.b64decode(audio_base64) if audio_base64 else None
    if not message.strip() and not audio_bytes and not audio_url.strip():
        return json.dumps({"ok": False, "error": {"code": "invalid_params", "message": "Provide 'message' or audio."}})
    try:
        delay_s, fire_at = parse_schedule_delay(delay_seconds=delay_seconds, at=at)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": {"code": "invalid_params", "message": str(exc)}})

    base = os.getenv("PUBLIC_BASE_URL", "http://localhost:8765").rstrip("/")
    if delay_s > 0.0:
        entry = call_scheduler.schedule_call(
            owner_code=owner,
            device_id=device_id,
            public_base_url=base,
            caller_name=caller_name,
            message=message,
            audio_bytes=audio_bytes,
            audio_filename="agent_voice.mp3",
            audio_mime_type=audio_mime_type,
            audio_url=audio_url,
            language=language,
            speech_rate=speech_rate,
            ring_timeout_s=ring_timeout_s,
            auto_hang_up=auto_hang_up,
            delay_seconds=delay_s,
            fire_at=fire_at,
        )
        return json.dumps({"ok": True, "data": {**entry.to_dict(), "delay_seconds": round(delay_s, 3)}})

    import uuid as _uuid
    call_id = _uuid.uuid4().hex[:12]
    cached_id = None
    cmd_params: dict[str, Any] = {
        "call_id": call_id,
        "caller_name": caller_name,
        "message": message,
        "language": language,
        "speech_rate": speech_rate,
        "ring_timeout_s": ring_timeout_s,
        "wait_for_answer": wait_for_answer,
        "auto_hang_up": auto_hang_up,
    }
    try:
        if audio_bytes:
            cached = file_cache.put(owner_code=owner, filename=f"call_{call_id}.mp3", content=audio_bytes, mime_type=audio_mime_type)
            cached_id = cached.file_id
            cmd_params["audio_fetch_url"] = f"{base}/api/files/fetch/{cached.file_id}"
        elif audio_url.strip():
            cmd_params["audio_url"] = audio_url.strip()
        timeout = (float(ring_timeout_s) + 130.0) if wait_for_answer else 25.0
        res = await hub.send_command(owner, "incoming_call", cmd_params, device_id=device_id, timeout=timeout)
        if isinstance(res, dict) and res.get("ok"):
            call_scheduler.record_immediate(
                call_id=call_id,
                owner_code=owner,
                device_id=device_id,
                caller_name=caller_name,
                playback_mode="audio" if (audio_bytes or audio_url.strip()) else "tts",
                status=str(res.get("data", {}).get("status", "ringing")),
                result=res,
            )
        return json.dumps(res)
    finally:
        if cached_id:
            file_cache.delete(cached_id)


@mcp.tool()
async def list_calls() -> str:
    """List scheduled and recent agent incoming calls under your pairing code."""
    calls = call_scheduler.list_for_owner(_owner())
    return json.dumps(attach_grant_if_timed({"ok": True, "data": {"count": len(calls), "calls": calls}}), indent=2)


@mcp.tool()
async def cancel_call(call_id: str, device_id: str | None = None) -> str:
    """Cancel a scheduled agent call or hang up an active call on the phone."""
    owner = _owner()
    found, was_scheduled = call_scheduler.cancel_scheduled(owner, call_id)
    if was_scheduled:
        return json.dumps({"ok": True, "data": {"call_id": call_id, "cancelled": True, "was_scheduled": True}})
    res = await hub.send_command(owner, "cancel_call", {"call_id": call_id}, device_id=device_id)
    return json.dumps(res)
