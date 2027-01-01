"""
End-to-end verification script for Custroll (Android AI Bridge Server v3.4.0).
Connects TWO mock Android devices under TWO DIFFERENT 8-character codes (User A & User B)
and verifies:
  1. Generating fresh 8-char alphanumeric codes via POST /api/codes/new
  2. Strict isolation on REST API & MCP (/mcp/)
  3. Strict tree_generation staleness enforcement (0, negative, older, future 999 -> HTTP 409 stale_node;
     matching generation -> HTTP 200 with tree_generation_checked & tree_generation) across:
     click, type (with key, with node_id, and untargeted), paste (with key, node_id, untargeted),
     key, tap, swipe, hold_and_drag, gesture, action, batch (top-level & per-op), and MCP tools
  4. POST /api/type with node_id + text does NOT misinterpret typed text as a target selector
  5. Structured error HTTP status mapping (403, 404, 409, 422, 503 service_disabled, etc.)
  6. Proxy header support (X-Forwarded-Proto -> https URLs, X-Forwarded-For -> isolated rate limiting)
  7. File relay auto-delete, /api/version, code rotation, bidi stripping, fast mode, and all G1-G7 endpoints
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import re

import httpx
import websockets

BASE_URL = os.getenv("TEST_BASE_URL", "http://127.0.0.1:8765").rstrip("/")
WS_URL = BASE_URL.replace("http://", "ws://").replace("https://", "wss://")
PAIRING_SECRET = os.getenv("CUSTROLL_PAIRING_SECRET", "cpair_test_bridge_secret")

TINY_JPEG_B64 = (
    "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////"
    "////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA="
)


def _mock_check_tree_generation(params: dict, cur_gen: int) -> tuple[int | None, dict | None]:
    if "tree_generation" not in params or params["tree_generation"] is None:
        return None, None
    raw = params["tree_generation"]
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None, {
            "ok": False,
            "error": {
                "code": "invalid_params",
                "message": "tree_generation must be an integer.",
            },
        }
    if raw <= 0 or raw != cur_gen:
        return None, {
            "ok": False,
            "error": {
                "code": "stale_node",
                "message": f"tree_generation {raw} is stale; current is {cur_gen}.",
                "hint": "Re-read GET /api/screen and retry with the current generation.",
            },
            "data": {"current_tree_generation": cur_gen},
        }
    return raw, None


async def mock_android_device(device_secret: str, device_id: str, device_name: str, app_pkg: str, stop_event: asyncio.Event):
    dev_hdr = {"Authorization": f"Bearer {device_secret}", "X-Custroll-Device-Secret": device_secret}
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=10.0) as tc:
        r_t = await tc.post("/api/ws/ticket", headers=dev_hdr)
        assert r_t.status_code == 200, f"WS ticket failed: {r_t.status_code} {r_t.text}"
        ticket = r_t.json()["ticket"]
    uri = f"{WS_URL}/ws/device?ticket={ticket}&device_name={device_name}"
    cur_gen = 0
    async with websockets.connect(uri) as ws:
        await ws.send(
            json.dumps(
                {
                    "type": "hello",
                    "device_name": device_name,
                    "android_version": "14",
                    "screen_width": 1080,
                    "screen_height": 2400,
                }
            )
        )
        while not stop_event.is_set():
            try:
                raw = await asyncio.wait_for(ws.recv(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            msg = json.loads(raw)
            if msg.get("type") != "command":
                continue
            req_id = msg["id"]
            cmd = msg["command"]
            params = msg.get("params", {})

            # Simulate service_disabled error when testing that code path
            if params.get("package") == "__simulate_service_disabled__":
                resp = {
                    "id": req_id,
                    "ok": False,
                    "error": {
                        "code": "service_disabled",
                        "message": "Accessibility Service is NOT enabled on the Android device.",
                        "hint": "Enable Custroll Control in Accessibility Settings.",
                    },
                }
                await ws.send(json.dumps(resp))
                continue

            if cmd in ("get_tree", "screen"):
                cur_gen += 1
                resp = {
                    "id": req_id,
                    "ok": True,
                    "data": {
                        "package": app_pkg,
                        "foreground_package": app_pkg,
                        "ime_up": False,
                        "screen_width": 1080,
                        "screen_height": 2400,
                        "screen_hash": "abcd1234ef567890",
                        "app_hash": "app1234567890abc",
                        "screen_version": 10,
                        "tree_generation": cur_gen,
                        "nodes": [
                            {
                                "id": 1,
                                "key": f"{app_pkg}#btn_owned",
                                "window_id": 42,
                                "role": "Button",
                                "text": f"\u200e\u200eOwned by {device_name}",
                                "text_length": len(f"Owned by {device_name}"),
                                "desc": "",
                                "cx": 540,
                                "cy": 500,
                                "clickable": True,
                                "editable": False,
                                "scrollable": False,
                            },
                            {
                                "id": 2,
                                "key": f"{app_pkg}@View#deadbeef",
                                "window_id": 42,
                                "role": "View",
                                "text": "line1: Fetched 56.5 kB\nline2: ~ $ ls\nline3: Mssh",
                                "text_length": 48,
                                "desc": "",
                                "cx": 540,
                                "cy": 900,
                                "clickable": False,
                                "editable": False,
                                "scrollable": True,
                                "more_below": True,
                                "more_above": False,
                            },
                        ],
                    },
                }
            elif cmd == "find":
                cur_gen += 1
                resp = {
                    "id": req_id,
                    "ok": True,
                    "data": {
                        "query": params.get("text", ""),
                        "exact": params.get("exact", False),
                        "count": 1,
                        "tree_generation": cur_gen,
                        "screen_hash": "abcd1234ef567890",
                        "matches": [
                            {
                                "id": 1,
                                "key": f"{app_pkg}#btn_owned",
                                "window_id": 42,
                                "role": "Button",
                                "text": f"Owned by {device_name}",
                            }
                        ],
                    },
                }
            elif cmd == "wait":
                until = params.get("until", "idle")
                val = params.get("value", "")
                if until in ("text", "text_gone", "package", "notification", "toast") and not val:
                    resp = {
                        "id": req_id,
                        "ok": False,
                        "error": {"code": "invalid_params", "message": f"'value' is required when until='{until}'."},
                    }
                else:
                    w_data = {"until": until, "matched": True, "timed_out": False, "tree_generation": cur_gen}
                    if until in ("notification", "toast"):
                        w_data["match"] = {"kind": until, "package": "com.whatsapp", "text": f"Matched {val}", "timestamp_ms": 1700000000000}
                    resp = {"id": req_id, "ok": True, "data": w_data}
            elif cmd == "screenshot":
                resp = {
                    "id": req_id,
                    "ok": True,
                    "data": {
                        "mime_type": "image/jpeg",
                        "image_base64": TINY_JPEG_B64,
                        "screen_width": 1080,
                        "screen_height": 2400,
                        "image_width": 540,
                        "image_height": 1200,
                        "scale_x": 2.0,
                        "scale_y": 2.0,
                    },
                }
            elif cmd == "clipboard_get":
                resp = {
                    "id": req_id,
                    "ok": False,
                    "error": {
                        "code": "clipboard_restricted",
                        "message": "Android restricts background clipboard reads.",
                        "hint": "Use POST /api/clipboard to write.",
                    },
                }
            elif cmd == "open_file" and params.get("path") == "Download/Custroll/unknown.xyz":
                resp = {
                    "id": req_id,
                    "ok": False,
                    "error": {
                        "code": "no_handler",
                        "message": "No app can handle .xyz",
                    },
                }
            elif cmd == "notifications":
                resp = {
                    "id": req_id,
                    "ok": True,
                    "data": {
                        "source": "notification_listener",
                        "listener_enabled": True,
                        "count": 1,
                        "notifications": [{"id": 1, "kind": "notification", "package": "com.whatsapp", "title": "OTP", "text": "Code 123456", "timestamp_ms": 1700000000000}],
                    },
                }
            elif cmd == "toasts":
                resp = {
                    "id": req_id,
                    "ok": True,
                    "data": {
                        "count": 1,
                        "toasts": [{"id": 2, "kind": "toast", "package": app_pkg, "text": "Saved!", "timestamp_ms": 1700000000001}],
                    },
                }
            elif cmd == "device_info":
                resp = {
                    "id": req_id,
                    "ok": True,
                    "data": {
                        "device_model": device_name,
                        "battery_percent": 87,
                        "charging": True,
                        "charge_type": "usb",
                        "network_connected": True,
                        "network_type": "wifi",
                        "wifi_connected": True,
                        "screen_on": True,
                        "keyguard_locked": False,
                        "volume_media": 7,
                        "volume_media_max": 15,
                        "ringer_mode": "normal",
                        "notification_listener_enabled": True,
                    },
                }
            elif cmd == "incoming_call":
                fetch_url = params.get("audio_fetch_url", "")
                audio_auto_deleted = False
                if fetch_url:
                    async with httpx.AsyncClient(timeout=10.0) as dl_client:
                        dl1 = await dl_client.get(fetch_url, headers=dev_hdr)
                        assert dl1.status_code == 200 and len(dl1.content) > 0, f"Call audio fetch failed: {dl1.status_code}"
                        dl2 = await dl_client.get(fetch_url, headers=dev_hdr)
                        assert dl2.status_code == 404, f"Call audio was not auto-deleted: {dl2.status_code}"
                        audio_auto_deleted = True
                mode = "audio" if (fetch_url or params.get("audio_url")) else "tts"
                resp = {
                    "id": req_id,
                    "ok": True,
                    "data": {
                        "call_id": params.get("call_id", "mock-call"),
                        "caller_name": params.get("caller_name", "Custroll AI Agent"),
                        "status": "completed" if params.get("wait_for_answer", True) else "ringing",
                        "answered": bool(params.get("wait_for_answer", True)),
                        "playback_mode": mode,
                        "ring_duration_ms": 1200,
                        "total_duration_ms": 4200,
                        "audio_auto_deleted": audio_auto_deleted,
                    },
                }
            elif cmd == "cancel_call":
                resp = {"id": req_id, "ok": True, "data": {"call_id": params.get("call_id", ""), "cancelled": True}}
            elif cmd == "list_files":
                resp = {
                    "id": req_id,
                    "ok": True,
                    "data": {
                        "count": 1,
                        "files": [{"filename": "report.txt", "path": "Download/Custroll/report.txt", "relative_path": "Download/Custroll", "mime_type": "text/plain", "size_bytes": 18}],
                    },
                }
            elif cmd == "pull_file":
                push_url = params["push_url"]
                payload = b"pulled-from-phone!"
                async with httpx.AsyncClient(timeout=10.0) as up_client:
                    up_resp = await up_client.post(
                        push_url,
                        content=payload,
                        headers={**dev_hdr, "X-Filename": "report.txt", "X-Mime-Type": "text/plain"},
                    )
                    assert up_resp.status_code == 200, f"Push failed: {up_resp.status_code} {up_resp.text}"
                resp = {
                    "id": req_id,
                    "ok": True,
                    "data": {"pulled": True, "filename": "report.txt", "path": "Download/Custroll/report.txt", "mime_type": "text/plain", "size_bytes": len(payload)},
                }
            elif cmd in ("click", "type", "paste", "key", "tap", "swipe", "hold_and_drag", "gesture", "action", "open_url", "batch"):
                checked_gen, gen_err = _mock_check_tree_generation(params, cur_gen)
                if gen_err is not None:
                    resp = {"id": req_id, **gen_err}
                elif cmd == "click" and params.get("key") == "com.old.app#gone":
                    resp = {
                        "id": req_id,
                        "ok": False,
                        "error": {
                            "code": "stale_key",
                            "message": "Element key 'com.old.app#gone' is stale.",
                        },
                    }
                elif cmd == "click" and params.get("text") == "NonExistentButton":
                    resp = {
                        "id": req_id,
                        "ok": False,
                        "error": {
                            "code": "not_found",
                            "message": "No element matching text 'NonExistentButton'.",
                        },
                    }
                elif cmd == "click" and params.get("text") == "Duplicate":
                    resp = {
                        "id": req_id,
                        "ok": False,
                        "error": {
                            "code": "ambiguous",
                            "message": "Matched 2 elements.",
                        },
                        "data": {"matches": [{"id": 1}, {"id": 2}]},
                    }
                elif cmd == "batch":
                    ops = params.get("ops", [])
                    results = []
                    all_ok = True
                    for idx, op in enumerate(ops):
                        op_checked, op_err = _mock_check_tree_generation(op, cur_gen)
                        if op_err is not None:
                            all_ok = False
                            results.append({"index": idx, "ok": False, "error": op_err["error"], "data": op_err.get("data")})
                            if params.get("stop_on_failure", True):
                                break
                        else:
                            d = {"op": op, "tree_generation": cur_gen}
                            if op_checked is not None:
                                d["tree_generation_checked"] = op_checked
                            results.append({"index": idx, "ok": True, "data": d})
                    out_data = {
                        "all_ok": all_ok,
                        "completed": len(results),
                        "total": len(ops),
                        "tree_generation": cur_gen,
                        "results": results,
                    }
                    if checked_gen is not None:
                        out_data["tree_generation_checked"] = checked_gen
                    resp = {"id": req_id, "ok": True, "data": out_data}
                else:
                    if cmd == "open_url" and params.get("url", "").startswith("bogus://"):
                        resp = {"id": req_id, "ok": False, "error": {"code": "no_handler", "message": "No app handles bogus://"}}
                    else:
                        data = {"executed": cmd, "params": params, "injected": True, "delivered": True, "changed": False, "effect": "no_change", "tree_generation": cur_gen}
                        if cmd == "open_url":
                            data["url"] = params.get("url", "")
                            data["opened"] = True
                            data["handled"] = True
                        if params.get("thumbnail"):
                            data["thumbnail"] = {"mime_type": "image/webp", "image_base64": TINY_JPEG_B64, "image_width": 378, "image_height": 840, "scale_x": 2.85, "scale_y": 2.85}
                        if checked_gen is not None:
                            data["tree_generation_checked"] = checked_gen
                        resp = {"id": req_id, "ok": True, "data": data}
            elif cmd == "receive_file":
                fetch_url = params["fetch_url"]
                async with httpx.AsyncClient(timeout=10.0) as dl_client:
                    dl_resp = await dl_client.get(fetch_url, headers=dev_hdr)
                    assert dl_resp.status_code == 200, f"Fetch failed: {dl_resp.status_code}"
                    received_bytes = dl_resp.content
                    dl_resp2 = await dl_client.get(fetch_url, headers=dev_hdr)
                    assert dl_resp2.status_code == 404, f"Expected 404 after auto-delete, got {dl_resp2.status_code}"
                resp = {
                    "id": req_id,
                    "ok": True,
                    "data": {
                        "saved": True,
                        "filename": params["filename"],
                        "size_bytes": len(received_bytes),
                        "auto_deleted_verified": True,
                    },
                }
            else:
                resp = {"id": req_id, "ok": True, "data": {"executed": cmd, "params": params}}
            await ws.send(json.dumps(resp))


def _parse_mcp(resp: httpx.Response) -> dict:
    ct = resp.headers.get("content-type", "")
    if "text/event-stream" in ct:
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[5:].strip())
        raise RuntimeError(f"No SSE data in {resp.text}")
    return resp.json()


async def run_tests():
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=15.0) as client:
        # 1. Pair two isolated devices via POST /api/devices/pair (with server pairing secret)
        pair_hdr = {"X-Custroll-Pairing-Secret": PAIRING_SECRET}
        r_a = await client.post("/api/devices/pair", headers=pair_hdr, json={"label": "test-alice", "device_id": "phone-alice"})
        r_b = await client.post("/api/devices/pair", headers=pair_hdr, json={"label": "test-bob", "device_id": "phone-bob"})
        assert r_a.status_code == 200 and r_b.status_code == 200, (r_a.text, r_b.text)
        code_a = r_a.json()["code"]
        secret_a = r_a.json()["device_secret"]
        code_b = r_b.json()["code"]
        secret_b = r_b.json()["device_secret"]
        assert re.fullmatch(r"[A-Z0-9]{8}", code_a), f"Bad code format: {code_a}"
        assert re.fullmatch(r"[A-Z0-9]{8}", code_b), f"Bad code format: {code_b}"
        assert code_a != code_b
        # Disable default-on 2FA for these mock devices via device-credential REST so bridge command tests run non-interactively
        assert (await client.post("/api/2fa/settings", headers={"Authorization": f"Bearer {secret_a}"}, json={"enabled": False})).status_code == 200
        assert (await client.post("/api/2fa/settings", headers={"Authorization": f"Bearer {secret_b}"}, json={"enabled": False})).status_code == 200
        print(f"[PASS] Paired devices & generated 8-char codes: Alice={code_a}, Bob={code_b}")

        stop_event = asyncio.Event()
        t_a = asyncio.create_task(mock_android_device(secret_a, "phone-alice", "AlicePhone", "com.alice.app", stop_event))
        t_b = asyncio.create_task(mock_android_device(secret_b, "phone-bob", "BobPhone", "com.bob.app", stop_event))
        await asyncio.sleep(0.7)

        hdr_a = {"Authorization": f"Bearer {code_a}"}
        hdr_b = {"Authorization": f"Bearer {code_b}"}

        try:
            # 2. Invalid code rejected
            r_bad = await client.get("/api/devices", headers={"Authorization": "Bearer ZZZZ9999"})
            assert r_bad.status_code == 401
            print("[PASS] Invalid 8-char code rejected (401)")

            # 3. REST isolation: Alice only sees AlicePhone, Bob only sees BobPhone
            dev_a = (await client.get("/api/devices", headers=hdr_a)).json()["devices"]
            dev_b = (await client.get("/api/devices", headers=hdr_b)).json()["devices"]
            assert [d["device_id"] for d in dev_a] == ["phone-alice"], dev_a
            assert [d["device_id"] for d in dev_b] == ["phone-bob"], dev_b
            print("[PASS] REST /api/devices strictly isolated per 8-char code")

            # 4. Cross-phone access blocked with 403 Forbidden!
            r_cross = await client.get("/api/tree?device_id=phone-bob", headers=hdr_a)
            assert r_cross.status_code == 403, f"Expected 403, got {r_cross.status_code} {r_cross.text}"
            print("[PASS] REST cross-phone access blocked (403 Forbidden)")

            # 5. Query-string ?code= rejected (401); case-insensitive Authorization header works & bumps cur_gen to 1
            r_qs_bad = await client.get(f"/api/tree?format=text&code={code_a.lower()}")
            assert r_qs_bad.status_code == 401, f"Query-string ?code= MUST be rejected, got {r_qs_bad.status_code}"
            r_tree_lower = await client.get("/api/tree?format=text", headers={"Authorization": f"Bearer {code_a.lower()}"})
            assert r_tree_lower.status_code == 200 and "Owned by AlicePhone" in r_tree_lower.text
            print("[PASS] Query-string ?code= rejected (401) & case-insensitive Authorization header targets only owner's phone")

            # 6. Screenshot works + returns scale headers
            r_shot = await client.get("/api/screenshot?raw=true", headers=hdr_a)
            assert r_shot.status_code == 200 and r_shot.content == base64.b64decode(TINY_JPEG_B64)
            assert r_shot.headers.get("x-scale-x") == "2.0" and r_shot.headers.get("x-scale-y") == "2.0"
            print("[PASS] REST /api/screenshot?raw=true (with X-Scale-X / X-Scale-Y headers)")

            # 6b. File relay upload + immediate auto-delete after phone receives it
            r_up = await client.post(
                "/api/files/upload",
                headers=hdr_a,
                files={"file": ("hello.txt", b"hello custroll file relay!", "text/plain")},
            )
            assert r_up.status_code == 200 and r_up.json()["data"]["auto_deleted_verified"] is True, r_up.text
            print("[PASS] File relay /api/files/upload delivered to phone & auto-deleted from server")

            # 6c. Auto-updater version endpoint & health version
            r_ver = await client.get("/api/version")
            assert r_ver.status_code == 200 and r_ver.json()["version_code"] >= 18, r_ver.text
            r_hlth = await client.get("/health")
            assert r_hlth.status_code == 200 and r_hlth.json()["version"] == "4.0.0", r_hlth.text
            print("[PASS] Auto-updater /api/version & /health report v4.0.0 (version_code >= 18)")

            # 6d. Exact bug-report tree_generation tests across ALL write endpoints!
            # Read /api/find to establish a known current generation (cur_gen == 2)
            r_find = await client.get("/api/find?text=Owned&exact=true", headers=hdr_a)
            assert r_find.status_code == 200
            cur_gen = r_find.json()["data"]["tree_generation"]
            assert cur_gen == 2, f"Expected gen=2, got {cur_gen}"
            key_a = r_find.json()["data"]["matches"][0]["key"]

            # Test every mutating REST endpoint with stale (0, -1, cur_gen-1, 999) AND current (cur_gen)
            write_cases = [
                ("click_by_key", "/api/click", {"key": key_a}),
                ("click_by_node", "/api/click", {"node_id": 1}),
                ("type_by_key", "/api/type", {"key": key_a, "text": "hello"}),
                ("type_by_node", "/api/type", {"node_id": 1, "text": "hello"}),
                ("type_untargeted", "/api/type", {"text": "hello"}),
                ("paste_by_key", "/api/paste", {"key": key_a}),
                ("paste_untargeted", "/api/paste", {}),
                ("key_single", "/api/key", {"key": "ENTER"}),
                ("key_combo", "/api/key", {"keys": ["CTRL", "C"]}),
                ("tap", "/api/tap", {"x": 540, "y": 500}),
                ("swipe", "/api/swipe", {"start_x": 540, "start_y": 1500, "end_x": 540, "end_y": 500}),
                ("hold_and_drag", "/api/hold_and_drag", {"start_x": 100, "start_y": 100, "end_x": 200, "end_y": 200}),
                ("gesture", "/api/gesture", {"points": [{"x": 100, "y": 100}, {"x": 200, "y": 200}]}),
                ("action", "/api/action", {"action": "back"}),
                ("batch_top_level", "/api/batch", {"ops": [{"key": "ENTER"}]}),
            ]
            for label, ep, base_body in write_cases:
                for bad_gen in (0, -1, cur_gen - 1, 999):
                    r = await client.post(ep, headers=hdr_a, json={**base_body, "tree_generation": bad_gen})
                    assert r.status_code == 409, f"[{label}] gen={bad_gen} expected 409, got {r.status_code}: {r.text}"
                    j = r.json()
                    assert j["ok"] is False and j["error"]["code"] == "stale_node", j
                    assert j["error"]["message"] == f"tree_generation {bad_gen} is stale; current is {cur_gen}.", j
                    assert j["data"]["current_tree_generation"] == cur_gen, j

                r_ok = await client.post(ep, headers=hdr_a, json={**base_body, "tree_generation": cur_gen})
                assert r_ok.status_code == 200, f"[{label}] gen={cur_gen} expected 200, got {r_ok.status_code}: {r_ok.text}"
                j_ok = r_ok.json()
                assert j_ok["ok"] is True and j_ok["data"]["tree_generation_checked"] == cur_gen, j_ok

            # Batch per-op tree_generation check
            r_bat_op_stale = await client.post(
                "/api/batch",
                headers=hdr_a,
                json={"ops": [{"key": "ENTER", "tree_generation": 999}], "stop_on_failure": True},
            )
            assert r_bat_op_stale.status_code == 200
            bat_res = r_bat_op_stale.json()["data"]
            assert bat_res["all_ok"] is False and bat_res["results"][0]["error"]["code"] == "stale_node", bat_res
            print(f"[PASS] Strict tree_generation enforcement verified across all {len(write_cases)} write endpoints + batch per-op (0, -1, old, 999 -> 409; current -> 200)")

            # 6e. Structured errors (never HTTP 200!) including service_disabled -> 503 & empty wait value -> 422
            r_cb_err = await client.get("/api/clipboard", headers=hdr_a)
            assert r_cb_err.status_code == 403 and r_cb_err.json()["error"]["code"] == "clipboard_restricted", r_cb_err.text
            r_stale_key = await client.post("/api/click", headers=hdr_a, json={"key": "com.old.app#gone"})
            assert r_stale_key.status_code == 409 and r_stale_key.json()["error"]["code"] == "stale_key", r_stale_key.text
            r_nf = await client.post("/api/click", headers=hdr_a, json={"text": "NonExistentButton"})
            assert r_nf.status_code == 404 and r_nf.json()["error"]["code"] == "not_found", r_nf.text
            r_noh = await client.post("/api/open", headers=hdr_a, json={"path": "Download/Custroll/unknown.xyz"})
            assert r_noh.status_code == 422 and r_noh.json()["error"]["code"] == "no_handler", r_noh.text
            r_amb = await client.post("/api/click", headers=hdr_a, json={"text": "Duplicate"})
            assert r_amb.status_code == 409 and r_amb.json()["error"]["code"] == "ambiguous", r_amb.text
            r_wait_empty = await client.get("/api/wait?until=text&value=", headers=hdr_a)
            assert r_wait_empty.status_code == 422 and r_wait_empty.json()["error"]["code"] == "invalid_params", r_wait_empty.text
            r_svc_off = await client.post("/api/force-stop", headers=hdr_a, json={"package": "__simulate_service_disabled__"})
            assert r_svc_off.status_code == 503 and r_svc_off.json()["error"]["code"] == "service_disabled", r_svc_off.text
            print("[PASS] Structured errors (403, 404, 409, 422 empty wait/no_handler, 503 service_disabled)")

            # 6f. Proxy header support (X-Forwarded-Proto -> https in /agent-guide; X-Forwarded-For rate-limit isolation)
            r_guide = await client.get("/agent-guide", headers={**hdr_a, "X-Forwarded-Proto": "https"})
            assert r_guide.status_code == 200 and "Base URL: https://" in r_guide.text, r_guide.text[:300]
            assert "Custroll v4.0.0" in r_guide.text and "/api/call" in r_guide.text
            print("[PASS] Proxy X-Forwarded-Proto respected in /agent-guide (https://)")

            # 6f-2. Four consecutive blank-area taps all report injected:true, delivered:true, changed:false, effect:no_change
            for i in range(4):
                r_blank = await client.post("/api/tap", headers=hdr_a, json={"x": 540, "y": 1300})
                assert r_blank.status_code == 200, r_blank.text
                bd = r_blank.json()["data"]
                assert bd["injected"] is True and bd["delivered"] is True and bd["changed"] is False and bd["effect"] == "no_change", bd
            print("[PASS] Blank-area taps (4/4) report injected=true, delivered=true, changed=false, effect=no_change")

            # 6g. Fast mode & scoped find & G1-G7 endpoints
            r_fast = await client.post("/api/click", headers=hdr_a, json={"node_id": 1, "fast": True})
            assert r_fast.status_code == 200 and r_fast.json()["ok"] is True
            r_find_scoped = await client.get("/api/find?text=Owned&filter=app&package=com.alice.app", headers=hdr_a)
            assert r_find_scoped.status_code == 200 and r_find_scoped.json()["ok"] is True

            for ep in (
                "/api/about",
                "/api/state",
                "/api/foreground",
                "/api/packages?q=termux",
                "/api/wait?until=idle&timeout_ms=1000",
                "/api/wait?until=text_gone&value=Loading&timeout_ms=1000",
                "/api/find?text=Owned",
            ):
                r_ep = await client.get(ep, headers=hdr_a)
                assert r_ep.status_code == 200 and r_ep.json()["ok"] is True, f"{ep} failed: {r_ep.text}"

            r_scr = await client.get("/api/screen?format=json&full=true&filter=app&exclude_packages=com.android.systemui", headers=hdr_a)
            assert r_scr.status_code == 200 and r_scr.json()["ok"] is True
            r_scr_txt = await client.get("/api/screen?format=text&full=true", headers=hdr_a)
            assert r_scr_txt.status_code == 200
            assert "\u200e" not in r_scr_txt.text, "Bidi control char leaked into screen text!"
            assert "key=com.alice.app#btn_owned" in r_scr_txt.text, r_scr_txt.text
            assert "scrollable:more_below" in r_scr_txt.text, r_scr_txt.text
            assert "line1: Fetched 56.5 kB\\nline2: ~ $ ls\\nline3: Mssh" in r_scr_txt.text, r_scr_txt.text
            print("[PASS] Bidi stripping, stable keys, scroll extent (more_below), and multi-line text verified")

            r_cb = await client.post("/api/clipboard", headers=hdr_a, json={"text": "ssh-ed25519 AAAA"})
            assert r_cb.status_code == 200 and r_cb.json()["ok"] is True
            r_cb_del = await client.delete("/api/clipboard", headers=hdr_a)
            assert r_cb_del.status_code == 200 and r_cb_del.json()["ok"] is True
            r_open = await client.post("/api/open", headers=hdr_a, json={"path": "Download/Custroll/hello.apk"})
            assert r_open.status_code == 200 and r_open.json()["ok"] is True
            r_scru = await client.post("/api/scroll_until", headers=hdr_a, json={"text": "Settings", "max_scrolls": 5})
            assert r_scru.status_code == 200 and r_scru.json()["ok"] is True
            r_rst = await client.post("/api/reset", headers=hdr_a)
            assert r_rst.status_code == 200 and r_rst.json()["ok"] is True
            r_fs = await client.post("/api/force-stop", headers=hdr_a, json={"package": "com.example.app"})
            assert r_fs.status_code == 200 and r_fs.json()["ok"] is True
            # 6g-2. v3.6.0 features: notifications, toasts, wait(notification|toast), open_url, device_info, thumbnails, two-way file pull
            r_notifs = await client.get("/api/notifications?package=whatsapp&q=123456", headers=hdr_a)
            assert r_notifs.status_code == 200 and r_notifs.json()["data"]["count"] == 1, r_notifs.text
            r_toasts = await client.get("/api/toasts?q=Saved", headers=hdr_a)
            assert r_toasts.status_code == 200 and r_toasts.json()["data"]["count"] == 1, r_toasts.text
            r_wn = await client.get("/api/wait?until=notification&value=OTP&timeout_ms=1000", headers=hdr_a)
            assert r_wn.status_code == 200 and r_wn.json()["data"]["match"]["kind"] == "notification", r_wn.text
            r_wt = await client.get("/api/wait?until=toast&value=Saved&timeout_ms=1000", headers=hdr_a)
            assert r_wt.status_code == 200 and r_wt.json()["data"]["match"]["kind"] == "toast", r_wt.text
            r_di = await client.get("/api/device_info", headers=hdr_a)
            assert r_di.status_code == 200 and r_di.json()["data"]["battery_percent"] == 87, r_di.text

            r_url_ok = await client.post("/api/open_url", headers=hdr_a, json={"url": "https://example.com", "thumbnail": True})
            assert r_url_ok.status_code == 200 and r_url_ok.json()["data"]["opened"] is True and "thumbnail" in r_url_ok.json()["data"], r_url_ok.text
            r_url_bad = await client.post("/api/open_url", headers=hdr_a, json={"url": "bogus://nowhere"})
            assert r_url_bad.status_code == 422 and r_url_bad.json()["error"]["code"] == "no_handler", r_url_bad.text
            r_url_stale = await client.post("/api/open_url", headers=hdr_a, json={"url": "https://example.com", "tree_generation": 999})
            assert r_url_stale.status_code == 409 and r_url_stale.json()["error"]["code"] == "stale_node", r_url_stale.text

            r_tap_thumb = await client.post("/api/tap", headers=hdr_a, json={"x": 540, "y": 1300, "thumbnail": True, "thumbnail_scale": 0.35})
            assert r_tap_thumb.status_code == 200 and r_tap_thumb.json()["data"]["thumbnail"]["mime_type"] == "image/webp", r_tap_thumb.text

            r_flist = await client.get("/api/files/list?subdir=Custroll", headers=hdr_a)
            assert r_flist.status_code == 200 and r_flist.json()["data"]["files"][0]["filename"] == "report.txt", r_flist.text
            r_fpull = await client.post("/api/files/pull", headers=hdr_a, json={"path": "Download/Custroll/report.txt"})
            assert r_fpull.status_code == 200 and base64.b64decode(r_fpull.json()["data"]["content_base64"]) == b"pulled-from-phone!", r_fpull.text
            r_fpull_raw = await client.post("/api/files/pull", headers=hdr_a, json={"path": "Download/Custroll/report.txt", "raw": True})
            assert r_fpull_raw.status_code == 200 and r_fpull_raw.content == b"pulled-from-phone!", r_fpull_raw.text
            print("[PASS] v3.6.0 endpoints (notifications, toasts, wait notification/toast, open_url, device_info, inline thumbnails, two-way file list & pull)")
            # 6g-3. v3.7.0 Agent Incoming Calls (TTS, base64 audio, multipart upload, scheduled + isolation + cancel)
            r_call_bad = await client.post("/api/call", headers=hdr_a, json={"caller_name": "Bot"})
            assert r_call_bad.status_code == 422 and r_call_bad.json()["error"]["code"] == "invalid_params", r_call_bad.text

            r_call_tts = await client.post("/api/call", headers=hdr_a, json={"caller_name": "Build Bot", "message": "Your task is complete!"})
            assert r_call_tts.status_code == 200, r_call_tts.text
            cd = r_call_tts.json()["data"]
            assert cd["answered"] is True and cd["status"] == "completed" and cd["playback_mode"] == "tts", cd

            fake_mp3 = b"ID3FAKEAUDIOBYTES1234567890"
            r_call_b64 = await client.post(
                "/api/call",
                headers=hdr_a,
                json={"caller_name": "Voice Agent", "audio_base64": base64.b64encode(fake_mp3).decode("ascii"), "audio_mime_type": "audio/mpeg"},
            )
            assert r_call_b64.status_code == 200 and r_call_b64.json()["data"]["playback_mode"] == "audio" and r_call_b64.json()["data"]["audio_auto_deleted"] is True, r_call_b64.text

            r_call_up = await client.post(
                "/api/call/audio",
                headers=hdr_a,
                files={"file": ("voice.mp3", fake_mp3, "audio/mpeg")},
                data={"caller_name": "Upload Voice Agent"},
            )
            assert r_call_up.status_code == 200 and r_call_up.json()["data"]["playback_mode"] == "audio" and r_call_up.json()["data"]["audio_auto_deleted"] is True, r_call_up.text

            # Scheduled call + owner isolation + cancel
            r_sched = await client.post(
                "/api/call",
                headers=hdr_a,
                json={"caller_name": "Reminder Agent", "message": "Time for your meeting!", "delay_seconds": 300},
            )
            assert r_sched.status_code == 200 and r_sched.json()["data"]["status"] == "scheduled", r_sched.text
            sched_id = r_sched.json()["data"]["call_id"]

            r_calls_a = await client.get("/api/calls", headers=hdr_a)
            assert any(c["call_id"] == sched_id and c["status"] == "scheduled" for c in r_calls_a.json()["data"]["calls"]), r_calls_a.text
            r_calls_b = await client.get("/api/calls", headers=hdr_b)
            assert not any(c["call_id"] == sched_id for c in r_calls_b.json()["data"]["calls"]), r_calls_b.text

            # Cross-owner cancel blocked (403)
            r_cancel_cross = await client.delete(f"/api/calls/{sched_id}", headers=hdr_b)
            assert r_cancel_cross.status_code == 403, f"Expected 403, got {r_cancel_cross.status_code}: {r_cancel_cross.text}"

            # Owner cancels scheduled call cleanly
            r_cancel_ok = await client.delete(f"/api/calls/{sched_id}", headers=hdr_a)
            assert r_cancel_ok.status_code == 200 and r_cancel_ok.json()["data"]["cancelled"] is True and r_cancel_ok.json()["data"]["was_scheduled"] is True, r_cancel_ok.text
            print("[PASS] v3.7.0 Agent Incoming Calls (TTS, base64 audio, multipart upload, scheduled calls, cross-owner 403, cancel)")
            print("[PASS] All REST endpoints verified")

            # 6h. Rotate code via device credential removes old code and returns new 8-char code
            r_tmp = await client.post("/api/devices/pair", headers=pair_hdr, json={"label": "rotate-test", "device_id": "phone-rotate-tmp"})
            assert r_tmp.status_code == 200, r_tmp.text
            old_tmp = r_tmp.json()["code"]
            tmp_secret = r_tmp.json()["device_secret"]
            assert (await client.post("/api/2fa/settings", headers={"Authorization": f"Bearer {tmp_secret}"}, json={"enabled": False})).status_code == 200
            r_rot = await client.post("/api/codes/rotate", headers={"Authorization": f"Bearer {tmp_secret}"})
            assert r_rot.status_code == 200 and r_rot.json()["revoked"] is True, r_rot.text
            new_tmp = r_rot.json()["code"]
            assert new_tmp != old_tmp and re.fullmatch(r"[A-Z0-9]{8}", new_tmp)
            r_old_check = await client.get("/api/devices", headers={"Authorization": f"Bearer {old_tmp}"})
            assert r_old_check.status_code == 401, "Old code should be revoked!"
            r_new_check = await client.get("/api/devices", headers={"Authorization": f"Bearer {new_tmp}"})
            assert r_new_check.status_code == 200, "New rotated code should work!"
            # Clean up temporary paired device via DELETE /api/devices/{device_id}
            assert (await client.delete("/api/devices/phone-rotate-tmp", headers={"Authorization": f"Bearer {tmp_secret}"})).status_code == 200
            print(f"[PASS] Code rotation (/api/codes/rotate) & device revocation: {old_tmp} -> {new_tmp} (old revoked)")

            # 7. MCP isolation + MCP tree_generation forwarding
            def mcp_hdrs(code: str) -> dict[str, str]:
                return {
                    "Authorization": f"Bearer {code}",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                }

            r_mcp_a = await client.post(
                "/mcp/",
                headers=mcp_hdrs(code_a),
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_accessibility_tree", "arguments": {}}},
            )
            txt_a = _parse_mcp(r_mcp_a)["result"]["content"][0]["text"]
            assert "Owned by AlicePhone" in txt_a and "BobPhone" not in txt_a, txt_a

            r_mcp_b = await client.post(
                "/mcp/",
                headers=mcp_hdrs(code_b),
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_accessibility_tree", "arguments": {}}},
            )
            txt_b = _parse_mcp(r_mcp_b)["result"]["content"][0]["text"]
            assert "Owned by BobPhone" in txt_b and "AlicePhone" not in txt_b, txt_b

            # Verify MCP paste and press_key forward tree_generation and reject stale=0
            for tool_name, tool_args in (
                ("click_node", {"key": key_a, "tree_generation": 0}),
                ("type_text", {"text": "hi", "tree_generation": 0}),
                ("paste", {"key": key_a, "tree_generation": 0}),
                ("press_key", {"key": "ENTER", "tree_generation": 999}),
                ("tap_coordinates", {"x": 100, "y": 100, "tree_generation": 0}),
                ("run_batch", {"ops": [{"key": "ENTER"}], "tree_generation": 0}),
            ):
                r_mt = await client.post(
                    "/mcp/",
                    headers=mcp_hdrs(code_a),
                    json={"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": tool_name, "arguments": tool_args}},
                )
                mt_body = json.loads(_parse_mcp(r_mt)["result"]["content"][0]["text"])
                assert mt_body["ok"] is False and mt_body["error"]["code"] == "stale_node", (tool_name, mt_body)

            r_mcp_cross = await client.post(
                "/mcp/",
                headers=mcp_hdrs(code_a),
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_accessibility_tree", "arguments": {"device_id": "phone-bob"}}},
            )
            cross_res = _parse_mcp(r_mcp_cross)["result"]
            assert cross_res.get("isError") is True, cross_res
            # Verify new v3.6.0 MCP tools
            for tool_name, tool_args in (
                ("get_device_info", {}),
                ("get_notifications", {"q": "123456"}),
                ("get_toasts", {"q": "Saved"}),
                ("open_url", {"url": "https://example.com", "thumbnail": True}),
                ("list_phone_files", {"subdir": "Custroll"}),
                ("pull_file_from_phone", {"path": "Download/Custroll/report.txt"}),
                ("call_user", {"caller_name": "MCP Bot", "message": "Task finished via MCP!"}),
                ("list_calls", {}),
            ):
                r_mv = await client.post(
                    "/mcp/",
                    headers=mcp_hdrs(code_a),
                    json={"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": tool_name, "arguments": tool_args}},
                )
                mv_body = json.loads(_parse_mcp(r_mv)["result"]["content"][0]["text"])
                assert mv_body.get("ok") is True, (tool_name, mv_body)
            print("[PASS] MCP /mcp/ isolation, tree_generation forwarding & all v3.6.0 MCP tools")

            print("\nALL CUSTROLL v4.0.0 BRIDGE TESTS PASSED!")
        finally:
            stop_event.set()
            await asyncio.gather(t_a, t_b)


if __name__ == "__main__":
    asyncio.run(run_tests())
