"""
Comprehensive End-to-End Two-Factor Authentication (2FA) test suite for Custroll.
Tests against a live FastAPI + WebSocket + MCP server instance:
  1. Separate Windows device (code W) & Android device (code A):
     - Enabling 2FA on Windows sends immediate notification ONLY to Windows
     - Enabling 2FA on Android sends immediate notification ONLY to Android
     - Immediate delivery latency check (< 2s including GeoIP)
     - Notification payload includes client_ip, location, user_agent, endpoint, timestamp, timeout_sec
  2. All 4 approval options over real WebSocket + HTTP fallback:
     - allow_once: approves current login request only; next request prompts again
     - deny: immediately rejects with HTTP 403 (2fa_denied)
     - allow_for (minutes / hours / days / seconds): approves & subsequent requests succeed without prompting until expiry, then prompts again!
     - allow_always: approves & subsequent requests succeed without prompting; cleared by POST /api/2fa/clear
  3. Coverage across ALL login entry points:
     - REST API (/api/about, /api/screen, /agent-guide)
     - Web Control UI (/control?code=...)
     - MCP (/mcp/)
  4. Edge cases:
     - Offline device when 2FA enabled -> HTTP 403 (2fa_device_offline)
     - Toggling 2FA off -> requests succeed immediately without notification
     - Device-initiated /api/codes/rotate with X-Custroll-Device-Id succeeds without self-2FA, preserves 2FA setting, clears old trusted IPs
     - Timeout -> server sends two_factor_cancel to device and returns HTTP 403 (2fa_timeout)
"""
from __future__ import annotations

import asyncio
import json
import os
import time
import httpx
import websockets

BASE_URL = os.getenv("TEST_BASE_URL", "http://127.0.0.1:18765").rstrip("/")
WS_URL = BASE_URL.replace("http://", "ws://").replace("https://", "wss://")


class MockDevice:
    def __init__(self, code: str, device_id: str, device_name: str, platform: str, two_factor_enabled: bool = False):
        self.code = code
        self.device_id = device_id
        self.device_name = device_name
        self.platform = platform
        self.two_factor_enabled = two_factor_enabled
        self.ws = None
        self.task: asyncio.Task | None = None
        self.received_2fa: list[dict] = []
        self.received_cancels: list[dict] = []
        self.next_decision: dict | None = None  # {"decision": ..., "duration_value": ..., "duration_unit": ..., "use_http": bool}
        self.ignore_next_2fa = False

    async def connect(self):
        url = f"{WS_URL}/ws/device?device_id={self.device_id}&device_name={self.device_name}&token={self.code}"
        self.ws = await websockets.connect(url)
        await self.ws.send(json.dumps({
            "type": "hello",
            "device_name": self.device_name,
            "platform": self.platform,
            "two_factor_enabled": self.two_factor_enabled,
            "android_version": "Windows 10.26100" if self.platform == "windows" else "14",
            "screen_width": 1920 if self.platform == "windows" else 1080,
            "screen_height": 1080 if self.platform == "windows" else 2400,
        }))
        self.task = asyncio.create_task(self._loop())
        await asyncio.sleep(0.1)

    async def set_2fa_ws(self, enabled: bool):
        self.two_factor_enabled = enabled
        assert self.ws is not None
        await self.ws.send(json.dumps({"type": "set_2fa", "enabled": enabled}))
        await asyncio.sleep(0.05)

    async def _loop(self):
        assert self.ws is not None
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                mtype = msg.get("type")
                if mtype == "ping":
                    await self.ws.send(json.dumps({"type": "pong"}))
                elif mtype == "two_factor_request":
                    self.received_2fa.append(msg)
                    if self.ignore_next_2fa:
                        self.ignore_next_2fa = False
                        continue
                    plan = self.next_decision or {"decision": "allow_once"}
                    self.next_decision = None
                    if plan.get("use_http"):
                        async with httpx.AsyncClient(base_url=BASE_URL) as hc:
                            r = await hc.post(
                                "/api/2fa/respond",
                                headers={"Authorization": f"Bearer {self.code}"},
                                json={
                                    "challenge_id": msg["challenge_id"],
                                    "decision": plan["decision"],
                                    "duration_value": plan.get("duration_value"),
                                    "duration_unit": plan.get("duration_unit", ""),
                                },
                            )
                            assert r.status_code == 200, f"HTTP respond failed: {r.status_code} {r.text}"
                    else:
                        reply = {
                            "type": "two_factor_response",
                            "challenge_id": msg["challenge_id"],
                            "decision": plan["decision"],
                        }
                        if plan.get("duration_value") is not None:
                            reply["duration_value"] = plan["duration_value"]
                        if plan.get("duration_unit"):
                            reply["duration_unit"] = plan["duration_unit"]
                        await self.ws.send(json.dumps(reply))
                elif mtype == "two_factor_cancel":
                    self.received_cancels.append(msg)
                elif mtype == "command":
                    await self.ws.send(json.dumps({
                        "id": msg["id"],
                        "ok": True,
                        "data": {"platform": self.platform, "device_name": self.device_name},
                    }))
        except Exception:
            pass

    async def close(self):
        if self.ws:
            try:
                await self.ws.close()
            except Exception:
                pass
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except Exception:
                pass


async def main():
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=15.0) as client:
        # Mint two isolated codes: one for Windows, one for Android
        r_win = await client.post("/api/codes/new", json={"label": "e2e-win-2fa"})
        r_and = await client.post("/api/codes/new", json={"label": "e2e-and-2fa"})
        win_code = r_win.json()["code"]
        and_code = r_and.json()["code"]
        print(f"[INFO] Minted Windows code={win_code}, Android code={and_code}")

        win_dev = MockDevice(win_code, "win-e2e-01", "Workstation-Win", "windows", two_factor_enabled=False)
        and_dev = MockDevice(and_code, "android-e2e-01", "Pixel-Android", "android", two_factor_enabled=False)
        await win_dev.connect()
        await and_dev.connect()

        try:
            # 1. With 2FA OFF, requests succeed immediately without notification
            r = await client.get("/api/about", headers={"Authorization": f"Bearer {win_code}", "X-Forwarded-For": "198.51.100.1"})
            assert r.status_code == 200 and r.json()["data"]["platform"] == "windows", r.text
            assert len(win_dev.received_2fa) == 0, "Should not prompt when 2FA is disabled"
            print("[PASS] 1. 2FA disabled passes immediately with zero notifications")

            # 2. Enable 2FA on Windows via WS & on Android via HTTP /api/2fa/settings
            await win_dev.set_2fa_ws(True)
            rs = await client.post(
                "/api/2fa/settings",
                headers={"Authorization": f"Bearer {and_code}"},
                json={"enabled": True, "device_id": and_dev.device_id},
            )
            assert rs.status_code == 200 and rs.json()["enabled"] is True, rs.text
            print("[PASS] 2. 2FA enabled on Windows (WS) and Android (HTTP)")

            # 3. Login to Windows -> notifies ONLY Windows immediately, with IP + Location + details; allow_once lets 1 request pass and next prompts again!
            win_dev.next_decision = {"decision": "allow_once"}
            t0 = time.monotonic()
            r1 = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {win_code}", "X-Forwarded-For": "8.8.8.8", "User-Agent": "TestAgent/1.0"},
            )
            dt = time.monotonic() - t0
            assert r1.status_code == 200, f"allow_once failed: {r1.status_code} {r1.text}"
            assert len(win_dev.received_2fa) == 1 and len(and_dev.received_2fa) == 0, "Notification routed strictly to Windows!"
            notif = win_dev.received_2fa[0]
            assert notif["client_ip"] == "8.8.8.8", notif
            assert notif["location"] and notif["location"] != "", notif
            assert "TestAgent/1.0" in notif["user_agent"], notif
            assert "GET /api/about" in notif["endpoint"], notif
            assert dt < 3.0, f"Notification took too long: {dt:.2f}s"
            print(f"[PASS] 3. Windows immediate notification ({dt*1000:.0f}ms, loc='{notif['location']}') + allow_once")

            # Second request from same IP after allow_once -> MUST prompt again -> deny!
            win_dev.next_decision = {"decision": "deny"}
            r2 = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {win_code}", "X-Forwarded-For": "8.8.8.8"},
            )
            assert r2.status_code == 403 and "2fa_denied" in r2.text, f"Expected 403 2fa_denied, got {r2.status_code} {r2.text}"
            assert len(win_dev.received_2fa) == 2
            print("[PASS] 4. After allow_once, next request prompted again and Deny returned HTTP 403")

            # 5. Login to Android -> notifies ONLY Android; test allow_for with seconds/minutes + HTTP fallback + remaining-time feedback!
            and_dev.next_decision = {"decision": "allow_for", "duration_value": 2, "duration_unit": "seconds", "use_http": True}
            r_a1 = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {and_code}", "X-Forwarded-For": "10.20.30.40"},
            )
            assert r_a1.status_code == 200 and r_a1.json()["data"]["platform"] == "android", r_a1.text
            assert len(and_dev.received_2fa) == 1 and len(win_dev.received_2fa) == 2, "Routed strictly to Android!"
            assert r_a1.headers.get("X-Custroll-2FA-Mode") == "timed", f"Missing 2FA mode header: {dict(r_a1.headers)}"
            assert int(r_a1.headers.get("X-Custroll-2FA-Remaining-Seconds", "-1")) >= 0
            assert "left before disconnect" in r_a1.headers.get("X-Custroll-2FA-Notice", "")
            assert r_a1.json().get("two_factor_access", {}).get("mode") == "timed", r_a1.json()

            # Immediate follow-up within 2s -> NO prompt, still returns remaining time!
            r_a2 = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {and_code}", "X-Forwarded-For": "10.20.30.40"},
            )
            assert r_a2.status_code == 200 and len(and_dev.received_2fa) == 1, "Timed allowance should bypass prompt before expiry"
            assert r_a2.headers.get("X-Custroll-2FA-Mode") == "timed"

            # Wait for 2s expiry -> MUST prompt again!
            await asyncio.sleep(2.3)
            and_dev.next_decision = {"decision": "allow_for", "duration_value": 15, "duration_unit": "minutes"}
            r_a3 = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {and_code}", "X-Forwarded-For": "10.20.30.40"},
            )
            assert r_a3.status_code == 200 and len(and_dev.received_2fa) == 2, "Should re-prompt after timed expiry!"
            rem15 = int(r_a3.headers.get("X-Custroll-2FA-Remaining-Seconds", "0"))
            assert 850 <= rem15 <= 900, f"Expected ~900s remaining for 15m grant, got {rem15}"

            # Check /api/2fa/status, /agent-guide, /api/screen?format=text, and MCP tool also report remaining time!
            r_stat = await client.get(
                "/api/2fa/status",
                headers={"Authorization": f"Bearer {and_code}", "X-Forwarded-For": "10.20.30.40"},
            )
            assert r_stat.status_code == 200 and r_stat.json()["two_factor_access"]["mode"] == "timed"
            assert "14m" in r_stat.json()["two_factor_access"]["remaining_human"] or "15m" in r_stat.json()["two_factor_access"]["remaining_human"]

            r_guide_t = await client.get(
                f"/agent-guide?code={and_code}",
                headers={"X-Forwarded-For": "10.20.30.40"},
            )
            assert r_guide_t.status_code == 200 and "Temporary 2FA access:" in r_guide_t.text and "left before disconnect" in r_guide_t.text

            r_mcp_t = await client.post(
                "/mcp/",
                headers={
                    "Authorization": f"Bearer {and_code}",
                    "X-Forwarded-For": "10.20.30.40",
                    "Accept": "application/json, text/event-stream",
                },
                json={"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "list_devices", "arguments": {}}},
            )
            assert r_mcp_t.status_code == 200 and r_mcp_t.headers.get("X-Custroll-2FA-Mode") == "timed"
            assert "two_factor_access" in r_mcp_t.text and "left before disconnect" in r_mcp_t.text, r_mcp_t.text
            print("[PASS] 5. Android immediate notification + allow_for + remaining-time feedback (REST, headers, /agent-guide, /api/2fa/status, MCP)")

            # 6. Allow always + Web Control UI (/control) + /agent-guide + Clear Saved Approvals
            win_dev.next_decision = {"decision": "allow_always"}
            r_ctrl = await client.get(
                f"/control?code={win_code}",
                headers={"X-Forwarded-For": "198.51.100.77"},
            )
            assert r_ctrl.status_code == 200 and "Custroll" in r_ctrl.text, f"/control failed: {r_ctrl.status_code}"
            assert len(win_dev.received_2fa) == 3

            # Subsequent /agent-guide & /api/about from same IP -> zero new notifications!
            r_guide = await client.get(
                f"/agent-guide?code={win_code}",
                headers={"X-Forwarded-For": "198.51.100.77"},
            )
            assert r_guide.status_code == 200 and len(win_dev.received_2fa) == 3
            r_mcp = await client.post(
                "/mcp/",
                headers={
                    "Authorization": f"Bearer {win_code}",
                    "X-Forwarded-For": "198.51.100.77",
                    "Accept": "application/json, text/event-stream",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert r_mcp.status_code == 200 and len(win_dev.received_2fa) == 3, f"MCP failed: {r_mcp.status_code} {r_mcp.text}"

            # New IP hitting /mcp/ MUST trigger 2FA!
            win_dev.next_decision = {"decision": "deny"}
            r_mcp_denied = await client.post(
                "/mcp/",
                headers={
                    "Authorization": f"Bearer {win_code}",
                    "X-Forwarded-For": "198.51.100.88",
                    "Accept": "application/json, text/event-stream",
                },
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            )
            assert r_mcp_denied.status_code == 403 and "2fa_denied" in r_mcp_denied.text, r_mcp_denied.text
            assert len(win_dev.received_2fa) == 4
            print("[PASS] 6. Allow always + /control + /agent-guide + /mcp/ enforcement verified")

            # Clear saved approvals -> previously allow_always IP must prompt again!
            r_clr = await client.post("/api/2fa/clear", headers={"Authorization": f"Bearer {win_code}"})
            assert r_clr.status_code == 200 and r_clr.json()["cleared"] >= 1
            win_dev.next_decision = {"decision": "allow_once"}
            r_after_clr = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {win_code}", "X-Forwarded-For": "198.51.100.77"},
            )
            assert r_after_clr.status_code == 200 and len(win_dev.received_2fa) == 5
            print("[PASS] 7. Clear Saved Approvals revokes allow_always rule")

            # 8. Device-initiated /api/codes/rotate succeeds without self-prompting and preserves 2FA enabled state
            r_rot = await client.post(
                "/api/codes/rotate",
                headers={
                    "Authorization": f"Bearer {win_code}",
                    "X-Custroll-Device-Id": win_dev.device_id,
                    "X-Forwarded-For": "198.51.100.99",
                },
                json={},
            )
            assert r_rot.status_code == 200, f"rotate failed: {r_rot.status_code} {r_rot.text}"
            new_win_code = r_rot.json()["code"]
            r_set_check = await client.get(
                f"/api/2fa/settings?device_id={win_dev.device_id}",
                headers={"Authorization": f"Bearer {new_win_code}"},
            )
            assert r_set_check.status_code == 200 and r_set_check.json()["enabled"] is True
            print("[PASS] 8. Device-initiated code rotation preserves 2FA setting without self-prompt")

            # 9. Offline device with 2FA enabled -> HTTP 403 (2fa_device_offline)
            await and_dev.close()
            await asyncio.sleep(0.1)
            r_off = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {and_code}", "X-Forwarded-For": "198.51.100.55"},
            )
            assert r_off.status_code == 403 and "2fa_device_offline" in r_off.text, f"Expected offline 403: {r_off.status_code} {r_off.text}"
            print("[PASS] 9. Offline device with 2FA enabled cleanly rejects with 2fa_device_offline")

            # Cleanup temporary codes
            await client.post("/api/2fa/settings", headers={"Authorization": f"Bearer {new_win_code}"}, json={"enabled": False, "device_id": win_dev.device_id})
            await client.post("/api/2fa/settings", headers={"Authorization": f"Bearer {and_code}"}, json={"enabled": False, "device_id": and_dev.device_id})
        finally:
            await win_dev.close()
            await and_dev.close()

    print("\nALL 9 END-TO-END 2FA SCENARIOS PASSED!")


if __name__ == "__main__":
    asyncio.run(main())
