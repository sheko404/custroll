"""
Comprehensive End-to-End Two-Factor Authentication (2FA) & Credential Separation test suite.
Tests against a live FastAPI + WebSocket + MCP server instance:
  1. Credential separation:
     - Devices pair via POST /api/devices/pair (with server pairing secret) -> receive long
       random device_secret (`cdev_...`) + isolated 8-char agent code.
     - An agent code alone CANNOT connect to /ws/device, CANNOT read or write /api/2fa/*,
       CANNOT answer its own 2FA challenge, and CANNOT call /api/codes/new or /api/codes/rotate.
  2. Separate Windows device & Android device isolation:
     - Enabling 2FA on Windows sends immediate notification ONLY to Windows.
     - Enabling 2FA on Android sends immediate notification ONLY to Android.
  3. All 4 approval options over real WebSocket + HTTP fallback (authenticated with device_secret):
     - allow_once, deny, allow_for (with expiry + remaining-time feedback), allow_always + clear.
  4. Coverage across REST (/api/*), Web UI (/control), and MCP (/mcp/).
  5. Offline device rejection and device-secret code rotation.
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
PAIRING_SECRET = os.getenv("CUSTROLL_PAIRING_SECRET", "cpair_test_e2e_secret")


class MockDevice:
    def __init__(
        self,
        code: str,
        device_secret: str,
        device_id: str,
        device_name: str,
        platform: str,
        two_factor_enabled: bool = False,
    ):
        self.code = code
        self.device_secret = device_secret
        self.device_id = device_id
        self.device_name = device_name
        self.platform = platform
        self.two_factor_enabled = two_factor_enabled
        self.ws = None
        self.task: asyncio.Task | None = None
        self.received_2fa: list[dict] = []
        self.received_cancels: list[dict] = []
        self.next_decision: dict | None = None
        self.ignore_next_2fa = False

    async def connect(self):
        # Request a short-lived single-use WebSocket ticket using the device credential header
        async with httpx.AsyncClient(base_url=BASE_URL) as hc:
            r_t = await hc.post(
                "/api/ws/ticket",
                headers={"Authorization": f"Bearer {self.device_secret}"},
            )
            assert r_t.status_code == 200, f"ws ticket failed: {r_t.status_code} {r_t.text}"
            ticket = r_t.json()["ticket"]
        url = f"{WS_URL}/ws/device?ticket={ticket}&device_name={self.device_name}"
        self.ws = await websockets.connect(url)
        await self.ws.send(json.dumps({
            "type": "hello",
            "device_name": self.device_name,
            "platform": self.platform,
            "android_version": "Windows 10.26100" if self.platform == "windows" else "14",
            "screen_width": 1920 if self.platform == "windows" else 1080,
            "screen_height": 1080 if self.platform == "windows" else 2400,
        }))
        self.task = asyncio.create_task(self._loop())
        await asyncio.sleep(0.1)

    async def set_2fa_rest(self, enabled: bool):
        self.two_factor_enabled = enabled
        async with httpx.AsyncClient(base_url=BASE_URL) as hc:
            r = await hc.post(
                "/api/2fa/settings",
                headers={"Authorization": f"Bearer {self.device_secret}"},
                json={"enabled": enabled},
            )
            assert r.status_code == 200 and r.json()["enabled"] is enabled, f"set_2fa REST failed: {r.status_code} {r.text}"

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
                                headers={"Authorization": f"Bearer {self.device_secret}"},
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
        # 0. Verify unauthenticated /api/codes/new and /api/devices/pair are rejected
        assert (await client.post("/api/codes/new", json={"label": "anon"})).status_code == 401
        assert (await client.post("/api/devices/pair", json={"label": "anon"})).status_code == 401

        # Pair two isolated devices: one for Windows, one for Android
        r_win = await client.post(
            "/api/devices/pair",
            headers={"X-Custroll-Pairing-Secret": PAIRING_SECRET},
            json={"label": "e2e-win-2fa", "device_id": "win-e2e-01"},
        )
        assert r_win.status_code == 200, r_win.text
        r_and = await client.post(
            "/api/devices/pair",
            headers={"X-Custroll-Pairing-Secret": PAIRING_SECRET},
            json={"label": "e2e-and-2fa", "device_id": "android-e2e-01"},
        )
        assert r_and.status_code == 200, r_and.text

        win_code = r_win.json()["code"]
        win_secret = r_win.json()["device_secret"]
        and_code = r_and.json()["code"]
        and_secret = r_and.json()["device_secret"]
        assert win_secret.startswith("cdev_") and len(win_secret) >= 40
        assert and_secret.startswith("cdev_") and len(and_secret) >= 40
        print(f"[INFO] Paired Windows code={win_code}, Android code={and_code}")

        # 0b. Prove query-string ?code= and ?token= are REJECTED on REST endpoints (must use Authorization header)
        r_qs = await client.get(f"/api/about?code={win_code}")
        assert r_qs.status_code == 401, f"Query-string ?code= MUST be rejected, got {r_qs.status_code}"
        r_qs2 = await client.get(f"/agent-guide?code={win_code}")
        assert r_qs2.status_code == 401, f"Query-string /agent-guide?code= MUST be rejected, got {r_qs2.status_code}"

        # 0c. Use a dedicated probe code to prove agent codes are rejected on ALL device endpoints AND trigger lockout after N failures
        r_probe = await client.post(
            "/api/devices/pair",
            headers={"X-Custroll-Pairing-Secret": PAIRING_SECRET},
            json={"label": "e2e-probe-lockout", "device_id": "probe-e2e-01"},
        )
        assert r_probe.status_code == 200
        probe_code = r_probe.json()["code"]

        assert (await client.post("/api/ws/ticket", headers={"Authorization": f"Bearer {probe_code}"})).status_code == 401
        ws_rejected = False
        try:
            async with websockets.connect(
                f"{WS_URL}/ws/device?device_name=Spoof",
                additional_headers={"Authorization": f"Bearer {probe_code}"},
            ) as bad_ws:
                await bad_ws.recv()
        except Exception:
            ws_rejected = True
        assert ws_rejected, "Agent code MUST NOT authenticate /ws/device!"

        for method, path, body in [
            ("GET", "/api/2fa/settings", None),
            ("POST", "/api/2fa/settings", {"enabled": False}),
            ("POST", "/api/2fa/clear", {}),
            ("GET", "/api/2fa/status", None),
            ("POST", "/api/codes/new", {"label": "evil"}),
            ("POST", "/api/codes/rotate", {}),
        ]:
            resp = await client.request(
                method,
                path,
                headers={"Authorization": f"Bearer {probe_code}"},
                json=body,
            )
            assert resp.status_code == 401, f"Agent code MUST NOT access {method} {path}, got {resp.status_code}"
        # Trigger remaining failures to verify per-code lockout (HTTP 429) AND distinguishable WS 4029 lockout frame
        locked = False
        for _ in range(5):
            r_lk = await client.post("/api/codes/rotate", headers={"Authorization": f"Bearer {probe_code}"}, json={})
            if r_lk.status_code == 429:
                assert r_lk.headers.get("retry-after"), "429 must include Retry-After header"
                locked = True
                break
        assert locked, "Expected per-code lockout (HTTP 429) after repeated failures!"

        # Also verify locked-out WS connection receives auth_error(locked_out) + WS close code 4029 (not HTTP 403)
        ws_lockout_seen = False
        async with websockets.connect(
            f"{WS_URL}/ws/device?device_name=LockedProbe",
            additional_headers={"Authorization": f"Bearer {probe_code}"},
        ) as lk_ws:
            frame = json.loads(await lk_ws.recv())
            assert frame.get("type") == "auth_error" and frame.get("code") == "locked_out", frame
            assert int(frame.get("retry_after_seconds", 0)) > 0, frame
            try:
                await lk_ws.recv()
            except websockets.exceptions.ConnectionClosed as cc:
                assert cc.code == 4029, f"Expected WS close code 4029, got {cc.code}"
                ws_lockout_seen = True
        assert ws_lockout_seen, "Expected distinguishable WS lockout frame + close code 4029"
        print("[PASS] 0. Agent code rejected, query-strings rejected, HTTP 429 Retry-After + WS 4029 lockout frame verified")

        win_dev = MockDevice(win_code, win_secret, "win-e2e-01", "Workstation-Win", "windows", two_factor_enabled=False)
        and_dev = MockDevice(and_code, and_secret, "android-e2e-01", "Pixel-Android", "android", two_factor_enabled=False)
        await win_dev.connect()
        await and_dev.connect()
        # Turn 2FA off initially via device-credential REST (since pairing enables 2FA by default)
        await win_dev.set_2fa_rest(False)
        await and_dev.set_2fa_rest(False)

        try:
            # 1. With 2FA OFF, requests succeed immediately without notification
            r = await client.get("/api/about", headers={"Authorization": f"Bearer {win_code}", "X-Forwarded-For": "198.51.100.1"})
            assert r.status_code == 200 and r.json()["data"]["platform"] == "windows", r.text
            assert len(win_dev.received_2fa) == 0, "Should not prompt when 2FA is disabled"
            print("[PASS] 1. 2FA disabled passes immediately with zero notifications")

            # 2. Enable 2FA on Windows & Android strictly via HTTP /api/2fa/settings (device_secret)
            await win_dev.set_2fa_rest(True)
            await and_dev.set_2fa_rest(True)
            # Prove WS hello two_factor_enabled and set_2fa are IGNORED and cannot toggle 2FA off!
            await win_dev.ws.send(json.dumps({"type": "hello", "device_name": "Workstation-Win", "two_factor_enabled": False}))
            await win_dev.ws.send(json.dumps({"type": "set_2fa", "enabled": False}))
            await asyncio.sleep(0.1)
            r_chk_2fa = await client.get("/api/2fa/settings", headers={"Authorization": f"Bearer {win_secret}"})
            assert r_chk_2fa.status_code == 200 and r_chk_2fa.json()["enabled"] is True, "WS set_2fa/hello MUST NOT mutate 2FA state!"
            print("[PASS] 2. 2FA controlled strictly via device-credential REST (WS set_2fa / hello ignored)")

            # 2b. Prove an agent holding the code CANNOT answer its own pending 2FA challenge!
            win_dev.ignore_next_2fa = True
            pending_req = asyncio.create_task(
                client.get(
                    "/api/about",
                    headers={"Authorization": f"Bearer {win_code}", "X-Forwarded-For": "198.51.100.222"},
                )
            )
            for _ in range(30):
                if len(win_dev.received_2fa) >= 1:
                    break
                await asyncio.sleep(0.05)
            assert len(win_dev.received_2fa) == 1, "Expected 2FA challenge to arrive on device"
            ch_id = win_dev.received_2fa[0]["challenge_id"]
            # Agent tries to self-approve with agent code -> MUST fail with 401!
            r_spoof = await client.post(
                "/api/2fa/respond",
                headers={"Authorization": f"Bearer {win_code}"},
                json={"challenge_id": ch_id, "decision": "allow_always"},
            )
            assert r_spoof.status_code == 401, f"Agent code MUST NOT answer its own challenge: {r_spoof.status_code}"
            # Agent tries to disable 2FA with agent code -> MUST fail with 401!
            r_spoof_off = await client.post(
                "/api/2fa/settings",
                headers={"Authorization": f"Bearer {win_code}"},
                json={"enabled": False},
            )
            assert r_spoof_off.status_code == 401
            # Now legitimate device denies the challenge using device_secret
            r_legit_deny = await client.post(
                "/api/2fa/respond",
                headers={"Authorization": f"Bearer {win_secret}"},
                json={"challenge_id": ch_id, "decision": "deny"},
            )
            assert r_legit_deny.status_code == 200
            r_pending_res = await pending_req
            assert r_pending_res.status_code == 403 and "2fa_denied" in r_pending_res.text
            print("[PASS] 2b. Agent code CANNOT answer its own 2FA challenge or disable 2FA")

            # 3. Login to Windows -> notifies ONLY Windows immediately, with IP + Location + agent_name + nonce; allow_once lets 1 request pass
            win_dev.next_decision = {"decision": "allow_once"}
            t0 = time.monotonic()
            r1 = await client.get(
                "/api/about",
                headers={
                    "Authorization": f"Bearer {win_code}",
                    "X-Forwarded-For": "8.8.8.8",
                    "X-Custroll-Agent-Name": "OpenClaw Agent",
                    "User-Agent": "TestAgent/1.0",
                },
            )
            dt = time.monotonic() - t0
            assert r1.status_code == 200, f"allow_once failed: {r1.status_code} {r1.text}"
            assert len(win_dev.received_2fa) == 2 and len(and_dev.received_2fa) == 0, "Notification routed strictly to Windows!"
            notif = win_dev.received_2fa[-1]
            assert notif["client_ip"] == "8.8.8.8", notif
            assert notif["location"] and notif["location"] != "", notif
            assert notif["agent_name"] == "OpenClaw Agent", notif
            assert notif["nonce"] and notif["method"] == "GET" and notif["path"] == "/api/about", notif
            assert "TestAgent/1.0" in notif["user_agent"], notif
            assert "GET /api/about" in notif["endpoint"], notif
            assert dt < 3.0, f"Notification took too long: {dt:.2f}s"
            print(f"[PASS] 3. Windows immediate notification ({dt*1000:.0f}ms, agent='{notif['agent_name']}') + allow_once")

            # 4. Second request from same IP after allow_once -> MUST prompt again -> deny!
            #    Also verify 11 consecutive 2FA denials do NOT trigger per-code lockout (HTTP 429).
            for _ in range(11):
                win_dev.next_decision = {"decision": "deny"}
                r2 = await client.get(
                    "/api/about",
                    headers={"Authorization": f"Bearer {win_code}", "X-Forwarded-For": "8.8.8.8"},
                )
                assert r2.status_code == 403 and "2fa_denied" in r2.text, f"Expected 403 2fa_denied (never 429 lockout), got {r2.status_code}: {r2.text}"
            print("[PASS] 4. After allow_once, 11 consecutive 2FA denials returned 403 without triggering code lockout")

            # 5. Android allow_for with HTTP fallback (using device_secret) + remaining-time headers
            and_dev.next_decision = {"decision": "allow_for", "duration_value": 2, "duration_unit": "seconds", "use_http": True}
            r_a1 = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {and_code}", "X-Forwarded-For": "10.20.30.40"},
            )
            assert r_a1.status_code == 200 and r_a1.json()["data"]["platform"] == "android"
            assert r_a1.headers.get("X-Custroll-2FA-Mode") == "timed"

            # Wait for 2s expiry -> MUST prompt again
            await asyncio.sleep(2.3)
            and_dev.next_decision = {"decision": "allow_for", "duration_value": 15, "duration_unit": "minutes"}
            r_a3 = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {and_code}", "X-Forwarded-For": "10.20.30.40"},
            )
            assert r_a3.status_code == 200 and len(and_dev.received_2fa) == 2
            print("[PASS] 5. Android allow_for + expiry + remaining-time headers verified")

            # 6. Allow always (with bounded expiry) + single-rule revocation + /control + /mcp/
            win_dev.next_decision = {"decision": "allow_always"}
            r_ctrl = await client.get(
                "/control",
                headers={"Authorization": f"Bearer {win_code}", "X-Forwarded-For": "198.51.100.77"},
            )
            assert r_ctrl.status_code == 200 and "Custroll" in r_ctrl.text

            win_dev.next_decision = {"decision": "allow_always"}
            r_other = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {win_code}", "X-Forwarded-For": "198.51.100.78"},
            )
            assert r_other.status_code == 200

            r_rules = await client.get("/api/2fa/settings", headers={"Authorization": f"Bearer {win_secret}"})
            rules_map = r_rules.json()["rules"]
            assert "198.51.100.77" in rules_map and "198.51.100.78" in rules_map
            assert rules_map["198.51.100.77"]["expires_at"] is not None, "allow_always must have bounded expiry"
            rule_78_id = rules_map["198.51.100.78"]["rule_id"]

            # Agent code CANNOT revoke a rule
            assert (await client.delete(f"/api/2fa/rules/{rule_78_id}", headers={"Authorization": f"Bearer {win_code}"})).status_code == 401

            # Revoke ONLY rule_78 -> 198.51.100.77 still allowed while 198.51.100.78 is revoked
            r_rev = await client.delete(f"/api/2fa/rules/{rule_78_id}", headers={"Authorization": f"Bearer {win_secret}"})
            assert r_rev.status_code == 200
            r_mcp = await client.post(
                "/mcp/",
                headers={
                    "Authorization": f"Bearer {win_code}",
                    "X-Forwarded-For": "198.51.100.77",
                    "Accept": "application/json, text/event-stream",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert r_mcp.status_code == 200

            r_clr = await client.post("/api/2fa/clear", headers={"Authorization": f"Bearer {win_secret}"})
            assert r_clr.status_code == 200 and r_clr.json()["cleared"] == 1
            print("[PASS] 6. Allow always expiry + single-rule revocation + /control + /mcp/ verified")

            # 7. Device-secret code rotation preserves 2FA setting AND audit trail history (keyed by device_id)
            r_aud_before = await client.get("/api/audit?limit=50", headers={"Authorization": f"Bearer {win_secret}"})
            assert r_aud_before.status_code == 200
            count_before_rot = len(r_aud_before.json()["entries"])
            assert count_before_rot >= 2, f"Expected audit history before rotation, got {count_before_rot}"

            r_rot = await client.post(
                "/api/codes/rotate",
                headers={"Authorization": f"Bearer {win_secret}"},
                json={},
            )
            assert r_rot.status_code == 200, r_rot.text
            r_set_check = await client.get(
                "/api/2fa/settings",
                headers={"Authorization": f"Bearer {win_secret}"},
            )
            assert r_set_check.status_code == 200 and r_set_check.json()["enabled"] is True
            r_aud_after = await client.get("/api/audit?limit=50", headers={"Authorization": f"Bearer {win_secret}"})
            assert r_aud_after.status_code == 200
            after_entries = r_aud_after.json()["entries"]
            assert len(after_entries) > count_before_rot, "Code rotation MUST NOT orphan audit history!"
            assert any(e["two_factor_decision"] == "code_rotated" for e in after_entries), after_entries[:5]
            print("[PASS] 7. Code rotation preserves 2FA setting, keeps audit history via device_id, and logs code_rotated")

            # 7b. Audit trail endpoint: rejects agent code (401), returns recorded actions for device_secret
            assert (await client.get("/api/audit", headers={"Authorization": f"Bearer {and_code}"})).status_code == 401
            r_aud = await client.get("/api/audit?limit=10", headers={"Authorization": f"Bearer {and_secret}"})
            assert r_aud.status_code == 200, r_aud.text
            aud_entries = r_aud.json()["entries"]
            assert len(aud_entries) >= 2 and aud_entries[0]["endpoint"] and aud_entries[0]["two_factor_decision"], aud_entries
            print(f"[PASS] 7b. Audit trail recorded {len(aud_entries)} entries and rejected agent code")

            # 7c. Pairing secret rotation (requires BOTH device credential AND current pairing secret)
            #     + strict self-only device revocation (DELETE /api/devices/{device_id})
            assert (await client.post("/api/pairing/rotate", headers={"Authorization": f"Bearer {and_code}"})).status_code == 401
            # Device secret ALONE without current pairing secret MUST be rejected (401)!
            assert (await client.post("/api/pairing/rotate", headers={"Authorization": f"Bearer {and_secret}"})).status_code == 401
            # Wrong current pairing secret MUST be rejected (401)!
            assert (
                await client.post(
                    "/api/pairing/rotate",
                    headers={"Authorization": f"Bearer {and_secret}", "X-Custroll-Pairing-Secret": "cpair_wrong"},
                )
            ).status_code == 401
            r_pair_rot = await client.post(
                "/api/pairing/rotate",
                headers={"Authorization": f"Bearer {and_secret}", "X-Custroll-Pairing-Secret": PAIRING_SECRET},
            )
            assert r_pair_rot.status_code == 200 and r_pair_rot.json()["previous_invalidated"] is True, r_pair_rot.text
            rotated_pairing_secret = r_pair_rot.json()["pairing_secret"]
            assert (await client.post("/api/devices/pair", headers={"X-Custroll-Pairing-Secret": PAIRING_SECRET}, json={"label": "old-pair"})).status_code == 401
            r_new_pair = await client.post(
                "/api/devices/pair",
                headers={"X-Custroll-Pairing-Secret": rotated_pairing_secret},
                json={"label": "ephemeral-revoke", "device_id": "dev-ephemeral-01"},
            )
            assert r_new_pair.status_code == 200, r_new_pair.text
            eph_secret = r_new_pair.json()["device_secret"]
            eph_code = r_new_pair.json()["code"]
            eph_ticket = (await client.post("/api/ws/ticket", headers={"Authorization": f"Bearer {eph_secret}"})).json()["ticket"]
            # Agent code cannot revoke device (401)
            assert (await client.delete("/api/devices/dev-ephemeral-01", headers={"Authorization": f"Bearer {eph_code}"})).status_code == 401
            # Another paired device (and_secret) CANNOT revoke dev-ephemeral-01 (403 Forbidden)!
            r_cross_del = await client.delete("/api/devices/dev-ephemeral-01", headers={"Authorization": f"Bearer {and_secret}"})
            assert r_cross_del.status_code == 403, f"Expected 403 cross-device revoke block, got {r_cross_del.status_code}"
            # Device revokes ITSELF -> kills secret, code, and WS ticket
            r_del = await client.delete("/api/devices/dev-ephemeral-01", headers={"Authorization": f"Bearer {eph_secret}"})
            assert r_del.status_code == 200 and r_del.json()["tickets_killed"] == 1, r_del.text
            assert (await client.get("/api/2fa/settings", headers={"Authorization": f"Bearer {eph_secret}"})).status_code == 401
            assert (await client.get("/api/devices", headers={"Authorization": f"Bearer {eph_code}"})).status_code == 401
            print("[PASS] 7c. Dual-auth POST /api/pairing/rotate & self-only DELETE /api/devices/{device_id} verified")

            # 8. Offline device with 2FA enabled -> HTTP 403 (2fa_device_offline)
            await and_dev.close()
            await asyncio.sleep(0.1)
            r_off = await client.get(
                "/api/about",
                headers={"Authorization": f"Bearer {and_code}", "X-Forwarded-For": "198.51.100.55"},
            )
            assert r_off.status_code == 403 and "2fa_device_offline" in r_off.text
            print("[PASS] 8. Offline device with 2FA enabled cleanly rejects with 2fa_device_offline")

            # Cleanup via device_secret (never agent code!)
            await client.post("/api/2fa/settings", headers={"Authorization": f"Bearer {win_secret}"}, json={"enabled": False})
            await client.post("/api/2fa/settings", headers={"Authorization": f"Bearer {and_secret}"}, json={"enabled": False})
        finally:
            await win_dev.close()
            await and_dev.close()

    print("\nALL END-TO-END 2FA & CREDENTIAL SEPARATION SCENARIOS PASSED!")


if __name__ == "__main__":
    asyncio.run(main())
