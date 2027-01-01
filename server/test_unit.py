"""
Unit tests for Custroll server internals (auth, rate limiting behind proxy,
public URL scheme upgrade, error HTTP status mapping, file relay cache,
tree text formatting, and request model tree_generation fields).
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import auth
import call_scheduler as cs
import file_cache as fc
import main
import mcp_server


class FakeRequest:
    def __init__(self, host: str, headers: dict[str, str] | None = None, base_url: str = "http://bridge.example.com/"):
        self.client = SimpleNamespace(host=host)
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.base_url = base_url


class ServerUnitTests(unittest.TestCase):
    def test_client_ip_respects_forwarded_headers_only_from_loopback(self):
        req_local_xff = FakeRequest("127.0.0.1", {"X-Forwarded-For": "203.0.113.5, 10.0.0.1"})
        self.assertEqual(main._client_ip(req_local_xff), "203.0.113.5")

        req_local_xri = FakeRequest("::1", {"X-Real-IP": "198.51.100.7"})
        self.assertEqual(main._client_ip(req_local_xri), "198.51.100.7")

        # Direct external client cannot spoof X-Forwarded-For
        req_direct = FakeRequest("192.0.2.9", {"X-Forwarded-For": "1.2.3.4"})
        self.assertEqual(main._client_ip(req_direct), "192.0.2.9")

    def test_public_base_url_upgrades_https_from_forwarded_proto(self):
        req_https = FakeRequest("127.0.0.1", {"X-Forwarded-Proto": "https"}, "http://bridge.example.com/")
        self.assertEqual(main._public_base_url(req_https), "https://bridge.example.com")

        req_http = FakeRequest("127.0.0.1", {}, "http://127.0.0.1:8765/")
        self.assertEqual(main._public_base_url(req_http), "http://127.0.0.1:8765")

    def test_rate_limit_isolated_per_ip(self):
        ip_bad = "203.0.113.200"
        ip_good = "203.0.113.201"
        auth._failed_attempts.pop(ip_bad, None)
        auth._failed_attempts.pop(ip_good, None)
        for _ in range(auth.MAX_FAILS_PER_MIN):
            auth.record_failed_attempt(ip_bad)
        self.assertFalse(auth.check_rate_limit(ip_bad))
        self.assertTrue(auth.check_rate_limit(ip_good))

    def test_structured_error_response_status_codes(self):
        expected = {
            "stale_node": 409,
            "stale_key": 409,
            "ambiguous": 409,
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
        for code, status in expected.items():
            resp = main._structured_error_response(
                {
                    "ok": False,
                    "error": {"code": code, "message": f"msg for {code}", "hint": "do retry"},
                    "data": {"current_tree_generation": 2},
                }
            )
            self.assertEqual(resp.status_code, status, f"Wrong status for {code}")

    def test_all_write_request_models_accept_tree_generation(self):
        self.assertEqual(main.ClickReq(key="k", tree_generation=0).tree_generation, 0)
        self.assertEqual(main.TypeReq(text="hi", tree_generation=999).tree_generation, 999)
        self.assertEqual(main.PasteReq(key="k", tree_generation=2).tree_generation, 2)
        self.assertEqual(main.KeyReq(key="ENTER", tree_generation=2).tree_generation, 2)
        self.assertEqual(main.TapReq(x=10, y=20, tree_generation=2).tree_generation, 2)
        self.assertEqual(main.SwipeReq(start_x=0, start_y=0, end_x=10, end_y=10, tree_generation=2).tree_generation, 2)
        self.assertEqual(main.HoldAndDragReq(start_x=0, start_y=0, end_x=10, end_y=10, tree_generation=2).tree_generation, 2)
        self.assertEqual(main.GestureReq(points=[{"x": 1, "y": 2}], tree_generation=2).tree_generation, 2)
        self.assertEqual(main.ActionReq(action="back", tree_generation=2).tree_generation, 2)
        self.assertEqual(main.BatchReq(ops=[{"key": "ENTER"}], tree_generation=2).tree_generation, 2)

    def test_code_store_atomic_save_and_revoke(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "codes.json"
            store = auth.CodeStore(path=p)
            c = store.create_code(label="unit-test")
            self.assertEqual(store.is_valid(c.lower()), c)
            self.assertTrue(p.exists())
            self.assertFalse(p.with_suffix(".json.tmp").exists())
            self.assertTrue(store.revoke(c))
            self.assertIsNone(store.is_valid(c))

    def test_credential_separation_device_secret_vs_agent_code(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "codes.json"
            store = auth.CodeStore(path=p)
            paired = store.pair_device(label="pixel", device_id="and-1")
            agent_code = paired["code"]
            dev_secret = paired["device_secret"]

            # Agent code is valid as agent code, NEVER as device credential
            self.assertEqual(store.is_valid(agent_code), agent_code)
            self.assertIsNone(store.verify_device_secret(agent_code))

            # Device secret is valid as device credential, NEVER as agent code
            verified = store.verify_device_secret(dev_secret)
            self.assertIsNotNone(verified)
            assert verified is not None
            self.assertEqual(verified["owner_code"], agent_code)
            self.assertEqual(verified["device_id"], "and-1")
            self.assertIsNone(store.is_valid(dev_secret))

            # Device secret is stored hashed on disk (not plaintext)
            raw_disk = p.read_text(encoding="utf-8")
            self.assertNotIn(dev_secret, raw_disk)

            # Rotating code keeps device credential working and binds it to the new agent code
            old_c, new_c = store.mint_code_for_device("and-1")
            self.assertEqual(old_c, agent_code)
            self.assertNotEqual(old_c, new_c)
            self.assertIsNone(store.is_valid(old_c))
            self.assertEqual(store.is_valid(new_c), new_c)
            self.assertEqual(store.verify_device_secret(dev_secret)["owner_code"], new_c)

            # Alphabet math (31 chars -> 852,891,037,441)
            self.assertEqual(len(auth.ALPHABET), 31)
            self.assertEqual(len(auth.ALPHABET) ** auth.CODE_LENGTH, 852_891_037_441)

            # Short-lived single-use WS ticket: valid once, replay rejected
            tinfo = store.issue_ws_ticket("and-1", ttl_seconds=30)
            ticket = tinfo["ticket"]
            self.assertTrue(ticket.startswith("cwt_"))
            consumed = store.consume_ws_ticket(ticket)
            self.assertIsNotNone(consumed)
            assert consumed is not None
            self.assertEqual(consumed["device_id"], "and-1")
            self.assertEqual(consumed["owner_code"], new_c)
            self.assertIsNone(store.consume_ws_ticket(ticket), "WS ticket must be single-use")

            # Per-code lockout after N failures
            target_code = "LOCKTEST"
            auth.clear_code_failures(target_code)
            self.assertEqual(auth.get_code_lockout_remaining(target_code), 0.0)
            for _ in range(3):
                auth.record_code_failure(target_code, max_fails=3, lockout_seconds=60)
            self.assertGreater(auth.get_code_lockout_remaining(target_code), 0.0)
            auth.clear_code_failures(target_code)

    def test_device_revocation_pairing_rotation_and_stdout_banner(self):
        import contextlib
        import io
        import os

        old_env = os.environ.pop("CUSTROLL_PAIRING_SECRET", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "codes.json"
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    store = auth.CodeStore(path=p)
                out = buf.getvalue()
                initial_pair = store.get_pairing_secret()
                self.assertTrue(initial_pair.startswith("cpair_"))
                self.assertIn(initial_pair, out, "Auto-generated pairing secret must be printed to stdout")
                self.assertIn(str(p.resolve()), out, "codes.json path must be printed with pairing secret")

                # Brand-new install (no prior codes.json) MUST NOT trigger legacy upgrade banner
                self.assertFalse(store.loaded_from_existing_file)
                self.assertFalse(store.has_legacy_unpaired_codes())
                self.assertEqual(store.format_legacy_upgrade_warning(), "")

                paired = store.pair_device(label="revoke-me", device_id="dev-revoke-1")
                code = paired["code"]
                secret = paired["device_secret"]
                ticket = store.issue_ws_ticket("dev-revoke-1")["ticket"]

                # Rotate pairing secret -> updates .env if present, invalidates old secret, activates new secret
                env_p = Path(td) / ".env"
                env_p.write_text(f"PORT=8765\nCUSTROLL_PAIRING_SECRET={initial_pair}\n", encoding="utf-8")
                rot = store.rotate_pairing_secret(env_file=env_p)
                new_pair = rot["pairing_secret"]
                self.assertTrue(rot["env_updated"])
                self.assertIn(f"CUSTROLL_PAIRING_SECRET={new_pair}", env_p.read_text(encoding="utf-8"))
                self.assertNotEqual(new_pair, initial_pair)
                self.assertFalse(store.verify_pairing_secret(initial_pair))
                self.assertTrue(store.verify_pairing_secret(new_pair))

                # Revoke device -> removes device record, unbinds/revokes code, kills WS tickets
                rev = store.revoke_device("dev-revoke-1")
                self.assertIsNotNone(rev)
                assert rev is not None
                self.assertTrue(rev["code_revoked"])
                self.assertEqual(rev["tickets_killed"], 1)
                self.assertIsNone(store.verify_device_secret(secret))
                self.assertIsNone(store.is_valid(code))
                self.assertIsNone(store.consume_ws_ticket(ticket))
                self.assertIsNone(store.revoke_device("dev-revoke-1"))
        finally:
            if old_env is not None:
                os.environ["CUSTROLL_PAIRING_SECRET"] = old_env

    def test_legacy_codes_upgrade_warning_and_rest_compatibility(self):
        import json as _json
        import os

        old_env = os.environ.pop("CUSTROLL_PAIRING_SECRET", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "codes.json"
                # Write a legacy v3.x flat codes.json with no _devices key
                p.write_text(
                    _json.dumps({"LEGACY23": {"label": "old-phone", "created_at": 1700000000}}),
                    encoding="utf-8",
                )
                store = auth.CodeStore(path=p)
                # Legacy code MUST keep working for REST during transition
                self.assertEqual(store.is_valid("LEGACY23"), "LEGACY23")
                self.assertTrue(store.has_legacy_unpaired_codes())
                warn = store.format_legacy_upgrade_warning()
                self.assertIn("CUSTROLL_PAIRING_SECRET", warn)
                self.assertIn("MIGRATION.md", warn)
                self.assertIn(str(p.resolve()), warn)

                # Once a device pairs, warning clears while legacy code still works
                paired = store.pair_device(label="migrated-phone", device_id="and-migrated")
                self.assertFalse(store.has_legacy_unpaired_codes())
                self.assertEqual(store.format_legacy_upgrade_warning(), "")
                self.assertEqual(store.is_valid("LEGACY23"), "LEGACY23")
                self.assertEqual(store.is_valid(paired["code"]), paired["code"])
        finally:
            if old_env is not None:
                os.environ["CUSTROLL_PAIRING_SECRET"] = old_env

    def test_file_relay_cache_owner_isolation_and_auto_delete(self):
        cache = fc.FileRelayCache()
        item = cache.put("AAAAAAAA", "../evil name?.apk", b"APKBYTES", "application/vnd.android.package-archive")
        self.assertNotIn("..", item.filename)
        # Wrong owner cannot pop
        self.assertIsNone(cache.pop_for_owner(item.file_id, "BBBBBBBB"))
        # Right owner pops once and deletes immediately
        popped = cache.pop_for_owner(item.file_id, "AAAAAAAA")
        self.assertIsNotNone(popped)
        assert popped is not None
        self.assertEqual(popped[1], b"APKBYTES")
        self.assertFalse(item.path.exists())
        self.assertIsNone(cache.pop_for_owner(item.file_id, "AAAAAAAA"))

    def test_format_tree_text_strips_bidi_and_shows_generation(self):
        txt = mcp_server._format_tree_text(
            {
                "ok": True,
                "data": {
                    "foreground_package": "com.termux",
                    "screen_width": 1080,
                    "screen_height": 2400,
                    "rotation": 0,
                    "screen_hash": "1234",
                    "screen_version": 5,
                    "tree_generation": 7,
                    "ime_up": True,
                    "nodes": [
                        {
                            "id": 1,
                            "key": "com.termux@Button#eece2f53",
                            "window_id": 10,
                            "role": "Button",
                            "text": "\u200e\u200fESC",
                            "cx": 50,
                            "cy": 100,
                            "clickable": True,
                        }
                    ],
                },
            }
        )
        self.assertIn("gen=7", txt)
        self.assertNotIn("\u200e", txt)
        self.assertNotIn("\u200f", txt)
        self.assertIn('"ESC"', txt)


    def test_file_relay_cache_pull_reservation_and_auto_delete(self):
        cache = fc.FileRelayCache()
        tid = cache.reserve_pull("AAAAAAAA")
        # Wrong owner cannot complete pull
        self.assertIsNone(cache.complete_pull(tid, "BBBBBBBB", "a.pdf", b"PDF", "application/pdf"))
        # Right owner completes pull once
        item = cache.complete_pull(tid, "AAAAAAAA", "../doc.pdf", b"PDFDATA", "application/pdf")
        self.assertIsNotNone(item)
        assert item is not None
        self.assertEqual(item.filename, "doc.pdf")
        # Duplicate push to consumed slot fails
        self.assertIsNone(cache.complete_pull(tid, "AAAAAAAA", "doc.pdf", b"DUP", "application/pdf"))
        # Wrong owner cannot pop
        self.assertIsNone(cache.pop_for_owner(tid, "BBBBBBBB"))
        # Right owner pops and deletes immediately
        popped = cache.pop_for_owner(tid, "AAAAAAAA")
        self.assertIsNotNone(popped)
        assert popped is not None
        self.assertEqual(popped[1], b"PDFDATA")
        self.assertFalse(item.path.exists())
        self.assertIsNone(cache.pop_for_owner(tid, "AAAAAAAA"))

    def test_v360_models_thumbnail_open_url_and_pull(self):
        c = main.ClickReq(key="k", thumbnail=True, thumbnail_scale=0.4, thumbnail_quality=60)
        self.assertTrue(c.thumbnail)
        self.assertEqual(c.thumbnail_scale, 0.4)
        u = main.OpenUrlReq(url="https://example.com", tree_generation=2, thumbnail=True)
        self.assertEqual(u.url, "https://example.com")
        self.assertEqual(u.tree_generation, 2)
        p = main.PullFileReq(path="Download/Custroll/a.txt", raw=True)
        self.assertTrue(p.raw)


    def test_call_scheduler_parse_and_validation(self):
        import time as _t
        delay, fire_at = cs.parse_schedule_delay(delay_seconds=30.0)
        self.assertAlmostEqual(delay, 30.0, delta=0.5)
        self.assertGreater(fire_at, _t.time() + 25.0)

        # Future Unix epoch string
        future_ts = _t.time() + 120.0
        d2, _ = cs.parse_schedule_delay(at=str(future_ts))
        self.assertGreater(d2, 110.0)

        # Past timestamp rejected
        with self.assertRaises(ValueError):
            cs.parse_schedule_delay(at="2020-01-01T00:00:00Z")

        # Negative delay rejected
        with self.assertRaises(ValueError):
            cs.parse_schedule_delay(delay_seconds=-10.0)

        # CallReq & busy status code
        req = main.CallReq(caller_name="Bot", message="Done!", ring_timeout_s=20, delay_seconds=60)
        self.assertEqual(req.caller_name, "Bot")
        self.assertEqual(main._ERROR_STATUS_MAP["busy"], 409)

    def test_two_factor_duration_and_store_persistence(self):
        import asyncio
        import tempfile
        import time as _t
        from pathlib import Path
        import two_factor as tf

        # Duration parsing
        self.assertEqual(tf.compute_duration_seconds(15, "minutes"), 900)
        self.assertEqual(tf.compute_duration_seconds(2, "hours"), 7200)
        self.assertEqual(tf.compute_duration_seconds(3, "days"), 259200)
        self.assertEqual(tf.compute_duration_seconds(1, "weeks"), 604800)
        for bad_val, bad_unit in [(0, "minutes"), (-5, "hours"), ("abc", "days"), (1, "centuries"), (True, "minutes"), (400, "days")]:
            with self.assertRaises(ValueError):
                tf.compute_duration_seconds(bad_val, bad_unit)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "two_factor.json"
            mgr = tf.TwoFactorManager(path=p)
            self.assertFalse(mgr.is_enabled("CODE1111"))

            # Per-device isolation under same code
            mgr.set_enabled("CODE1111", True, device_id="win-1")
            mgr.set_enabled("CODE1111", False, device_id="and-1")
            self.assertTrue(mgr.is_enabled("CODE1111", "win-1"))
            self.assertFalse(mgr.is_enabled("CODE1111", "and-1"))
            self.assertTrue(mgr.is_enabled("CODE1111"))

            # Allow always + timed rules + expiry + persistence reload
            mgr.add_allow_always("CODE1111", "198.51.100.10", location="Tripoli, Libya")
            mgr.add_allow_for("CODE1111", "198.51.100.20", duration_seconds=120, duration_value=2, duration_unit="minutes")
            mgr.add_allow_for("CODE1111", "198.51.100.30", duration_seconds=1)
            mgr._rules["CODE1111"]["198.51.100.30"]["expires_at"] = _t.time() - 5.0
            mgr._save()

            mgr2 = tf.TwoFactorManager(path=p)
            self.assertTrue(mgr2.is_enabled("CODE1111", "win-1"))
            self.assertFalse(mgr2.is_enabled("CODE1111", "and-1"))
            self.assertIsNotNone(mgr2.get_active_rule("CODE1111", "198.51.100.10"))
            self.assertIsNotNone(mgr2.get_active_rule("CODE1111", "198.51.100.20"))
            self.assertIsNone(mgr2.get_active_rule("CODE1111", "198.51.100.30"))

            # Code rotation preserves 2FA enabled state and clears old trusted IPs
            mgr2.on_code_rotated("CODE1111", "CODE2222")
            self.assertTrue(mgr2.is_enabled("CODE2222", "win-1"))
            self.assertIsNone(mgr2.get_active_rule("CODE2222", "198.51.100.10"))

            # Local/private GeoIP detection
            loc_local = asyncio.run(mgr2.resolve_ip_location("127.0.0.1"))
            loc_priv = asyncio.run(mgr2.resolve_ip_location("192.168.1.50"))
            self.assertIn("Localhost", loc_local)
            self.assertIn("Private", loc_priv)

    def test_two_factor_challenge_flows(self):
        import asyncio
        import os
        import tempfile
        from pathlib import Path
        import two_factor as tf

        class FakeWS:
            def __init__(self):
                self.sent = []

            async def send_json(self, payload):
                self.sent.append(payload)

        class FakeSession:
            def __init__(self, owner_code, device_id, platform):
                self.owner_code = owner_code
                self.device_id = device_id
                self.platform = platform
                self.websocket = FakeWS()

        class FakeHub:
            def __init__(self, sess):
                self.sess = sess

            def resolve_device(self, owner_code, device_id=None):
                if self.sess is None:
                    raise LookupError("No device")
                return self.sess

        async def run_scenarios():
            old_env = os.environ.get("TWO_FACTOR_GEOIP_ENABLED")
            os.environ["TWO_FACTOR_GEOIP_ENABLED"] = "0"
            try:
                with tempfile.TemporaryDirectory() as td:
                    mgr = tf.TwoFactorManager(path=Path(td) / "tf.json")
                    sess = FakeSession("AAAA2222", "win-abc", "windows")
                    fhub = FakeHub(sess)

                    # Disabled -> passes immediately without WS event
                    res0 = await mgr.verify_access(fhub, "AAAA2222", "10.0.0.5", "Agent/1.0", "GET /api/screen")
                    self.assertTrue(res0["allowed"])
                    self.assertEqual(len(sess.websocket.sent), 0)

                    # Enable 2FA on Windows device
                    mgr.set_enabled("AAAA2222", True, device_id="win-abc")

                    # 1. Allow once -> approves current request only; next request prompts again
                    async def approve_later(decision, val=None, unit=""):
                        await asyncio.sleep(0.05)
                        ch_id = sess.websocket.sent[-1]["challenge_id"]
                        r = mgr.resolve_challenge("AAAA2222", ch_id, decision, val, unit)
                        self.assertTrue(r["ok"])

                    t = asyncio.create_task(approve_later("allow_once"))
                    res1 = await mgr.verify_access(fhub, "AAAA2222", "10.0.0.5", "Agent/1.0", "GET /api/screen")
                    await t
                    self.assertEqual(res1["reason"], "allow_once")
                    self.assertEqual(len(sess.websocket.sent), 1)
                    self.assertEqual(sess.websocket.sent[0]["type"], "two_factor_request")
                    self.assertIsNone(mgr.get_active_rule("AAAA2222", "10.0.0.5"))

                    # 2. Deny -> raises TwoFactorError(2fa_denied)
                    t = asyncio.create_task(approve_later("deny"))
                    with self.assertRaises(tf.TwoFactorError) as ctx:
                        await mgr.verify_access(fhub, "AAAA2222", "10.0.0.5", "Agent/1.0", "GET /api/screen")
                    await t
                    self.assertEqual(ctx.exception.code, "2fa_denied")

                    # 3. Allow for 5 minutes -> approves AND subsequent call bypasses prompt
                    t = asyncio.create_task(approve_later("allow_for", 5, "minutes"))
                    res3 = await mgr.verify_access(fhub, "AAAA2222", "10.0.0.6", "Agent/1.0", "GET /api/screen")
                    await t
                    self.assertEqual(res3["reason"], "allow_for")
                    sent_before = len(sess.websocket.sent)
                    res3b = await mgr.verify_access(fhub, "AAAA2222", "10.0.0.6", "Agent/1.0", "GET /api/screen")
                    self.assertEqual(res3b["reason"], "rule_timed")
                    self.assertEqual(len(sess.websocket.sent), sent_before)

                    # 4. Allow always -> approves AND subsequent call bypasses prompt
                    t = asyncio.create_task(approve_later("allow_always"))
                    res4 = await mgr.verify_access(fhub, "AAAA2222", "10.0.0.7", "Agent/1.0", "GET /api/screen")
                    await t
                    self.assertEqual(res4["reason"], "allow_always")
                    sent_before = len(sess.websocket.sent)
                    res4b = await mgr.verify_access(fhub, "AAAA2222", "10.0.0.7", "Agent/1.0", "GET /api/screen")
                    self.assertEqual(res4b["reason"], "rule_always")
                    self.assertEqual(len(sess.websocket.sent), sent_before)

                    # 5. Timeout -> sends two_factor_cancel and raises 2fa_timeout
                    with self.assertRaises(tf.TwoFactorError) as ctx_to:
                        await mgr.verify_access(fhub, "AAAA2222", "10.0.0.8", "Agent/1.0", "GET /api/screen", timeout_sec=0.1)
                    self.assertEqual(ctx_to.exception.code, "2fa_timeout")
                    self.assertEqual(sess.websocket.sent[-1]["type"], "two_factor_cancel")

                    # 6. Offline device -> raises 2fa_device_offline
                    with self.assertRaises(tf.TwoFactorError) as ctx_off:
                        await mgr.verify_access(FakeHub(None), "AAAA2222", "10.0.0.9", "Agent/1.0", "GET /api/screen")
                    self.assertEqual(ctx_off.exception.code, "2fa_device_offline")

                    # 7. Request-scoped challenges: two concurrent requests from same IP get TWO distinct challenges;
                    #    approving one with allow_once releases ONLY that request, never the second!
                    sess.websocket.sent.clear()
                    t_decoy = asyncio.create_task(
                        mgr.verify_access(fhub, "AAAA2222", "10.0.0.55", "curl/8.0", "GET /api/about", agent_name="Claude Code")
                    )
                    t_real = asyncio.create_task(
                        mgr.verify_access(fhub, "AAAA2222", "10.0.0.55", "curl/8.0", "POST /api/type", agent_name="Claude Code")
                    )
                    await asyncio.sleep(0.05)
                    self.assertEqual(len(sess.websocket.sent), 2, "Concurrent requests MUST produce separate challenges")
                    ch_decoy = sess.websocket.sent[0]
                    ch_real = sess.websocket.sent[1]
                    self.assertNotEqual(ch_decoy["challenge_id"], ch_real["challenge_id"])
                    self.assertNotEqual(ch_decoy["nonce"], ch_real["nonce"])
                    self.assertEqual(ch_decoy["agent_name"], "Claude Code")
                    # Approve ONLY the decoy -> decoy finishes, real stays blocked until explicitly denied
                    mgr.resolve_challenge("AAAA2222", ch_decoy["challenge_id"], "allow_once")
                    res_decoy = await t_decoy
                    self.assertTrue(res_decoy["allowed"])
                    await asyncio.sleep(0.05)
                    self.assertFalse(t_real.done(), "Approving decoy request MUST NOT release parked second request!")
                    mgr.resolve_challenge("AAAA2222", ch_real["challenge_id"], "deny")
                    with self.assertRaises(tf.TwoFactorError) as ctx_real:
                        await t_real
                    self.assertEqual(ctx_real.exception.code, "2fa_denied")

                    # 8. Allow Always has bounded expiry + single-rule revocation leaves other rules intact
                    r_a = mgr.add_allow_always("AAAA2222", "198.51.100.1", agent_name="AgentA", ttl_seconds=60)
                    r_b = mgr.add_allow_always("AAAA2222", "198.51.100.2", agent_name="AgentB", ttl_seconds=60)
                    self.assertIsNotNone(r_a["expires_at"])
                    self.assertTrue(mgr.revoke_rule("AAAA2222", r_a["rule_id"]))
                    self.assertIsNone(mgr.get_active_rule("AAAA2222", "198.51.100.1"))
                    self.assertIsNotNone(mgr.get_active_rule("AAAA2222", "198.51.100.2"))
                    # Force allow_always expiry
                    mgr._rules["AAAA2222"]["198.51.100.2"]["expires_at"] = 1.0
                    self.assertIsNone(mgr.get_active_rule("AAAA2222", "198.51.100.2"))
            finally:
                if old_env is None:
                    os.environ.pop("TWO_FACTOR_GEOIP_ENABLED", None)
                else:
                    os.environ["TWO_FACTOR_GEOIP_ENABLED"] = old_env

        asyncio.run(run_scenarios())

    def test_audit_log_append_only_rotation_and_device_keying(self):
        import asyncio
        import audit_log as al

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "audit.jsonl"
            log = al.AuditLog(path=p, max_bytes=450, backup_count=2)
            log.append("CODEAAAA", "win-1", "198.51.100.1", "GET /api/screen", "allow_once", agent_name="AgentA", status_code=200)
            log.append("CODEBBBB", "and-1", "198.51.100.2", "POST /api/click", "2fa_denied", agent_name="AgentB", status_code=403)
            # Simulate code rotation for win-1 (CODEAAAA -> CODENEWW): device_id stays "win-1"!
            log.append("CODENEWW", "win-1", "198.51.100.1", "POST /api/type", "rule_timed", agent_name="AgentA", status_code=200)

            # Querying by device_id returns entries across BOTH old and rotated codes without orphaning
            win_entries = asyncio.run(log.read_recent_async(device_id="win-1", limit=10))
            self.assertEqual(len(win_entries), 2)
            self.assertEqual(win_entries[0]["endpoint"], "POST /api/type")
            self.assertEqual(win_entries[1]["endpoint"], "GET /api/screen")

            and_entries = log.read_recent(device_id="and-1", limit=10)
            self.assertEqual(len(and_entries), 1)
            self.assertEqual(and_entries[0]["two_factor_decision"], "2fa_denied")

            # Trigger size-capped rotation keeping only backup_count=2 rotated files
            for i in range(12):
                log.append("CODENEWW", "win-1", "198.51.100.1", f"GET /api/poll/{i}", "rule_timed", agent_name="AgentA")
            log.flush()
            self.assertTrue((Path(td) / "audit.jsonl.1").exists(), "Expected rotated audit.jsonl.1")
            self.assertTrue((Path(td) / "audit.jsonl.2").exists(), "Expected rotated audit.jsonl.2")
            self.assertFalse((Path(td) / "audit.jsonl.3").exists(), "Must prune backups beyond backup_count")
            # Raw agent code is never written in plaintext
            for fp in [p, Path(td) / "audit.jsonl.1", Path(td) / "audit.jsonl.2"]:
                txt = fp.read_text(encoding="utf-8")
                self.assertNotIn("CODEAAAA", txt)
                self.assertNotIn("CODENEWW", txt)

    def test_device_hub_ignores_ws_2fa_mutations(self):
        import device_hub as dh
        import two_factor as tf

        test_hub = dh.DeviceHub()
        sess = dh.DeviceSession(
            owner_code="WS2FA123",
            device_id="dev-ws-2fa",
            device_name="Phone",
            websocket=None,  # type: ignore[arg-type]
            two_factor_enabled=True,
        )
        tf.two_factor_manager.set_enabled("WS2FA123", True, device_id="dev-ws-2fa")
        try:
            test_hub.handle_incoming(sess, {"type": "hello", "device_name": "Phone", "two_factor_enabled": False})
            self.assertTrue(tf.two_factor_manager.is_enabled("WS2FA123", "dev-ws-2fa"))
            test_hub.handle_incoming(sess, {"type": "set_2fa", "enabled": False})
            self.assertTrue(tf.two_factor_manager.is_enabled("WS2FA123", "dev-ws-2fa"))
        finally:
            tf.two_factor_manager.on_device_revoked("WS2FA123", "dev-ws-2fa")

    def test_self_updater_up_to_date_update_rollback_and_client_notify(self):
        import asyncio
        import subprocess
        import device_hub as dh
        import self_updater as su

        class FakeRestartWS:
            def __init__(self):
                self.sent = []
                self.closed = None

            async def send_json(self, payload):
                self.sent.append(payload)

            async def close(self, code=1000, reason=""):
                self.closed = (code, reason)

        def git(cwd: Path, *args: str) -> str:
            res = subprocess.run(
                ["git", *args],
                cwd=str(cwd),
                check=True,
                capture_output=True,
                text=True,
            )
            return res.stdout.strip()

        async def run_git_scenarios():
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                remote_dir = td_path / "remote.git"
                seed_dir = td_path / "seed"
                clone_dir = td_path / "clone"

                git(td_path, "init", "--bare", str(remote_dir))
                git(td_path, "init", "-b", "main", str(seed_dir))
                git(seed_dir, "config", "user.email", "test@example.com")
                git(seed_dir, "config", "user.name", "Test")
                (seed_dir / "server").mkdir()
                (seed_dir / "server" / "main.py").write_text("VALUE = 1\n", encoding="utf-8")
                (seed_dir / "server" / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
                git(seed_dir, "add", "-A")
                git(seed_dir, "commit", "-m", "initial")
                git(seed_dir, "remote", "add", "origin", str(remote_dir))
                git(seed_dir, "push", "-u", "origin", "main")

                git(td_path, "clone", "-b", "main", str(remote_dir), str(clone_dir))
                git(clone_dir, "config", "user.email", "test@example.com")
                git(clone_dir, "config", "user.name", "Test")

                # Untracked runtime file must NOT block updates
                (clone_dir / "server" / ".env").write_text("PORT=8765\n", encoding="utf-8")

                test_hub = dh.DeviceHub()
                ws = FakeRestartWS()
                await test_hub.register("AAAA1111", "dev-1", "Pixel", ws)

                restarts = {"count": 0}
                flushes = {"count": 0}
                audit_entries: list[tuple[str, str, list[str], str, str]] = []

                # 0. Verify default is enabled (AUTO_UPDATE_ENABLED=1) and one-line switch disables it
                default_updater = su.ServerAutoUpdater(server_dir=clone_dir / "server")
                self.assertTrue(default_updater.enabled, "Auto-update must default to enabled (1)")
                disabled_updater = su.ServerAutoUpdater(server_dir=clone_dir / "server", enabled=False)
                self.assertFalse(disabled_updater.enabled, "One-line switch must disable auto-update")

                updater = su.ServerAutoUpdater(
                    server_dir=clone_dir / "server",
                    enabled=True,
                    interval_seconds=60,
                    remote="origin",
                    branch="main",
                    install_deps=False,
                    reconnect_delay_ms=1500,
                    drain_timeout_seconds=0.25,
                    health_check_timeout_seconds=0.4,
                    on_notify_clients=test_hub.notify_all_restarting,
                    on_wait_for_drain=test_hub.wait_for_drain,
                    on_audit_update=lambda c, s, files, v, d: audit_entries.append((c, s, files, v, d)),
                    on_flush_audit=lambda: flushes.__setitem__("count", flushes["count"] + 1),
                    on_trigger_restart=lambda: restarts.__setitem__("count", restarts["count"] + 1),
                )

                # 1. Up to date -> no update, no restart
                r0 = await updater.check_and_update(trigger_restart=True)
                self.assertTrue(r0["ok"])
                self.assertFalse(r0["updated"])
                self.assertEqual(r0["status"], "up_to_date")
                self.assertEqual(restarts["count"], 0)
                self.assertEqual(len(ws.sent), 0)

                # 2. Drain timeout -> pulls code, persists pending_restart.json, DOES NOT write notice or restart yet!
                (seed_dir / "server" / "main.py").write_text('APP_VERSION = "4.0.1"\nVALUE = 2\n', encoding="utf-8")
                git(seed_dir, "add", "-A")
                git(seed_dir, "commit", "-m", "Add drain-safe auto-update")
                git(seed_dir, "push", "origin", "main")

                sess = test_hub.resolve_device("AAAA1111", "dev-1")
                sess.active_commands = 1

                r_deferred = await updater.check_and_update(trigger_restart=True)
                self.assertTrue(r_deferred["ok"])
                self.assertTrue(r_deferred["updated"])
                self.assertFalse(r_deferred["restarted"])
                self.assertEqual(r_deferred["status"], "updated_waiting_drain")
                self.assertEqual(restarts["count"], 0, "MUST NOT restart while drain timed out")
                self.assertTrue(updater.pending_restart_path.exists(), "pending_restart.json must persist across cycles")
                self.assertFalse(updater.notice_path.exists(), "last_update_notice.json MUST NOT exist before restart completes")
                self.assertIsNone(updater.get_pending_update_notice("dev-1"))

                # 2b. Command finishes -> next cycle retries pending restart, flushes audit, notifies client & restarts!
                sess.active_commands = 0
                r1 = await updater.check_and_update(trigger_restart=True)
                self.assertTrue(r1["ok"])
                self.assertTrue(r1["updated"])
                self.assertTrue(r1["restarted"])
                self.assertEqual(r1["status"], "updated_restarting")
                self.assertEqual(r1["subject"], "Add drain-safe auto-update")
                self.assertIn("server/main.py", r1["changed_files"])
                self.assertEqual(r1["version"], "4.0.1")
                self.assertEqual(r1["clients_notified"], 1)
                self.assertEqual(restarts["count"], 1)
                self.assertGreaterEqual(flushes["count"], 1, "Audit log must be flushed before restart")
                self.assertEqual(len(audit_entries), 1)
                self.assertEqual(audit_entries[0][1], "Add drain-safe auto-update")
                self.assertFalse(updater.notice_path.exists(), "Notice must still wait for post-restart health verification")
                self.assertEqual(len(ws.sent), 1)
                self.assertEqual(ws.sent[0]["type"], "server_restarting")
                self.assertEqual(ws.closed[0], 1012)

                # 2c. Simulate server restart: post-restart health check succeeds -> writes notice & serves server_updated!
                post_restart_updater = su.ServerAutoUpdater(
                    server_dir=clone_dir / "server",
                    health_check_timeout_seconds=0.5,
                )
                async def healthy_probe() -> bool:
                    return True
                h_ok = await post_restart_updater.verify_post_restart_health(health_probe=healthy_probe)
                self.assertTrue(h_ok["healthy"])
                self.assertEqual(h_ok["status"], "updated_verified")
                self.assertFalse(post_restart_updater.pending_restart_path.exists())
                self.assertTrue(post_restart_updater.notice_path.exists())
                notice = post_restart_updater.get_pending_update_notice("dev-1", current_version="4.0.1")
                self.assertIsNotNone(notice)
                assert notice is not None
                self.assertEqual(notice["type"], "server_updated")
                self.assertEqual(notice["version"], "4.0.1")
                self.assertEqual(notice["summary"], "Add drain-safe auto-update")
                post_restart_updater.mark_update_notice_delivered("dev-1")
                self.assertIsNone(post_restart_updater.get_pending_update_notice("dev-1"))
                self.assertIsNotNone(post_restart_updater.get_pending_update_notice("dev-2"))

                # 2d. Simulate post-restart health check FAILURE -> automatically rolls back to previous commit & logs rollback!
                prev_commit = git(clone_dir, "rev-parse", "HEAD")
                (seed_dir / "server" / "main.py").write_text('APP_VERSION = "4.0.2"\nVALUE = 99\n', encoding="utf-8")
                git(seed_dir, "add", "-A")
                git(seed_dir, "commit", "-m", "Runtime unhealthy release")
                git(seed_dir, "push", "origin", "main")

                r_bad_boot = await updater.check_and_update(trigger_restart=True)
                self.assertTrue(r_bad_boot["restarted"])
                self.assertIn("VALUE = 99", (clone_dir / "server" / "main.py").read_text(encoding="utf-8"))

                rollback_restarts = {"count": 0}
                rollback_audits: list[str] = []
                bad_boot_updater = su.ServerAutoUpdater(
                    server_dir=clone_dir / "server",
                    health_check_timeout_seconds=0.35,
                    on_audit_update=lambda c, s, files, v, d: rollback_audits.append(d),
                    on_flush_audit=lambda: flushes.__setitem__("count", flushes["count"] + 1),
                    on_trigger_restart=lambda: rollback_restarts.__setitem__("count", rollback_restarts["count"] + 1),
                )
                async def unhealthy_probe() -> bool:
                    return False
                h_fail = await bad_boot_updater.verify_post_restart_health(health_probe=unhealthy_probe)
                self.assertFalse(h_fail["healthy"])
                self.assertTrue(h_fail["rolled_back"])
                self.assertEqual(h_fail["status"], "rolled_back_unhealthy")
                self.assertEqual(git(clone_dir, "rev-parse", "HEAD"), prev_commit, "Must automatically roll back to previous commit")
                self.assertIn("VALUE = 2", (clone_dir / "server" / "main.py").read_text(encoding="utf-8"))
                self.assertEqual(rollback_restarts["count"], 1)
                self.assertIn("server_update_rolled_back", rollback_audits)

                # Next cycle MUST NOT re-pull the exact same known-bad rolled-back commit!
                r_skip_bad = await updater.check_and_update(trigger_restart=True)
                self.assertTrue(r_skip_bad["ok"])
                self.assertFalse(r_skip_bad["updated"])
                self.assertEqual(r_skip_bad["status"], "skipped_known_bad_commit")

                # Reset seed/remote back to VALUE=2 commit or push syntax error on top for step 3
                (seed_dir / "server" / "main.py").write_text("def broken(:\n", encoding="utf-8")
                git(seed_dir, "add", "-A")
                git(seed_dir, "commit", "-m", "broken")
                git(seed_dir, "push", "origin", "main")

                r2 = await updater.check_and_update(trigger_restart=True)
                self.assertFalse(r2["ok"])
                self.assertFalse(r2["updated"])
                self.assertEqual(r2["status"], "rollback_syntax_error")
                self.assertIn("VALUE = 2", (clone_dir / "server" / "main.py").read_text(encoding="utf-8"))

                # 4. Dirty tracked working tree -> refuses with reason and dirty file list without forcing
                (seed_dir / "server" / "main.py").write_text("VALUE = 3\n", encoding="utf-8")
                git(seed_dir, "add", "-A")
                git(seed_dir, "commit", "-m", "v3")
                git(seed_dir, "push", "origin", "main")
                (clone_dir / "server" / "main.py").write_text("VALUE = 999\n", encoding="utf-8")

                r3 = await updater.check_and_update(trigger_restart=True)
                self.assertFalse(r3["ok"])
                self.assertEqual(r3["status"], "skipped_dirty_tree")
                self.assertIn("dirty working tree", r3["error"].lower())
                self.assertTrue(any("main.py" in f for f in r3.get("dirty_files", [])))
                self.assertIn("VALUE = 999", (clone_dir / "server" / "main.py").read_text(encoding="utf-8"))

                # 5. Unreachable probe (nothing listening) MUST warn only — NEVER roll back or blacklist!
                git(clone_dir, "checkout", "--", "server/main.py")
                head_now = git(clone_dir, "rev-parse", "HEAD")
                unreach_updater = su.ServerAutoUpdater(
                    server_dir=clone_dir / "server",
                    health_check_timeout_seconds=0.35,
                )
                unreach_updater._save_pending_restart({
                    "old_commit": prev_commit,
                    "new_commit": head_now,
                    "commit_short": head_now[:12],
                    "version": "4.0.1",
                    "summary": "Unreachable port test",
                    "changed_files": ["server/main.py"],
                    "restart_triggered": True,
                })
                async def unreachable_probe() -> str:
                    return "unreachable"
                r_unreach = await unreach_updater.verify_post_restart_health(
                    health_probe=unreachable_probe,
                    trigger_rollback_restart=False,
                )
                self.assertEqual(r_unreach["status"], "health_probe_unreachable")
                self.assertFalse(r_unreach["rolled_back"])
                self.assertEqual(git(clone_dir, "rev-parse", "HEAD"), head_now, "Unreachable probe must NOT roll back")
                self.assertNotIn(head_now, unreach_updater._load_bad_commits(), "Unreachable probe must NOT blacklist commit")

                # 6. Failed git reset rollback MUST keep pending_restart.json and NOT blacklist commit!
                unreach_updater._save_pending_restart({
                    "old_commit": "0000000000000000000000000000000000000000",
                    "new_commit": head_now,
                    "commit_short": head_now[:12],
                    "version": "4.0.1",
                    "summary": "Failed rollback bookkeeping test",
                    "changed_files": ["server/main.py"],
                    "restart_triggered": True,
                })
                r_rb_fail = await unreach_updater.verify_post_restart_health(
                    health_probe=unhealthy_probe,
                    trigger_rollback_restart=False,
                )
                self.assertEqual(r_rb_fail["status"], "rollback_failed")
                self.assertFalse(r_rb_fail["rolled_back"])
                self.assertTrue(unreach_updater.pending_restart_path.exists(), "Failed rollback must keep pending_restart.json")
                self.assertNotIn(head_now, unreach_updater._load_bad_commits(), "Failed rollback must NOT blacklist commit")

                # 7. clear_bad_commits removes blacklisted commits cleanly
                removed = unreach_updater.clear_bad_commits()
                self.assertGreaterEqual(len(removed), 1)
                self.assertEqual(len(unreach_updater._load_bad_commits()), 0)

        asyncio.run(run_git_scenarios())

    def test_health_checks_503_boot_sentinel_bound_port_and_ip_hard_cap(self):
        import asyncio
        import json as _json
        import subprocess
        import boot_sentinel as bs
        import self_updater as su

        # 1. Bound port parsing from argv & runtime override
        self.assertEqual(su._parse_port_from_argv(["uvicorn", "main:app", "--port", "19123"]), 19123)
        self.assertEqual(su._parse_port_from_argv(["uvicorn", "main:app", "--port=19456"]), 19456)
        u = su.ServerAutoUpdater()
        u.set_bound_port(19888)
        self.assertEqual(u.detect_bound_port(), 19888)
        self.assertIn(":19888/health", u.resolve_health_check_url())

        # 2. Hard cap on _failed_attempts even within a single 60-second burst
        old_cap = auth.MAX_TRACKED_IPS
        auth._failed_attempts.clear()
        try:
            auth.MAX_TRACKED_IPS = 120
            for i in range(250):
                auth.record_failed_attempt(f"198.51.100.{i}")
            self.assertLessEqual(len(auth._failed_attempts), 120)
        finally:
            auth.MAX_TRACKED_IPS = old_cap
            auth._failed_attempts.clear()

        # 3. /health returns 503 naming the failing check when a subsystem fails
        old_enabled = main.server_updater.enabled
        old_task = main.server_updater._task
        try:
            main.server_updater.enabled = True
            main.server_updater._task = None
            resp_503 = asyncio.run(main.health())
            self.assertEqual(resp_503.status_code, 503)
            body = _json.loads(resp_503.body.decode("utf-8"))
            self.assertEqual(body["status"], "unhealthy")
            self.assertIn("updater_task", body["failed_checks"])
        finally:
            main.server_updater.enabled = old_enabled
            main.server_updater._task = old_task

        # 4. Boot sentinel rolls back a commit that crashed before reaching lifespan / first healthy /health
        def git(cwd: Path, *args: str) -> str:
            return subprocess.run(["git", *args], cwd=str(cwd), check=True, capture_output=True, text=True).stdout.strip()

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            git(repo, "init", "-b", "main")
            git(repo, "config", "user.email", "test@example.com")
            git(repo, "config", "user.name", "Test")
            sdir = repo / "server"
            sdir.mkdir()
            (sdir / "app.py").write_text("OK = 1\n", encoding="utf-8")
            git(repo, "add", "-A")
            git(repo, "commit", "-m", "good")
            good_sha = git(repo, "rev-parse", "HEAD")

            (sdir / "app.py").write_text("raise RuntimeError('boot crash')\n", encoding="utf-8")
            git(repo, "add", "-A")
            git(repo, "commit", "-m", "boot-crash")
            bad_sha = git(repo, "rev-parse", "HEAD")

            (sdir / "pending_restart.json").write_text(
                _json.dumps({"old_commit": good_sha, "new_commit": bad_sha, "restart_triggered": True}),
                encoding="utf-8",
            )
            # Boot 1: writes boot_sentinel.json, then crashes before reaching /health
            b1 = bs.check_and_mark_boot(sdir)
            self.assertFalse(b1["rolled_back"])
            self.assertTrue((sdir / "boot_sentinel.json").exists())

            # Boot 2: sentinel is still there -> rolls back automatically to good_sha!
            b2 = bs.check_and_mark_boot(sdir)
            self.assertTrue(b2["rolled_back"])
            self.assertEqual(b2["status"], "rolled_back_boot_crash")
            self.assertEqual(git(repo, "rev-parse", "HEAD"), good_sha)
            self.assertIn("OK = 1", (sdir / "app.py").read_text(encoding="utf-8"))
            self.assertFalse((sdir / "pending_restart.json").exists())
            self.assertIn(bad_sha, _json.loads((sdir / "bad_commits.json").read_text(encoding="utf-8"))["commits"])
            self.assertTrue(bs.clear_boot_sentinel(sdir))
            self.assertFalse((sdir / "boot_sentinel.json").exists())

    def test_standalone_real_server_restart_without_supervisor(self):
        """
        Real end-to-end proof (no systemd/supervisor):
        Runs uvicorn in an isolated git clone on a non-default port, pushes a new commit
        to a local bare remote, triggers POST /api/server/update/check, and verifies the
        server actually exits and comes back up with a NEW PID on the NEW commit and passes /health.
        """
        import os
        import shutil
        import socket
        import subprocess
        import sys
        import time
        import httpx

        def git(cwd: Path, *args: str) -> str:
            return subprocess.run(["git", *args], cwd=str(cwd), check=True, capture_output=True, text=True).stdout.strip()

        def find_free_port() -> int:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                return int(s.getsockname()[1])

        def kill_pid(pid: int) -> None:
            if pid <= 0:
                return
            try:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, timeout=5)
                else:
                    import signal as _sig
                    os.kill(pid, _sig.SIGTERM)
            except Exception:
                pass

        src_server = Path(__file__).resolve().parent
        port = find_free_port()
        restarted_pid = 0
        proc = None

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            remote_dir = td_path / "remote.git"
            seed_dir = td_path / "seed"
            clone_dir = td_path / "clone"

            git(td_path, "init", "--bare", str(remote_dir))
            git(td_path, "init", "-b", "main", str(seed_dir))
            git(seed_dir, "config", "user.email", "test@example.com")
            git(seed_dir, "config", "user.name", "Test")
            seed_srv = seed_dir / "server"
            seed_srv.mkdir()
            for item in src_server.iterdir():
                if item.name in ("__pycache__", "codes.json", "two_factor.json", "audit.jsonl",
                                 "last_update_notice.json", "pending_restart.json", "bad_commits.json",
                                 "boot_sentinel.json", ".env", "venv"):
                    continue
                if item.name.startswith("audit.jsonl."):
                    continue
                dst = seed_srv / item.name
                if item.is_dir():
                    shutil.copytree(item, dst, ignore=shutil.ignore_patterns("__pycache__"))
                else:
                    shutil.copy2(item, dst)
            git(seed_dir, "add", "-A")
            git(seed_dir, "commit", "-m", "initial live server")
            git(seed_dir, "remote", "add", "origin", str(remote_dir))
            git(seed_dir, "push", "-u", "origin", "main")

            git(td_path, "clone", "-b", "main", str(remote_dir), str(clone_dir))
            git(clone_dir, "config", "user.email", "test@example.com")
            git(clone_dir, "config", "user.name", "Test")
            clone_srv = clone_dir / "server"

            env = os.environ.copy()
            env.pop("INVOCATION_ID", None)
            env.pop("AUTO_UPDATE_HEALTH_URL", None)
            env["PORT"] = "9999"  # Deliberately wrong PORT env var to prove bound-port detection works!
            env["CUSTROLL_PAIRING_SECRET"] = "cpair_standalone_restart_test"
            env["AUTO_UPDATE_ENABLED"] = "1"
            env["AUTO_UPDATE_INTERVAL_SECONDS"] = "300"
            env["AUTO_UPDATE_INSTALL_DEPS"] = "0"
            env["AUTO_UPDATE_HEALTH_TIMEOUT_SECONDS"] = "15"
            env["TWO_FACTOR_GEOIP_ENABLED"] = "0"

            proc = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(port)],
                cwd=str(clone_srv),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                base = f"http://127.0.0.1:{port}"
                # Wait for initial server boot on non-default port
                initial_health = None
                for _ in range(60):
                    try:
                        r = httpx.get(f"{base}/health", timeout=1.5)
                        if r.status_code == 200:
                            initial_health = r.json()
                            break
                    except Exception:
                        pass
                    time.sleep(0.25)
                self.assertIsNotNone(initial_health, "Initial standalone uvicorn server did not become healthy")
                assert initial_health is not None
                pid_before = int(initial_health["auto_update"]["pid"])
                self.assertEqual(initial_health["auto_update"]["bound_port"], port)

                # Push a new commit updating APP_VERSION to 4.0.99
                m_file = seed_srv / "main.py"
                m_file.write_text(
                    m_file.read_text(encoding="utf-8").replace('APP_VERSION = "4.0.0"', 'APP_VERSION = "4.0.99"', 1),
                    encoding="utf-8",
                )
                git(seed_dir, "add", "-A")
                git(seed_dir, "commit", "-m", "Bump to 4.0.99 for live standalone restart test")
                git(seed_dir, "push", "origin", "main")
                target_sha = git(seed_dir, "rev-parse", "HEAD")[:12]

                # Trigger live update + restart
                r_upd = httpx.post(f"{base}/api/server/update/check", timeout=20.0)
                self.assertEqual(r_upd.status_code, 200, r_upd.text)
                self.assertTrue(r_upd.json().get("updated"), r_upd.text)

                # Wait for the NEW standalone process to come back on the SAME port with the NEW commit!
                restarted_health = None
                for _ in range(80):
                    try:
                        r = httpx.get(f"{base}/health", timeout=1.5)
                        if r.status_code == 200:
                            j = r.json()
                            if j.get("version") == "4.0.99" and int(j["auto_update"]["pid"]) != pid_before:
                                restarted_health = j
                                restarted_pid = int(j["auto_update"]["pid"])
                                break
                    except Exception:
                        pass
                    time.sleep(0.25)

                self.assertIsNotNone(restarted_health, "Standalone server did NOT come back up on the new commit!")
                assert restarted_health is not None
                self.assertEqual(restarted_health["status"], "ok")
                self.assertEqual(restarted_health["version"], "4.0.99")
                self.assertNotEqual(restarted_pid, pid_before)

                # Wait briefly for post-restart health verifier to clear pending_restart.json & publish last_update_notice.json
                for _ in range(40):
                    if not (clone_srv / "pending_restart.json").exists() and (clone_srv / "last_update_notice.json").exists():
                        break
                    time.sleep(0.25)

                self.assertFalse((clone_srv / "pending_restart.json").exists(), "pending_restart.json must be cleared after verified restart")
                self.assertFalse((clone_srv / "boot_sentinel.json").exists(), "boot_sentinel.json must be cleared after healthy /health")
                self.assertTrue((clone_srv / "last_update_notice.json").exists(), "last_update_notice.json must be written after verified restart")
                notice = httpx.get(f"{base}/api/server/update/status", timeout=5.0).json()
                self.assertEqual(notice["current_commit"], target_sha)
            finally:
                if proc is not None and proc.poll() is None:
                    kill_pid(proc.pid)
                if restarted_pid:
                    kill_pid(restarted_pid)
                time.sleep(0.4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
