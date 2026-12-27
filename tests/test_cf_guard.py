#!/usr/bin/env python3
"""Unit tests for cf-guard pure functions (run: python3 -m unittest -v)."""
import contextlib
import copy
import importlib.util
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("cf_guard", HERE.parent / "cf_guard.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


BASE_CFG = {
    "dry_run": False,
    "auto_bot_fight_mode": True,
    "window_minutes": 5,
    "baseline_minutes": 60,
    "min_origin_requests": 120,
    "origin_multiplier": 5.0,
    "min_error_requests": 10,
    "error_ratio": 0.2,
    "sustain_checks": 3,
    "normal_checks": 5,
    "min_uam_minutes": 10,
    "manual_override_cooldown_minutes": 120,
}


def metrics(origin_recent=0, requests_recent=10, err5xx=0, origin_base=40, base_minutes=60, window=5):
    # origin_base is total in baseline window; baseline rate = origin_base / base_minutes
    return {
        "window_minutes": window,
        "baseline_minutes": base_minutes,
        "recent": {"requests": requests_recent, "origin_requests": origin_recent, "errors_5xx": err5xx},
        "baseline": {"requests": 50, "origin_requests": origin_base, "errors_5xx": 0},
    }


class TestEvaluate(unittest.TestCase):
    def test_normal_low_traffic(self):
        r = g.evaluate(metrics(origin_recent=10, requests_recent=10), BASE_CFG)
        self.assertFalse(r["triggered"], r)

    def test_origin_spike_floor_and_rate(self):
        # baseline 0.67/min * 5 = 3.33/min -> 16.7 per 5m; 200 also passes floor 120
        r = g.evaluate(metrics(origin_recent=200, requests_recent=220), BASE_CFG)
        self.assertTrue(r["triggered"], r)
        self.assertIn("origin_requests", r["reason"])

    def test_origin_floor_blocks_small_spike(self):
        # 100 < floor even though >> baseline
        r = g.evaluate(metrics(origin_recent=100, requests_recent=110), BASE_CFG)
        self.assertFalse(r["triggered"], r)

    def test_error_spike_ratio(self):
        r = g.evaluate(metrics(origin_recent=10, requests_recent=50, err5xx=12), BASE_CFG)
        self.assertTrue(r["triggered"], r)
        self.assertIn("5xx", r["reason"])

    def test_error_spike_needs_ratio(self):
        # 12 errors but out of 400 requests => ratio 0.03 < 0.2
        r = g.evaluate(metrics(origin_recent=10, requests_recent=400, err5xx=12), BASE_CFG)
        self.assertFalse(r["triggered"], r)

    def test_sampling_estimation(self):
        rows = [
            {"count": 2, "avg": {"sampleInterval": 10}, "dimensions": {"cacheStatus": "miss", "edgeResponseStatus": 200}},
            {"count": 5, "avg": {"sampleInterval": 10}, "dimensions": {"cacheStatus": "hit", "edgeResponseStatus": 200}},
            {"count": 1, "avg": {"sampleInterval": 10}, "dimensions": {"cacheStatus": "dynamic", "edgeResponseStatus": 502}},
        ]
        s = g._sanitize_rows(rows)
        self.assertEqual(s["requests"], 80.0)
        self.assertEqual(s["origin_requests"], 30.0)
        self.assertEqual(s["errors_5xx"], 10.0)


class TestBotFightMode(unittest.TestCase):
    def test_set_bot_state_sends_minimal_free_payload(self):
        calls = []
        orig = g.cf_request

        def fake(auth, method, path, payload=None, **kwargs):
            calls.append((method, path, payload))
            return 200, {
                "success": True,
                "result": {"fight_mode": payload["fight_mode"], "enable_js": payload["enable_js"]},
            }

        g.cf_request = fake
        try:
            res = g.set_bot_state({"headers": {}}, "z" * 32, True, True)
        finally:
            g.cf_request = orig
        self.assertEqual(
            calls,
            [("PUT", f"/zones/{'z' * 32}/bot_management", {"fight_mode": True, "enable_js": True})],
        )
        self.assertTrue(res["fight_mode"])

    def test_set_bot_state_rejects_mismatched_readback(self):
        orig = g.cf_request
        g.cf_request = lambda *a, **k: (200, {"success": True, "result": {"fight_mode": False, "enable_js": True}})
        try:
            with self.assertRaises(g.GuardError):
                g.set_bot_state({"headers": {}}, "z" * 32, True, True)
        finally:
            g.cf_request = orig

    def test_default_state_tracks_bfm_ownership(self):
        s = g.default_state()
        for key in ("bfm_owned", "bfm_previous", "bfm_previous_enable_js"):
            self.assertIn(key, s)
        self.assertFalse(s["bfm_owned"])


class TestBotFightModeFlow(unittest.TestCase):
    """Exercise do_check() with in-memory Cloudflare fakes (no network)."""

    def setUp(self):
        self.cfg = copy.deepcopy(BASE_CFG)
        self.cfg.update(
            zone_id="z" * 32,
            credentials_file=Path("/none"),
            auto_bot_fight_mode=True,
            sustain_checks=1,
            normal_checks=1,
            min_uam_minutes=1,
        )
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self.tmp.name)
        self.auth = {"kind": "token-env", "headers": {}}
        self.mode = {"security": "medium", "fight": False, "js": False}
        self.calls = []
        self.bfm_error = False
        self.names = (
            "get_security_level",
            "get_bot_management",
            "fetch_traffic",
            "set_security_level",
            "set_bot_state",
        )
        self.originals = {n: getattr(g, n) for n in self.names}

    def tearDown(self):
        for n, fn in self.originals.items():
            setattr(g, n, fn)
        self.tmp.cleanup()

    def install_fakes(self, triggered=False):
        def get_security_level(auth, zone):
            return self.mode["security"]

        def get_bot_management(auth, zone):
            return {"fight_mode": self.mode["fight"], "enable_js": self.mode["js"]}

        def fetch_traffic(auth, cfg):
            return {
                "triggered": triggered,
                "reason": "origin spike" if triggered else "normal",
                "recent": {"requests": 200, "origin_requests": 150, "errors_5xx": 0},
                "baseline": {"requests": 100, "origin_requests": 50, "errors_5xx": 0},
                "origin_per_min": 30.0,
                "baseline_origin_per_min": 0.83,
                "error_ratio": 0.0,
            }

        def set_security_level(auth, zone, value):
            self.calls.append(("security", value))
            self.mode["security"] = value

        def set_bot_state(auth, zone, fight_mode, enable_js):
            self.calls.append(("bot", fight_mode, enable_js))
            if self.bfm_error:
                raise g.GuardError("simulated BFM failure")
            self.mode["fight"] = fight_mode
            self.mode["js"] = enable_js
            return {"fight_mode": fight_mode, "enable_js": enable_js}

        g.get_security_level = get_security_level
        g.get_bot_management = get_bot_management
        g.fetch_traffic = fetch_traffic
        g.set_security_level = set_security_level
        g.set_bot_state = set_bot_state

    def run_check(self, triggered=False):
        self.install_fakes(triggered)
        with contextlib.redirect_stdout(io.StringIO()):
            return g.do_check(self.cfg, self.auth, self.state_dir)

    def put_state(self, **fields):
        s = g.default_state()
        s.update(fields)
        g.save_state(self.state_dir, s)

    def test_enable_uam_and_bfm_together(self):
        rc = self.run_check(triggered=True)
        self.assertEqual(rc, 0)
        self.assertEqual(self.mode, {"security": "under_attack", "fight": True, "js": True})
        self.assertEqual(self.calls, [("security", "under_attack"), ("bot", True, True)])
        s = g.load_state(self.state_dir)
        self.assertTrue(s["owned"])
        self.assertTrue(s["bfm_owned"])
        self.assertFalse(s["bfm_previous"])
        self.assertFalse(s["bfm_previous_enable_js"])
        self.assertTrue(s["last_check"]["bot_fight_mode"])
        self.assertTrue(s["last_check"]["bot_enable_js"])

    def test_enable_uam_without_bfm_when_linkage_disabled(self):
        self.cfg["auto_bot_fight_mode"] = False
        rc = self.run_check(triggered=True)
        self.assertEqual(rc, 0)
        self.assertEqual(self.calls, [("security", "under_attack")])
        self.assertEqual(self.mode, {"security": "under_attack", "fight": False, "js": False})
        s = g.load_state(self.state_dir)
        self.assertTrue(s["owned"])
        self.assertFalse(s["bfm_owned"])

    def test_dry_run_touches_nothing(self):
        self.cfg["dry_run"] = True
        rc = self.run_check(triggered=True)
        self.assertEqual(rc, 0)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.mode, {"security": "medium", "fight": False, "js": False})
        s = g.load_state(self.state_dir)
        self.assertFalse(s["owned"])
        self.assertFalse(s["bfm_owned"])
        self.assertEqual(s["last_decision"], "would_enable_under_attack_dry_run")

    def test_bfm_enable_failure_keeps_uam(self):
        self.bfm_error = True
        rc = self.run_check(triggered=True)
        self.assertEqual(rc, 2)
        self.assertEqual(self.calls, [("security", "under_attack"), ("bot", True, True)])
        self.assertEqual(self.mode, {"security": "under_attack", "fight": False, "js": False})
        s = g.load_state(self.state_dir)
        self.assertTrue(s["owned"])
        self.assertFalse(s["bfm_owned"])

    def test_disable_restores_bfm_before_uam(self):
        self.put_state(
            owned=True,
            previous_level="medium",
            enabled_at=time.time() - 1200,
            normal_streak=0,
            bfm_owned=True,
            bfm_previous=False,
            bfm_previous_enable_js=False,
        )
        self.mode = {"security": "under_attack", "fight": True, "js": True}
        rc = self.run_check(triggered=False)
        self.assertEqual(rc, 0)
        self.assertEqual(self.calls, [("bot", False, False), ("security", "medium")])
        self.assertEqual(self.mode, {"security": "medium", "fight": False, "js": False})
        s = g.load_state(self.state_dir)
        self.assertFalse(s["owned"])
        self.assertFalse(s["bfm_owned"])

    def test_disable_restores_previous_enable_js_true(self):
        self.put_state(
            owned=True,
            previous_level="medium",
            enabled_at=time.time() - 1200,
            bfm_owned=True,
            bfm_previous=False,
            bfm_previous_enable_js=True,
        )
        self.mode = {"security": "under_attack", "fight": True, "js": True}
        rc = self.run_check(triggered=False)
        self.assertEqual(rc, 0)
        self.assertEqual(self.calls, [("bot", False, True), ("security", "medium")])
        self.assertEqual(self.mode, {"security": "medium", "fight": False, "js": True})

    def test_manual_uam_off_releases_bfm_cleanup(self):
        self.put_state(
            owned=True,
            previous_level="medium",
            enabled_at=time.time() - 1200,
            bfm_owned=True,
            bfm_previous=False,
            bfm_previous_enable_js=False,
        )
        self.mode = {"security": "medium", "fight": True, "js": True}
        rc = self.run_check(triggered=False)
        self.assertEqual(rc, 0)
        self.assertEqual(self.calls, [("bot", False, False)])
        self.assertEqual(self.mode, {"security": "medium", "fight": False, "js": False})
        s = g.load_state(self.state_dir)
        self.assertFalse(s["owned"])
        self.assertFalse(s["bfm_owned"])
        self.assertEqual(s["last_decision"], "manual_override_release")

    def test_manual_bfm_off_while_owned_is_respected(self):
        self.put_state(
            owned=True,
            previous_level="medium",
            enabled_at=time.time() - 1200,
            bfm_owned=True,
            bfm_previous=False,
            bfm_previous_enable_js=False,
        )
        self.mode = {"security": "under_attack", "fight": False, "js": False}
        rc = self.run_check(triggered=True)
        self.assertEqual(rc, 0)
        self.assertEqual(self.calls, [])
        s = g.load_state(self.state_dir)
        self.assertFalse(s["bfm_owned"])
        self.assertTrue(s["owned"])


class TestDecide(unittest.TestCase):
    def setUp(self):
        self.cfg = copy.deepcopy(BASE_CFG)
        self.state = g.default_state()

    def test_three_consecutive_triggers_enable(self):
        s, a = g.decide(self.state, "medium", True, 1000, self.cfg)
        self.assertIsNone(a); self.assertEqual(s["trigger_streak"], 1)
        s, a = g.decide(s, "medium", True, 1060, self.cfg)
        self.assertIsNone(a); self.assertEqual(s["trigger_streak"], 2)
        s, a = g.decide(s, "medium", True, 1120, self.cfg)
        self.assertEqual(a, {"type": "enable", "previous": "medium"})

    def test_trigger_reset_on_normal(self):
        s, _ = g.decide(self.state, "medium", True, 1000, self.cfg)
        s, _ = g.decide(s, "medium", True, 1060, self.cfg)
        s, a = g.decide(s, "medium", False, 1120, self.cfg)
        self.assertIsNone(a); self.assertEqual(s["trigger_streak"], 0)

    def test_dry_run_never_enables(self):
        self.cfg["dry_run"] = True
        s = self.state
        for t in (1000, 1060, 1120):
            s, a = g.decide(s, "medium", True, t, self.cfg)
        self.assertEqual(a, {"type": "enable", "dry_run": True})
        self.assertFalse(s["owned"])
        self.assertEqual(s["last_decision"], "would_enable_under_attack_dry_run")

    def test_external_uam_untouched(self):
        s, a = g.decide(self.state, "under_attack", True, 1000, self.cfg)
        self.assertIsNone(a); self.assertFalse(s["owned"])
        self.assertGreater(s["manual_override_until"], 1000)
        self.assertEqual(s["last_decision"], "external_under_attack_untouched")

    def test_owned_waits_min_hold_and_normal_checks(self):
        s = g.default_state()
        s.update(owned=True, previous_level="medium", enabled_at=1000, normal_streak=0)
        # 5 normal checks inside min hold (10m = 600s)
        t = 1000
        for _ in range(5):
            t += 60
            s, a = g.decide(s, "under_attack", False, t, self.cfg)
            self.assertIsNone(a)
        self.assertEqual(s["normal_streak"], 5)
        s, a = g.decide(s, "under_attack", False, 1600, self.cfg)  # exactly 600s
        self.assertEqual(a, {"type": "disable", "target": "medium"})

    def test_trigger_resets_normal_streak(self):
        s = g.default_state()
        s.update(owned=True, previous_level="medium", enabled_at=1000, normal_streak=4)
        s, a = g.decide(s, "under_attack", True, 1700, self.cfg)
        self.assertIsNone(a); self.assertEqual(s["normal_streak"], 0)

    def test_manual_off_while_owned(self):
        s = g.default_state()
        s.update(owned=True, previous_level="medium", enabled_at=1000)
        s, a = g.decide(s, "medium", True, 1200, self.cfg)
        self.assertIsNone(a); self.assertFalse(s["owned"])
        self.assertEqual(s["last_decision"], "manual_override_release")
        self.assertEqual(s["manual_override_until"], 1200 + 120 * 60)

    def test_manual_cooldown_prevents_reenable(self):
        s = g.default_state()
        s.update(manual_override_until=5000)
        for t in (1000, 1060, 1120, 1180):
            s, a = g.decide(s, "medium", True, t, self.cfg)
            self.assertIsNone(a)
        s, a = g.decide(s, "medium", True, 1180 + 5000, self.cfg)
        self.assertEqual(s["last_decision"], "trigger_pending")


if __name__ == "__main__":
    unittest.main()
