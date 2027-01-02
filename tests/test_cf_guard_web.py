#!/usr/bin/env python3
"""Unit tests for cf_guard_web validation and the /api/hardening endpoints."""
import copy
import importlib.util
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("cf_guard_web", HERE.parent / "cf_guard_web.py")
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

BASE = {
    "cloudflare": {"zone_id": "0123456789abcdef0123456789abcdef", "credentials_file": "/etc/cf-guard/cloudflare.ini"},
    "guard": {**w.DEFAULTS, "state_dir": "/var/lib/cf-guard"},
}
_MISSING = object()


class TestWebValidation(unittest.TestCase):
    def test_roundtrip_toml(self):
        g = w.validate_guard_payload(BASE, {"dry_run": False, "min_origin_requests": 250, "sustain_checks": 4})
        self.assertFalse(g["dry_run"])
        self.assertEqual(g["min_origin_requests"], 250.0)
        self.assertEqual(g["sustain_checks"], 4)
        text = w.render_config_toml(BASE, g)
        self.assertIn("dry_run = false", text)
        self.assertIn("auto_bot_fight_mode = true", text)
        self.assertIn("min_origin_requests = 250", text)
        self.assertIn("zone_id = \"0123456789abcdef0123456789abcdef\"", text)

    def test_reject_unknown_field(self):
        with self.assertRaises(w.ValidationError):
            w.validate_guard_payload(BASE, {"credentials_file": "/x"})

    def test_reject_bad_types_and_ranges(self):
        for payload in (
            {"dry_run": "false"},
            {"auto_bot_fight_mode": "false"},
            {"window_minutes": True},
            {"window_minutes": 0},
            {"error_ratio": 1.5},
            {"origin_multiplier": 0.5},
            {"baseline_minutes": 3, "window_minutes": 5},
            {"sustain_checks": 3.5},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(w.ValidationError):
                    w.validate_guard_payload(BASE, payload)

    def test_defaults_used_when_fields_missing(self):
        g = w.validate_guard_payload(BASE, {"dry_run": True})
        self.assertEqual(g["window_minutes"], 5)
        self.assertEqual(g["baseline_minutes"], 60)


class HardeningApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hmod = w.load_hardening_module()
        assert cls.hmod is not None, "scripts/cf_hardening.py 应可加载"
        try:
            from test_cf_hardening import FakeCF, ZONE
        except ImportError:  # 以 tests 包方式运行时
            from tests.test_cf_hardening import FakeCF, ZONE
        cls.FakeCF = FakeCF
        cls.ZONE = ZONE

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.cred = d / "cloudflare.ini"
        self.cred.write_text('api_token = "test-token"\n', encoding="utf-8")
        self.cfg = d / "config.toml"
        self.cfg.write_text(
            f'[cloudflare]\nzone_id = "{self.ZONE}"\ncredentials_file = "{self.cred}"\n\n[guard]\ndry_run = true\n',
            encoding="utf-8",
        )
        self.fake = self.FakeCF()
        self.hmod.cf.cf_request = self.fake.cf_request
        self._orig_loader = w.load_hardening_module
        w.load_hardening_module = lambda: self.hmod
        self._orig_root = {k: getattr(w.ROOT, k, _MISSING) for k in ("config_path", "state_dir", "html_path", "public_origin")}
        w.ROOT.config_path = self.cfg
        w.ROOT.state_dir = d
        w.ROOT.html_path = HERE.parent / "web" / "index.html"
        w.ROOT.public_origin = ""
        self.server = w.ThreadingHTTPServer(("127.0.0.1", 0), w.make_handler())
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        w.load_hardening_module = self._orig_loader
        for k, v in self._orig_root.items():
            if v is _MISSING:
                if hasattr(w.ROOT, k):
                    delattr(w.ROOT, k)
            else:
                setattr(w.ROOT, k, v)
        self.tmp.cleanup()

    def _get(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=15) as r:
            return r.status, json.loads(r.read())

    def _post(self, path, payload, header=True):
        headers = {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{self.port}"}
        if header:
            headers["X-CF-Guard-Request"] = "1"
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=json.dumps(payload).encode(), method="POST", headers=headers
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_get_hardening_lists_items_and_live_state(self):
        code, d = self._get("/api/hardening")
        self.assertEqual(code, 200)
        self.assertTrue(d["ok"])
        self.assertTrue(d["available"])
        self.assertEqual([i["id"] for i in d["items"]], ["1", "2", "3", "4", "5", "6"])
        self.assertEqual(d["recommended"], ["1", "2", "3", "4"])
        self.assertEqual(d["selection"], ["1", "2", "3", "4"])
        self.assertEqual(d["zone_id"], self.ZONE)
        # FakeCF 初始 tls_1_3 已是 on → 项 1 为 partial；其余未设置
        self.assertEqual(d["state"]["1"]["status"], "partial")
        self.assertEqual(d["state"]["2"]["status"], "missing")
        self.assertEqual(d["state"]["6"]["status"], "missing")
        # credentials must never leak into the response
        self.assertNotIn("test-token", json.dumps(d))

    def test_preview_does_not_write(self):
        code, d = self._post("/api/hardening", {"action": "preview", "items": ["1", "2"]})
        self.assertEqual(code, 200)
        self.assertTrue(d["ok"])
        self.assertEqual(d["action"], "preview")
        self.assertGreater(d["changed"], 0)
        self.assertIn("WOULD PATCH", d["text"])
        self.assertEqual(self.fake.settings["min_tls_version"], "1.0")
        self.assertEqual(self.fake.rulesets, {})
        self.assertFalse((self.cfg.parent / "hardening.json").exists())

    def test_apply_updates_state_and_writes_state_file(self):
        code, d = self._post("/api/hardening", {"action": "apply", "items": ["1", "2", "3"]})
        self.assertEqual(code, 200)
        self.assertTrue(d["ok"])
        self.assertEqual(d["failed"], 0)
        self.assertEqual(self.fake.settings["min_tls_version"], "1.2")
        hf = json.loads((self.cfg.parent / "hardening.json").read_text(encoding="utf-8"))
        self.assertEqual(hf["items"], ["1", "2", "3"])
        _, st = self._get("/api/hardening")
        self.assertEqual(st["state"]["1"]["status"], "applied")
        self.assertEqual(st["state"]["2"]["status"], "applied")
        self.assertEqual(st["state"]["3"]["status"], "applied")
        self.assertEqual(st["state"]["4"]["status"], "missing")
        self.assertEqual(st["selection"], ["1", "2", "3"])

    def test_remove_deletes_only_cf_guard_rules(self):
        self._post("/api/hardening", {"action": "apply", "items": ["3", "4"]})
        self.assertEqual(len(self.fake.rulesets["http_request_firewall_custom"]["rules"]), 1)
        code, d = self._post("/api/hardening", {"action": "remove"})
        self.assertEqual(code, 200)
        self.assertTrue(d["ok"])
        self.assertEqual(d["changed"], 2)
        self.assertEqual(self.fake.rulesets["http_request_firewall_custom"]["rules"], [])
        self.assertEqual(self.fake.rulesets["http_ratelimit"]["rules"], [])
        # zone settings are untouched by remove
        self.assertEqual(self.fake.settings["min_tls_version"], "1.0")

    def test_rejects_missing_header_and_bad_payloads(self):
        code, d = self._post("/api/hardening", {"action": "preview", "items": ["1"]}, header=False)
        self.assertEqual(code, 403)
        for payload in ({"action": "bogus"}, {"action": "apply", "items": []},
                        {"action": "preview", "items": ["9"]}, {"action": "preview", "items": "1"}):
            with self.subTest(payload=payload):
                code, d = self._post("/api/hardening", payload)
                self.assertEqual(code, 400, d)

    def test_bot_off_action_disables_bot_fight_mode(self):
        code, d = self._post("/api/hardening", {"action": "apply", "items": ["6"]})
        self.assertEqual(code, 200)
        self.assertEqual(d["failed"], 0)
        self.assertEqual(self.fake.bot, {"fight_mode": True, "enable_js": True})
        hf = json.loads((self.cfg.parent / "hardening.json").read_text(encoding="utf-8"))
        self.assertIn("6", hf["items"])
        # 关闭（第 6 项的反向操作）
        code, d = self._post("/api/hardening", {"action": "bot_off"})
        self.assertEqual(code, 200)
        self.assertTrue(d["ok"])
        self.assertEqual(d["action"], "bot_off")
        self.assertEqual(d["changed"], 1)
        self.assertEqual(d["failed"], 0)
        self.assertEqual(self.fake.bot, {"fight_mode": False, "enable_js": False})
        hf = json.loads((self.cfg.parent / "hardening.json").read_text(encoding="utf-8"))
        self.assertNotIn("6", hf["items"])
        _, st = self._get("/api/hardening")
        self.assertEqual(st["state"]["6"]["status"], "missing")
        # 再次关闭 → 已是关闭状态，0 变更
        code, d = self._post("/api/hardening", {"action": "bot_off"})
        self.assertEqual(code, 200)
        self.assertEqual(d["changed"], 0)

    def test_validate_hardening_payload_unit(self):
        action, items = w.validate_hardening_payload(self.hmod, {"action": "preview", "items": ["2", "2", "1"]})
        self.assertEqual(action, "preview")
        self.assertEqual(items, ["2", "1"])
        self.assertEqual(w.validate_hardening_payload(self.hmod, {"action": "remove"}), ("remove", []))
        self.assertEqual(w.validate_hardening_payload(self.hmod, {"action": "bot_off"}), ("bot_off", []))


if __name__ == "__main__":
    unittest.main()
