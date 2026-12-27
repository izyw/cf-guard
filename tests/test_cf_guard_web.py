#!/usr/bin/env python3
"""Unit tests for cf_guard_web validation (run: python3 -m unittest -v test_cf_guard_web.py)."""
import copy
import importlib.util
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("cf_guard_web", HERE.parent / "cf_guard_web.py")
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

BASE = {
    "cloudflare": {"zone_id": "0123456789abcdef0123456789abcdef", "credentials_file": "/etc/cf-guard/cloudflare.ini"},
    "guard": {**w.DEFAULTS, "state_dir": "/var/lib/cf-guard"},
}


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


if __name__ == "__main__":
    unittest.main()
