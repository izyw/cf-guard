#!/usr/bin/env python3
"""Unit tests for scripts/cf_hardening.py (offline; fake Cloudflare API)."""
import copy
import importlib.util
import json
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("cf_hardening", HERE.parent / "scripts" / "cf_hardening.py")
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

ZONE = "0123456789abcdef0123456789abcdef"
AUTH = {"kind": "token-file", "headers": {"Authorization": "Bearer test"}}

BASE_SETTINGS = {
    "always_use_https": "off",
    "automatic_https_rewrites": "off",
    "min_tls_version": "1.0",
    "tls_1_3": "on",
    "security_header": {"strict_transport_security": {
        "enabled": False, "max_age": 0, "include_subdomains": False, "preload": False, "nosniff": False}},
}


class FakeCF:
    """In-memory fake of the subset of Cloudflare API used by cf_hardening.py."""

    def __init__(self, free_quota=True):
        self.settings = copy.deepcopy(BASE_SETTINGS)
        self.rulesets = {}  # phase -> {"id": str, "rules": [rule dicts with id]}
        self.bot = {"fight_mode": False, "enable_js": False}
        self.free_quota = free_quota  # Free: at most 1 rule per phase
        self.calls = []
        self._seq = 0
        self._rs_seq = 0

    def _new_id(self):
        self._seq += 1
        return f"rule-{self._seq:04d}"

    def _ok(self, result):
        return 200, {"success": True, "result": result, "errors": [], "messages": []}

    def _fail(self, code, message, err_code=10000):
        return 400, {"success": False, "errors": [{"code": err_code, "message": message}]}

    def cf_request(self, auth, method, path, payload=None, timeout=25, retries=1):
        self.calls.append((method, path, copy.deepcopy(payload)))
        z = f"/zones/{ZONE}"
        if not path.startswith(z):
            return self._fail(0, "unexpected path " + path)
        rest = path[len(z):]
        parts = [p for p in rest.split("/") if p]

        # ---- settings ----
        if len(parts) == 2 and parts[0] == "settings":
            name = parts[1]
            if method == "GET":
                if name not in self.settings:
                    return 404, {"success": False, "errors": [{"code": 10000, "message": "unknown setting"}]}
                return self._ok({"id": name, "value": copy.deepcopy(self.settings[name])})
            if method == "PATCH":
                val = (payload or {}).get("value")
                self.settings[name] = copy.deepcopy(val)
                return self._ok({"id": name, "value": copy.deepcopy(val)})
            return self._fail(0, "bad settings method " + method)

        # ---- bot management ----
        if parts == ["bot_management"]:
            if method == "GET":
                return self._ok(dict(self.bot))
            if method == "PUT":
                p = payload or {}
                if p.get("fight_mode") and not p.get("enable_js"):
                    return self._fail(0, "cannot enable Fight_Mode while EnableJS is disabled")
                self.bot.update({"fight_mode": bool(p.get("fight_mode")), "enable_js": bool(p.get("enable_js"))})
                return self._ok(dict(self.bot))
            return self._fail(0, "bad bot method")

        # ---- rulesets ----
        if parts[:1] == ["rulesets"]:
            if len(parts) == 1 and method == "POST":
                phase = (payload or {}).get("phase")
                self._rs_seq += 1
                rules = []
                for r in (payload or {}).get("rules") or []:
                    rr = copy.deepcopy(r)
                    rr["id"] = self._new_id()
                    rules.append(rr)
                self.rulesets[phase] = {"id": f"rs-{self._rs_seq}", "rules": rules}
                return 201, {"success": True, "result": {"id": f"rs-{self._rs_seq}", "rules": rules}}

            if len(parts) >= 4 and parts[1] == "phases" and parts[3] == "entrypoint":
                phase = parts[2]
                rs = self.rulesets.get(phase)
                if not rs:
                    return 404, {"success": False, "errors": [{"code": 10000, "message":
                                                            "could not find entrypoint ruleset in the " + phase + " phase"}]}
                return self._ok({"id": rs["id"], "rules": copy.deepcopy(rs["rules"])})

            if len(parts) >= 2 and parts[1] in [rs["id"] for rs in self.rulesets.values()]:
                rs = next(rs for rs in self.rulesets.values() if rs["id"] == parts[1])
                if len(parts) == 3 and parts[2] == "rules" and method == "POST":
                    if self.free_quota and len(rs["rules"]) >= 1:
                        return self._fail(0, "cannot exceed zone rule quota", err_code=10433)
                    rr = copy.deepcopy(payload or {})
                    rr["id"] = self._new_id()
                    rs["rules"].append(rr)
                    return self._ok(rr)
                if len(parts) == 4 and parts[2] == "rules":
                    rid = parts[3]
                    for i, r in enumerate(rs["rules"]):
                        if r.get("id") == rid:
                            if method == "PATCH":
                                nr = copy.deepcopy(payload or {})
                                nr["id"] = rid
                                rs["rules"][i] = nr
                                return self._ok(nr)
                            if method == "DELETE":
                                rs["rules"].pop(i)
                                return self._ok({"id": rid})
                    return self._fail(0, "rule not found", err_code=10000)
            return self._fail(0, "bad rulesets path " + path)

        return self._fail(0, "unhandled %s %s" % (method, path))


def find_phase(rulesets):
    return rulesets


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self._orig = h.cf.cf_request

    def tearDown(self):
        h.cf.cf_request = self._orig

    def run_items(self, fake, items, dry_run=False):
        h.cf.cf_request = fake.cf_request
        return h.run_hardening(AUTH, ZONE, items, dry_run)

    def test_fresh_zone_applies_everything_and_is_idempotent(self):
        fake = FakeCF()
        res = self.run_items(fake, ["1", "2", "3", "4"])
        self.assertEqual(res["failed"], 0, res)
        self.assertEqual(res["changed"], 6, res)  # 3 settings + hsts + waf + rate limit
        self.assertEqual(fake.settings["always_use_https"], "on")
        self.assertEqual(fake.settings["automatic_https_rewrites"], "on")
        self.assertEqual(fake.settings["min_tls_version"], "1.2")
        sts = fake.settings["security_header"]["strict_transport_security"]
        self.assertTrue(sts["enabled"])
        self.assertEqual(sts["max_age"], h.HSTS_MAX_AGE)
        self.assertTrue(sts["include_subdomains"])
        self.assertFalse(sts["preload"])
        self.assertTrue(sts["nosniff"])
        waf = fake.rulesets["http_request_firewall_custom"]["rules"]
        self.assertEqual(len(waf), 1)
        self.assertEqual(waf[0]["action"], "block")
        self.assertTrue(waf[0]["description"].startswith(h.MARK))
        self.assertIn("starts_with(lower(http.request.uri.path), \"/.env\")", waf[0]["expression"])
        rl = fake.rulesets["http_ratelimit"]["rules"]
        self.assertEqual(len(rl), 1)
        self.assertEqual(rl[0]["ratelimit"]["period"], 10)
        self.assertEqual(rl[0]["ratelimit"]["requests_per_period"], 30)
        self.assertEqual(sorted(rl[0]["ratelimit"]["characteristics"]), ["cf.colo.id", "ip.src"])
        self.assertIn("cf.colo.id", rl[0]["ratelimit"]["characteristics"])

        # second run: nothing should change and no write calls should be issued
        calls_before = len(fake.calls)
        res2 = self.run_items(fake, ["1", "2", "3", "4"])
        self.assertEqual(res2["failed"], 0, res2)
        self.assertEqual(res2["changed"], 0, res2)
        writes = [c for c in fake.calls[calls_before:] if c[0] in ("POST", "PATCH", "PUT", "DELETE")]
        self.assertEqual(writes, [], writes)

    def test_dry_run_writes_nothing(self):
        fake = FakeCF()
        res = self.run_items(fake, ["1", "2", "3", "4"], dry_run=True)
        self.assertGreaterEqual(res["changed"], 5, res)
        self.assertEqual(res["failed"], 0, res)
        self.assertEqual(fake.settings, BASE_SETTINGS)
        self.assertEqual(fake.rulesets, {})
        writes = [c for c in fake.calls if c[0] in ("POST", "PATCH", "PUT", "DELETE")]
        self.assertEqual(writes, [], writes)

    def test_tls13_zrt_is_not_downgraded(self):
        fake = FakeCF()
        fake.settings["tls_1_3"] = "zrt"
        self.run_items(fake, ["1"])
        self.assertEqual(fake.settings["tls_1_3"], "zrt")
        patches = [c for c in fake.calls if c[0] == "PATCH" and c[1].endswith("/tls_1_3")]
        self.assertEqual(patches, [])

    def test_hsts_existing_stricter_not_downgraded(self):
        fake = FakeCF()
        fake.settings["security_header"] = {"strict_transport_security": {
            "enabled": True, "max_age": 63072000, "include_subdomains": True, "preload": True, "nosniff": False}}
        res = self.run_items(fake, ["2"])
        self.assertEqual(res["failed"], 0)
        sts = fake.settings["security_header"]["strict_transport_security"]
        self.assertTrue(sts["nosniff"])
        self.assertEqual(sts["max_age"], 63072000)
        self.assertTrue(sts["preload"])
        # now already satisfied → no change
        res2 = self.run_items(fake, ["2"])
        self.assertEqual(res2["changed"], 0, res2)

    def test_existing_foreign_waf_rule_is_never_touched_and_quota_reported(self):
        fake = FakeCF(free_quota=True)
        # user's own rule already occupies the single Free-plan custom WAF slot
        fake.rulesets["http_request_firewall_custom"] = {
            "id": "rs-1",
            "rules": [{"id": "own-1", "action": "block", "expression": '(ip.src eq "1.2.3.4")',
                       "description": "my own rule", "enabled": True}],
        }
        res = self.run_items(fake, ["3"])
        self.assertEqual(res["failed"], 1, res)
        self.assertEqual(res["changed"], 0, res)
        detail = "\n".join(res["results"]["3"]["details"])
        self.assertIn("额度", detail)
        rules = fake.rulesets["http_request_firewall_custom"]["rules"]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["description"], "my own rule")
        self.assertEqual(rules[0]["id"], "own-1")

    def test_own_rule_is_updated_in_place_not_duplicated(self):
        fake = FakeCF(free_quota=False)
        self.run_items(fake, ["3"])  # standard expression
        rule_id = fake.rulesets["http_request_firewall_custom"]["rules"][0]["id"]
        # add a foreign rule to prove we keep it
        fake.rulesets["http_request_firewall_custom"]["rules"].append(
            {"id": "own-1", "action": "log", "expression": "(ip.src eq \"9.9.9.9\")",
             "description": "user rule", "enabled": True})
        res = self.run_items(fake, ["3", "5"])  # upgrade to include WP/PHP extras
        self.assertEqual(res["failed"], 0, res)
        self.assertEqual(res["changed"], 1, res)
        rules = fake.rulesets["http_request_firewall_custom"]["rules"]
        self.assertEqual(len(rules), 2)
        ours = [r for r in rules if r["description"].startswith(h.MARK)]
        self.assertEqual(len(ours), 1)
        self.assertEqual(ours[0]["id"], rule_id)
        self.assertIn("/wp-", ours[0]["expression"])
        self.assertIn(".php", ours[0]["expression"])
        self.assertTrue(any(r["description"] == "user rule" for r in rules))

    def test_bot_fight_mode(self):
        fake = FakeCF()
        res = self.run_items(fake, ["6"])
        self.assertEqual(res["failed"], 0, res)
        self.assertEqual(fake.bot, {"fight_mode": True, "enable_js": True})
        res2 = self.run_items(fake, ["6"])
        self.assertEqual(res2["changed"], 0, res2)

    def test_remove_only_deletes_own_rules(self):
        fake = FakeCF(free_quota=False)
        self.run_items(fake, ["3", "4"])
        fake.rulesets["http_request_firewall_custom"]["rules"].append(
            {"id": "own-1", "action": "block", "expression": "(ip.src eq \"9.9.9.9\")",
             "description": "user rule", "enabled": True})
        h.cf.cf_request = fake.cf_request
        res = h.run_remove(AUTH, ZONE, dry_run=False)
        self.assertEqual(res["failed"], 0, res)
        self.assertEqual(res["changed"], 2, res)
        rules = fake.rulesets["http_request_firewall_custom"]["rules"]
        self.assertEqual([r["description"] for r in rules], ["user rule"])
        # rate limit phase is now empty
        self.assertEqual(fake.rulesets["http_ratelimit"]["rules"], [])
        # settings untouched by --remove
        self.assertEqual(fake.settings["min_tls_version"], "1.0")

    def test_parse_items(self):
        self.assertEqual(h.parse_items(""), [])
        self.assertEqual(h.parse_items("none"), [])
        self.assertEqual(h.parse_items("all"), ["1", "2", "3", "4", "5", "6"])
        self.assertEqual(h.parse_items("1,2,3,4"), ["1", "2", "3", "4"])
        self.assertEqual(h.parse_items(" 3 5 "), ["3", "5"])
        with self.assertRaises(ValueError):
            h.parse_items("1,9")

    def test_waf_expression_shape(self):
        std = h.waf_expression(False)
        self.assertNotIn("contains(", std.replace("starts_with(", "").replace("ends_with(", ""))
        self.assertIn('starts_with(lower(http.request.uri.path), "/.env")', std)
        self.assertIn('starts_with(lower(http.request.uri.path), "/phpmyadmin")', std)
        self.assertIn('starts_with(lower(http.request.uri.path), "/.config/gcloud")', std)
        self.assertIn('ends_with(lower(http.request.uri.path), ".env.local")', std)
        self.assertIn('ends_with(lower(http.request.uri.path), ".env.yaml")', std)
        self.assertIn('ends_with(lower(http.request.uri.path), "credentials.json")', std)
        self.assertNotIn('"/wp-"', std)  # /wp-* only with item 5
        self.assertNotIn('"/wordpress"', std)
        self.assertNotIn('".php"', std)
        extra = h.waf_expression(True)
        # item 5 在标准集之前插入 /wp-、/wordpress，并在 .env* 与凭据组之间插入 .php* 变体
        self.assertTrue(extra.startswith('(starts_with(lower(http.request.uri.path), "/wp-") or '
                                         'starts_with(lower(http.request.uri.path), "/wordpress") or '
                                         'starts_with(lower(http.request.uri.path), "/phpmyadmin")'))
        self.assertIn('ends_with(lower(http.request.uri.path), ".php")', extra)
        self.assertIn('ends_with(lower(http.request.uri.path), ".php.bak")', extra)
        self.assertLess(extra.index('".php"'), extra.index('"credentials.json"'))
        self.assertLess(len(extra), 4000)  # Cloudflare expression size limit headroom

    def test_bot_fight_toggle_off_and_on(self):
        fake = FakeCF()
        h.cf.cf_request = fake.cf_request
        # 已是关闭状态 → 关闭操作无变更
        res0 = h.run_bot_fight(AUTH, ZONE, enable=False)
        self.assertEqual((res0["changed"], res0["failed"]), (0, 0))
        # 开
        res1 = h.run_bot_fight(AUTH, ZONE, enable=True)
        self.assertEqual(res1["changed"], 1)
        self.assertEqual(fake.bot, {"fight_mode": True, "enable_js": True})
        # dry-run 关闭不写入
        res_d = h.run_bot_fight(AUTH, ZONE, enable=False, dry_run=True)
        self.assertEqual(res_d["changed"], 1)
        self.assertTrue(fake.bot["fight_mode"])
        # 关（真正写入）
        res2 = h.run_bot_fight(AUTH, ZONE, enable=False)
        self.assertEqual(res2["changed"], 1)
        self.assertEqual(fake.bot, {"fight_mode": False, "enable_js": False})
        # 再关 → 幂等无变更
        res3 = h.run_bot_fight(AUTH, ZONE, enable=False)
        self.assertEqual(res3["changed"], 0)
        # 关闭后 inspect 第 6 项为 missing；再开恢复 applied
        self.assertEqual(h.inspect_zone(AUTH, ZONE)["6"]["status"], "missing")
        h.run_bot_fight(AUTH, ZONE, enable=True)
        self.assertEqual(h.inspect_zone(AUTH, ZONE)["6"]["status"], "applied")

    def test_norm_whitespace(self):
        self.assertEqual(h._norm("(a or b)"), h._norm("(a  or\n b )"))


class InspectZoneTests(unittest.TestCase):
    def setUp(self):
        self._orig = h.cf.cf_request

    def tearDown(self):
        h.cf.cf_request = self._orig

    def inspect(self, fake):
        h.cf.cf_request = fake.cf_request
        return h.inspect_zone(AUTH, ZONE)

    def test_fresh_zone_reports_missing(self):
        res = self.inspect(FakeCF())
        # FakeCF 的初始 tls_1_3 已是 "on"，其余 3 项未满足 → partial
        self.assertEqual(res["1"]["status"], "partial")
        for k in ("2", "3", "4", "5", "6"):
            self.assertEqual(res[k]["status"], "missing", (k, res[k]))

    def test_after_apply_items_report_applied(self):
        fake = FakeCF()
        h.cf.cf_request = fake.cf_request
        h.run_hardening(AUTH, ZONE, ["1", "2", "3", "4", "6"])
        res = h.inspect_zone(AUTH, ZONE)
        for k in ("1", "2", "3", "4", "6"):
            self.assertEqual(res[k]["status"], "applied", (k, res[k]))
        self.assertEqual(res["5"]["status"], "missing")
        # upgrading the WAF rule to include WP/PHP extras flips item 5 to applied
        h.run_hardening(AUTH, ZONE, ["3", "5"])
        self.assertEqual(h.inspect_zone(AUTH, ZONE)["5"]["status"], "applied")

    def test_partial_states_reported_with_details(self):
        fake = FakeCF()
        fake.settings["always_use_https"] = "on"
        fake.settings["security_header"] = {"strict_transport_security": {
            "enabled": True, "max_age": 100, "include_subdomains": True, "preload": False, "nosniff": True}}
        res = self.inspect(fake)
        self.assertEqual(res["1"]["status"], "partial")
        self.assertIn("min_tls_version", res["1"]["detail"])
        self.assertEqual(res["2"]["status"], "partial")
        self.assertIn("max_age", res["2"]["detail"])
        self.assertEqual(res["2"]["detail"].count("未满足"), 1)


if __name__ == "__main__":
    unittest.main()
