#!/usr/bin/env python3
"""cf-guard 可选 Cloudflare 防护加固（幂等；由 install.sh 在安装过程中调用，也可手动运行）。

设计原则（谨慎）：
- 只读后写：每个设置/规则先 GET 当前值，已满足目标就不写；
- 只动自己标记的规则：WAF 自定义规则与速率限制规则的 description 一律以 `[cf-guard]` 开头，
  其它的已有规则（用户自己的）原样保留、绝不覆盖/删除；
- 只改本 zone 的设置与规则：不动 DNS、不动 SSL 模式（需源站证书匹配）、不改 security_level；
- 有免费套餐额度限制的项目（自定义 WAF 规则 1 条、速率限制 1 条）放不下时不强行覆盖，报错并提示；
- `--dry-run` 只预览将发生的变更（不写 Cloudflare）；`--remove` 只删除本脚本加的 `[cf-guard]` 规则；
- 任意一项失败不阻断其它项，退出码 1 表示有失败项（install.sh 会提醒但继续安装）。

用法：
  python3 cf_hardening.py --list
  python3 cf_hardening.py --config /etc/cf-guard/config.toml --items 1,2,3,4 [--dry-run]
  python3 cf_hardening.py --config /etc/cf-guard/config.toml --items 1,2,3,4 --remove
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MARK = "[cf-guard]"


def _load_cf_guard():
    """加载同仓库的 cf_guard.py（scripts/ 的上一级，或安装后的同目录）。"""
    for cand in (HERE / "cf_guard.py", HERE.parent / "cf_guard.py"):
        if cand.is_file():
            spec = importlib.util.spec_from_file_location("cf_guard", cand)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise SystemExit("找不到 cf_guard.py（请把 cf_hardening.py 与 cf_guard.py 放在一起，或从仓库目录运行）")


cf = _load_cf_guard()

# ---------------------------------------------------------------------------
# 加固项定义
# ---------------------------------------------------------------------------

ITEM_INFO = {
    "1": ("HTTPS/TLS 基线", "Always Use HTTPS、Automatic HTTPS Rewrites、最低 TLS 1.2、TLS 1.3（已是 on/zrt 时不降级）"),
    "2": ("HSTS + nosniff 安全头", "security_header：HSTS 一年 + includeSubDomains + nosniff（不启用 preload；已有更严设置时不降级）"),
    "3": ("WAF 敏感路径拦截", "一条 block 规则：.env 变体、.git/.svn/.hg、phpmyadmin/pma/adminer、wp-login.php、xmlrpc.php、phpinfo、cgi-bin、actuator、server-status、_profiler、.config/gcloud、vendor/phpunit、云凭据 JSON 等"),
    "4": ("速率限制（限流）", "一条规则：同一 IP 10 秒内对 /admin、/api/、/search、/login、/comment 超过 30 次 → block（免费套餐 1 条额度；period 只能 10 秒）"),
    "5": ("在 [3] 基础上追加 WordPress/PHP 特征拦截", "追加 /wp-*、/wordpress 前缀与 *.php 后缀；仅当本站不是 WordPress/PHP 站点时选择"),
    "6": ("Bot Fight Mode", "开启 Bot Fight Mode + JavaScript Detections（cf-guard 触发 UAM 时也会自动联动）；可能影响 RSS 阅读器 / API 客户端。反向关闭：面板「关闭 Bot Fight Mode」或 --bot-fight off"),
}
RECOMMENDED = "1,2,3,4"

# 项 1：HTTPS / TLS 基线（zone settings）
# tls_1_3 的目标写成 "on"，但读取到 "zrt"（0-RTT）同样视为满足。
HTTPS_BASELINE = (
    ("always_use_https", "on"),
    ("automatic_https_rewrites", "on"),
    ("min_tls_version", "1.2"),
    ("tls_1_3", "on"),
)
TLS_1_3_OK = ("on", "zrt")

# 项 2：HSTS / nosniff
HSTS_MAX_AGE = 31536000
HSTS_DEFAULT = {
    "enabled": True,
    "max_age": HSTS_MAX_AGE,
    "include_subdomains": True,
    "preload": False,
    "nosniff": True,
}

# 项 3/5：敏感路径 WAF 规则（禁止使用 contains()：Cloudflare 规则表达式不支持；用 starts_with/ends_with/lower）。
# 列表顺序即生成的表达式顺序：include_extra=True 时与生产规则（heguluan.com 的实测表达式）逐字一致。
SENSITIVE_PREFIXES = [
    "/phpmyadmin",
    "/pma",
    "/adminer",
    "/vendor/phpunit",
    "/cgi-bin",
    "/actuator",
    "/server-status",
    "/api/wanlshop",
    "/public/wchat",
    "/xmlrpc.php",
    "/.git",
    "/.svn",
    "/.hg",
    "/.ds_store",
    "/.env",
    "/phpinfo",
    "/_profiler",
    "/_environment",
    "/.config/gcloud",
]
SENSITIVE_SUFFIXES_ENV = [
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.test",
    ".env.bak",
    ".env.old",
    ".env.save",
    ".env.orig",
    ".env.staging",
    ".env.remote",
    ".env.backup",
    ".env.backup1",
    ".env.backup2",
    ".env.sample",
    ".env.example",
    ".env.dev",
    ".env.prod",
    ".env.stage",
    ".env.ci",
    ".env.docker",
    ".env.live",
    ".env.preprod",
    ".env.uat",
    ".env.dist",
    ".env.swp",
    ".env~",
    ".env1",
    ".env2",
    ".env_copy",
    ".env.txt",
    ".env.json",
    ".env.yaml",
    ".env.yml",
]
SENSITIVE_SUFFIXES_TAIL = [
    "credentials.json",
    "key.json",
    "service-account.json",
    "service_account.json",
    "-sa.json",
    "/sa.json",
    "adminsdk.json",
    "/.git",
    ".svn",
    "/_environment",
]
# 项 5（额外）：仅非 WordPress/PHP 站点启用
EXTRA_PREFIXES = ["/wp-", "/wordpress"]
EXTRA_SUFFIXES = [".php", ".php.bak", ".php.old", ".php~", ".php.save"]

WAF_RULE_DESC = f"{MARK} block sensitive probe paths"
RATE_RULE_DESC = f"{MARK} rate limit admin,api,search,login,comment (30 req / 10s per IP)"

RATE_LIMIT_EXPRESSION = (
    "(starts_with(lower(http.request.uri.path), \"/admin\")"
    " or starts_with(lower(http.request.uri.path), \"/api/\")"
    " or starts_with(lower(http.request.uri.path), \"/search\")"
    " or starts_with(lower(http.request.uri.path), \"/login\")"
    " or starts_with(lower(http.request.uri.path), \"/comment\"))"
)
RATE_LIMIT_PARAMS = {
    "characteristics": ["cf.colo.id", "ip.src"],
    "period": 10,
    "requests_per_period": 30,
    "mitigation_timeout": 10,
}


def waf_expression(include_extra: bool) -> str:
    """生成 WAF 敏感路径表达式（include_extra=True 时与 heguluan.com 生产规则逐字一致）。"""
    prefixes = (EXTRA_PREFIXES if include_extra else []) + SENSITIVE_PREFIXES
    suffixes = SENSITIVE_SUFFIXES_ENV + (EXTRA_SUFFIXES if include_extra else []) + SENSITIVE_SUFFIXES_TAIL
    conds = [f'starts_with(lower(http.request.uri.path), "{p}")' for p in prefixes]
    conds += [f'ends_with(lower(http.request.uri.path), "{s}")' for s in suffixes]
    return "(" + " or ".join(conds) + ")"


def waf_rule_spec(include_extra: bool) -> dict:
    return {
        "action": "block",
        "expression": waf_expression(include_extra),
        "description": WAF_RULE_DESC,
        "enabled": True,
    }


def rate_limit_rule_spec() -> dict:
    return {
        "action": "block",
        "expression": RATE_LIMIT_EXPRESSION,
        "description": RATE_RULE_DESC,
        "enabled": True,
        "ratelimit": dict(RATE_LIMIT_PARAMS),
    }


def parse_items(raw: str) -> list[str]:
    """把 '1,2,3,4' / 'all' / 'none' / '' 解析成项目编号列表；非法编号报错。"""
    raw = (raw or "").strip().lower()
    if raw in ("", "none", "0", "no"):
        return []
    if raw == "all":
        return list(ITEM_INFO)
    out: list[str] = []
    for part in raw.replace(" ", ",").replace(";", ",").split(","):
        p = part.strip().strip("[]")
        if not p:
            continue
        if p not in ITEM_INFO:
            raise ValueError(f"未知加固项: {p}（可选 1-6、all、none）")
        if p not in out:
            out.append(p)
    return out


def items_text() -> str:
    lines = ["cf-guard Cloudflare 防护加固项（--items 用编号，如 1,2,3,4）："]
    for k, (title, desc) in ITEM_INFO.items():
        lines.append(f"  {k}  {title}\n      {desc}")
    lines.append(f"推荐: {RECOMMENDED}（不含 5、6；5 仅非 WordPress/PHP 站，6 按需）")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Cloudflare API 上下文
# ---------------------------------------------------------------------------

def _err_text(data) -> str:
    errs = (data or {}).get("errors") or []
    parts = []
    for e in errs:
        if isinstance(e, dict):
            parts.append(f"{e.get('code')}: {e.get('message')}")
        else:
            parts.append(str(e))
    return "; ".join(parts) or "未知错误"


def _norm(expr) -> str:
    """表达式按去空白比较，避免 Cloudflare 规范化空格后每次都被判定为「不同」而重复 PATCH。"""
    return "".join(str(expr or "").split())


class Cf:
    def __init__(self, auth: dict, zone_id: str, dry_run: bool):
        self.auth = auth
        self.zone_id = zone_id
        self.dry_run = dry_run

    def req(self, method: str, path: str, payload=None):
        # 写请求不自动重试（retries=0）：规则「先查后写」，重试可能造成重复创建
        return cf.cf_request(self.auth, method, path, payload, retries=0)

    def get_setting(self, name: str):
        code, data = self.req("GET", f"/zones/{self.zone_id}/settings/{name}")
        if code == 200 and data.get("success"):
            return (data.get("result") or {}).get("value"), None
        return None, f"HTTP {code}: {_err_text(data)}"

    def patch_setting(self, name: str, value):
        if self.dry_run:
            return True, None
        code, data = self.req("PATCH", f"/zones/{self.zone_id}/settings/{name}", {"value": value})
        if code == 200 and data.get("success"):
            return True, None
        return False, f"HTTP {code}: {_err_text(data)}"

    def entrypoint(self, phase: str):
        code, data = self.req("GET", f"/zones/{self.zone_id}/rulesets/phases/{phase}/entrypoint")
        if code == 200 and data.get("success"):
            return (data.get("result") or {}), None
        if code == 404:
            return None, None
        return None, f"HTTP {code}: {_err_text(data)}"


# ---------------------------------------------------------------------------
# 各加固项实现；每项返回 (details: list[str], changed: int, failed: int)
# ---------------------------------------------------------------------------

def _baseline_item(c: Cf):
    details: list[str] = []
    changed = failed = 0
    for name, desired in HTTPS_BASELINE:
        cur, err = c.get_setting(name)
        if err:
            details.append(f"FAIL {name}: {err}")
            failed += 1
            continue
        cur_s = str(cur).strip().lower()
        if name == "tls_1_3" and cur_s in TLS_1_3_OK:
            details.append(f"OK   tls_1_3 已是 {cur}（不动）")
            continue
        if cur_s == desired:
            details.append(f"OK   {name} 已是 {cur}")
            continue
        if c.dry_run:
            details.append(f"WOULD PATCH {name}: {cur!r} -> {desired!r}")
            changed += 1
            continue
        ok, err = c.patch_setting(name, desired)
        if ok:
            details.append(f"CHG  {name}: {cur!r} -> {desired!r}")
            changed += 1
        else:
            details.append(f"FAIL {name}: {err}")
            failed += 1
    return details, changed, failed


def _hsts_item(c: Cf):
    details: list[str] = []
    cur, err = c.get_setting("security_header")
    if err:
        return [f"FAIL security_header: {err}"], 0, 1
    cur = cur if isinstance(cur, dict) else {}
    sts = cur.get("strict_transport_security") if isinstance(cur.get("strict_transport_security"), dict) else {}
    changed = failed = 0
    if not sts.get("enabled"):
        target = dict(HSTS_DEFAULT)
    else:
        # 已启用：不降级更长的 max-age；保留现有 preload / include_subdomains；只补齐 nosniff
        try:
            age = int(sts.get("max_age") or 0)
        except (TypeError, ValueError):
            age = 0
        target = {
            "enabled": True,
            "max_age": max(age, HSTS_MAX_AGE),
            "include_subdomains": bool(sts.get("include_subdomains", True)),
            "preload": bool(sts.get("preload", False)),
            "nosniff": True,
        }
    if sts == target:
        details.append("OK   security_header 已是目标值")
        return details, changed, failed
    if c.dry_run:
        details.append(f"WOULD PATCH security_header: {json.dumps(sts, ensure_ascii=False)} -> {json.dumps(target, ensure_ascii=False)}")
        return details, 1, failed
    ok, err = c.patch_setting("security_header", {"strict_transport_security": target})
    if ok:
        details.append(f"CHG  security_header: {json.dumps(sts, ensure_ascii=False)} -> {json.dumps(target, ensure_ascii=False)}")
        changed += 1
    else:
        details.append(f"FAIL security_header: {err}")
        failed += 1
    return details, changed, failed


def _find_ours(rules: list) -> list:
    return [r for r in rules if str(r.get("description") or "").startswith(MARK)]


def _same_rule(cur: dict, spec: dict) -> bool:
    if _norm(cur.get("expression")) != _norm(spec.get("expression")):
        return False
    if str(cur.get("action") or "") != str(spec.get("action") or ""):
        return False
    if bool(cur.get("enabled", True)) != bool(spec.get("enabled", True)):
        return False
    want_rl = spec.get("ratelimit")
    if want_rl:
        cur_rl = cur.get("ratelimit") or {}
        if not isinstance(cur_rl, dict):
            return False
        for k, v in want_rl.items():
            if k == "characteristics":
                if sorted(cur_rl.get(k) or []) != sorted(v):
                    return False
            elif cur_rl.get(k) != v:
                return False
    return True


def ensure_rule(c: Cf, phase: str, spec: dict, label: str):
    """确保本 zone 的 phase entrypoint 里有一条我们的规则（描述以 [cf-guard] 开头）。

    返回 (details, changed, failed)。规则已存在且一致 → 不动（幂等）；
    存在但不一致 → PATCH 该规则；不存在 → 在现有 ruleset 内 POST 新规则（不覆盖别人的规则），
    没有 ruleset 时新建。免费套餐额度满时 POST 会失败，错误原样呈现给用户。
    """
    details: list[str] = []
    ep, err = c.entrypoint(phase)
    if err:
        return [f"FAIL {label}: 读取 {phase} 规则集失败：{err}"], 0, 1
    if ep is None:
        # 该 phase 还没有 ruleset → 新建
        body = {"name": "cf-guard", "kind": "zone", "phase": phase, "rules": [spec]}
        if c.dry_run:
            return [f"WOULD CREATE {phase} ruleset + rule「{spec['description']}」"], 1, 0
        code, data = c.req("POST", f"/zones/{c.zone_id}/rulesets", body)
        if code in (200, 201) and data.get("success"):
            return [f"CHG  新建 {phase} 规则集与规则「{spec['description']}」"], 1, 0
        return [f"FAIL {label}: 创建 {phase} 规则集失败 HTTP {code}: {_err_text(data)}"], 0, 1

    rs_id = ep.get("id")
    rules = ep.get("rules") or []
    ours = _find_ours(rules)
    if ours:
        cur = ours[0]
        rid = cur.get("id")
        if _same_rule(cur, spec):
            details.append(f"OK   {label} 规则「{spec['description']}」已是目标值")
            return details, 0, 0
        if c.dry_run:
            details.append(f"WOULD PATCH {phase} 规则「{spec['description']}」(id {rid}) 到目标表达式/动作")
            return details, 1, 0
        code, data = c.req("PATCH", f"/zones/{c.zone_id}/rulesets/{rs_id}/rules/{rid}", spec)
        if code == 200 and data.get("success"):
            details.append(f"CHG  更新 {phase} 规则「{spec['description']}」(id {rid})")
            return details, 1, 0
        details.append(f"FAIL {label}: 更新 {phase} 规则失败 HTTP {code}: {_err_text(data)}")
        return details, 0, 1

    # 没有我们的规则：新增（保留别人的规则）
    if c.dry_run:
        details.append(f"WOULD ADD {phase} 规则「{spec['description']}」（现有 {len(rules)} 条规则保持不动）")
        return details, 1, 0
    code, data = c.req("POST", f"/zones/{c.zone_id}/rulesets/{rs_id}/rules", spec)
    if code == 200 and data.get("success"):
        details.append(f"CHG  新增 {phase} 规则「{spec['description']}」（现有 {len(rules)} 条规则保持不动）")
        return details, 1, 0
    hint = ""
    if phase in ("http_request_firewall_custom", "http_ratelimit"):
        hint = "（该 phase 已有其它规则；Free 套餐自定义 WAF 规则 / 速率限制各只有 1 条额度，请先在 Cloudflare 控制台合并或删除现有规则后重跑）"
    details.append(f"FAIL {label}: 新增 {phase} 规则失败 HTTP {code}: {_err_text(data)}{hint}")
    return details, 0, 1


def _bot_fight_item(c: Cf, enable: bool = True):
    """检查/设置 Bot Fight Mode + JavaScript Detections（enable=False 为关闭）。"""
    code, data = c.req("GET", f"/zones/{c.zone_id}/bot_management")
    if code != 200 or not data.get("success"):
        return ([f"FAIL bot_management: HTTP {code}: {_err_text(data)}"], 0, 1)
    res = data.get("result") or {}
    fm, js = bool(res.get("fight_mode")), bool(res.get("enable_js"))
    if enable:
        if fm and js:
            return (["OK   Bot Fight Mode 与 JavaScript Detections 已开启"], 0, 0)
        if c.dry_run:
            return ([f"WOULD PUT bot_management: fight_mode={fm} -> True, enable_js={js} -> True"], 1, 0)
        code, data = c.req("PUT", f"/zones/{c.zone_id}/bot_management", {"fight_mode": True, "enable_js": True})
        if code == 200 and data.get("success"):
            return ([f"CHG  Bot Fight Mode 开启（原 fight_mode={fm}, enable_js={js}）"], 1, 0)
        return ([f"FAIL bot_management: HTTP {code}: {_err_text(data)}"], 0, 1)
    # enable=False：关闭（两个字段一起关；Cloudflare 要求 fight_mode 开启时 enable_js 必须为 true）
    if not fm and not js:
        return (["OK   Bot Fight Mode 已是关闭状态（无需改动）"], 0, 0)
    if c.dry_run:
        return ([f"WOULD PUT bot_management: fight_mode={fm} -> False, enable_js={js} -> False"], 1, 0)
    code, data = c.req("PUT", f"/zones/{c.zone_id}/bot_management", {"fight_mode": False, "enable_js": False})
    if code == 200 and data.get("success"):
        return ([f"CHG  Bot Fight Mode 关闭（原 fight_mode={fm}, enable_js={js}）"], 1, 0)
    return ([f"FAIL bot_management: HTTP {code}: {_err_text(data)}"], 0, 1)


def _remove_ours(c: Cf, phase: str, label: str):
    """删除该 phase 里本脚本加的 [cf-guard] 规则（不动其它规则）。"""
    details: list[str] = []
    ep, err = c.entrypoint(phase)
    if err:
        return [f"FAIL {label}: 读取 {phase} 规则集失败：{err}"], 0, 1
    if ep is None:
        return [f"OK   {label}: 没有 {phase} 规则集，无需删除"], 0, 0
    ours = _find_ours(ep.get("rules") or [])
    if not ours:
        return [f"OK   {label}: 未发现 [cf-guard] 规则，无需删除"], 0, 0
    changed = failed = 0
    rs_id = ep.get("id")
    for r in ours:
        rid = r.get("id")
        if c.dry_run:
            details.append(f"WOULD DELETE {phase} 规则「{r.get('description')}」(id {rid})")
            changed += 1
            continue
        code, data = c.req("DELETE", f"/zones/{c.zone_id}/rulesets/{rs_id}/rules/{rid}")
        if code == 200 and data.get("success"):
            details.append(f"CHG  已删除 {phase} 规则「{r.get('description')}」(id {rid})")
            changed += 1
        else:
            details.append(f"FAIL {label}: 删除 {phase} 规则失败 HTTP {code}: {_err_text(data)}")
            failed += 1
    return details, changed, failed


# ---------------------------------------------------------------------------
# 总入口
# ---------------------------------------------------------------------------

def run_hardening(auth: dict, zone_id: str, items: list[str], dry_run: bool = False) -> dict:
    """应用（或预览）选定的加固项，返回结构化结果（不打印、不写状态文件）。"""
    c = Cf(auth, zone_id, dry_run)
    results: dict[str, dict] = {}
    total_changed = total_failed = 0

    def record(key: str, title: str, triple):
        nonlocal total_changed, total_failed
        details, changed, failed = triple
        results[key] = {"title": title, "details": details, "changed": changed, "failed": failed}
        total_changed += changed
        total_failed += failed

    if "1" in items:
        record("1", ITEM_INFO["1"][0], _baseline_item(c))
    if "2" in items:
        record("2", ITEM_INFO["2"][0], _hsts_item(c))
    if "3" in items or "5" in items:
        include_extra = "5" in items
        key = "3" if "3" in items else "5"
        title = ITEM_INFO[key][0] + ("（含 WordPress/PHP 特征）" if include_extra else "")
        record(key, title, ensure_rule(c, "http_request_firewall_custom", waf_rule_spec(include_extra), "WAF 敏感路径"))
    if "4" in items:
        record("4", ITEM_INFO["4"][0], ensure_rule(c, "http_ratelimit", rate_limit_rule_spec(), "速率限制"))
    if "6" in items:
        record("6", ITEM_INFO["6"][0], _bot_fight_item(c))

    return {"zone_id": zone_id, "dry_run": dry_run, "items": items, "results": results,
            "changed": total_changed, "failed": total_failed}


def run_remove(auth: dict, zone_id: str, dry_run: bool = False) -> dict:
    """删除本脚本加的 [cf-guard] 规则（不改 zone settings）。"""
    c = Cf(auth, zone_id, dry_run)
    results: dict[str, dict] = {}
    total_changed = total_failed = 0
    for phase, label in (("http_request_firewall_custom", "WAF 敏感路径"), ("http_ratelimit", "速率限制")):
        details, changed, failed = _remove_ours(c, phase, label)
        results[phase] = {"title": f"删除 {label}", "details": details, "changed": changed, "failed": failed}
        total_changed += changed
        total_failed += failed
    return {"zone_id": zone_id, "dry_run": dry_run, "results": results,
            "changed": total_changed, "failed": total_failed, "removed": True}


def run_bot_fight(auth: dict, zone_id: str, enable: bool, dry_run: bool = False) -> dict:
    """单独开启或关闭 Bot Fight Mode（enable=False 时用于撤销第 6 项；幂等）。"""
    c = Cf(auth, zone_id, dry_run)
    details, changed, failed = _bot_fight_item(c, enable=enable)
    title = "Bot Fight Mode " + ("开启" if enable else "关闭")
    return {
        "zone_id": zone_id,
        "dry_run": dry_run,
        "items": ["6"] if enable else [],
        "bot_fight_mode": enable,
        "results": {"6": {"title": title, "details": details, "changed": changed, "failed": failed}},
        "changed": changed,
        "failed": failed,
    }


# ---------------------------------------------------------------------------
# 只读状态检查（Web 面板显示每个加固项是否已满足）
# ---------------------------------------------------------------------------

def _status_of(checks: list) -> dict:
    missing = [name for name, ok in checks if not ok]
    if not missing:
        return {"status": "applied", "detail": "全部已满足"}
    if len(missing) == len(checks):
        return {"status": "missing", "detail": "未满足：" + "、".join(missing)}
    return {"status": "partial", "detail": "未满足：" + "、".join(missing)}


def inspect_zone(auth: dict, zone_id: str) -> dict:
    """只读检查 6 个加固项在 Cloudflare 上的当前状态（供 Web 面板显示）。

    返回 {item_id: {"status": "applied"|"partial"|"missing"|"unknown", "detail": "..."}}；
    各分组独立捕获异常，某项读不到只标 unknown，不影响其它项。并发发起只读请求。
    """
    from concurrent.futures import ThreadPoolExecutor

    c = Cf(auth, zone_id, dry_run=True)

    def _one_baseline():
        checks = []
        for name, desired in HTTPS_BASELINE:
            cur, err = c.get_setting(name)
            if err:
                checks.append((name, False))
                continue
            cur_s = str(cur).strip().lower()
            if name == "tls_1_3":
                ok = cur_s in TLS_1_3_OK
            elif name == "min_tls_version":
                ok = cur_s >= "1.2"
            else:
                ok = cur_s == desired
            checks.append((name, ok))
        return _status_of(checks)

    def _one_hsts():
        cur, err = c.get_setting("security_header")
        if err:
            return {"status": "unknown", "detail": "读取 security_header 失败"}
        sts = ((cur or {}).get("strict_transport_security") if isinstance(cur, dict) else None) or {}
        if not isinstance(sts, dict) or not sts.get("enabled"):
            return {"status": "missing", "detail": "HSTS 未启用"}
        try:
            age = int(sts.get("max_age") or 0)
        except (TypeError, ValueError):
            age = 0
        return _status_of([
            (f"max_age({age})>=31536000", age >= HSTS_MAX_AGE),
            ("includeSubDomains", bool(sts.get("include_subdomains"))),
            ("nosniff", bool(sts.get("nosniff"))),
        ])

    def _waf():
        ep, err = c.entrypoint("http_request_firewall_custom")
        if err:
            return {"3": {"status": "unknown", "detail": "读取 WAF 规则失败"},
                    "5": {"status": "unknown", "detail": ""}}
        rules = (ep or {}).get("rules") or []
        ours = _find_ours(rules)
        if not ours:
            return {"3": {"status": "missing", "detail": f"未发现 [cf-guard] 规则（现有其它规则 {len(rules)} 条）"},
                    "5": {"status": "missing", "detail": ""}}
        expr = str(ours[0].get("expression") or "")
        has_extra = '"/wp-"' in expr and '".php"' in expr
        return {
            "3": {"status": "applied", "detail": f"[cf-guard] 规则已存在（表达式 {len(expr)} 字符）"},
            "5": {"status": "applied" if has_extra else "missing",
                  "detail": "已包含 WordPress/PHP 特征拦截" if has_extra else "当前规则未包含 WordPress/PHP 特征"},
        }

    def _rate():
        ep, err = c.entrypoint("http_ratelimit")
        if err:
            return {"status": "unknown", "detail": "读取速率限制规则失败"}
        rules = (ep or {}).get("rules") or []
        if _find_ours(rules):
            return {"status": "applied", "detail": "[cf-guard] 速率限制规则已存在"}
        return {"status": "missing", "detail": f"未发现 [cf-guard] 速率限制规则（现有其它规则 {len(rules)} 条）"}

    def _bot():
        code, data = c.req("GET", f"/zones/{zone_id}/bot_management")
        if code != 200 or not data.get("success"):
            return {"status": "unknown", "detail": "读取 bot_management 失败"}
        res = data.get("result") or {}
        fm, js = bool(res.get("fight_mode")), bool(res.get("enable_js"))
        if fm and js:
            return {"status": "applied", "detail": "Bot Fight Mode + JavaScript Detections 已开启"}
        return {"status": "missing", "detail": f"fight_mode={fm}, enable_js={js}"}

    with ThreadPoolExecutor(max_workers=5) as ex:
        futs = {"1": ex.submit(_one_baseline), "2": ex.submit(_one_hsts), "waf": ex.submit(_waf),
                "4": ex.submit(_rate), "6": ex.submit(_bot)}

    out: dict[str, dict] = {}
    for key in ("1", "2", "4", "6"):
        try:
            out[key] = futs[key].result()
        except Exception as exc:  # noqa: BLE001
            out[key] = {"status": "unknown", "detail": f"检查失败：{exc}"}
    try:
        w = futs["waf"].result()
        out["3"] = w["3"]
        out["5"] = w["5"]
    except Exception as exc:  # noqa: BLE001
        out["3"] = {"status": "unknown", "detail": f"检查失败：{exc}"}
        out["5"] = {"status": "unknown", "detail": ""}
    return {k: out[k] for k in ITEM_INFO if k in out}


def print_result(res: dict) -> None:
    if res.get("dry_run"):
        mode = "dry-run 预览（不写入 Cloudflare）"
    elif res.get("removed"):
        mode = "撤销（--remove，只删 [cf-guard] 规则）"
    else:
        mode = "应用"
    print(f"== cf-guard Cloudflare 防护加固 · {mode} · zone {res.get('zone_id')} ==")
    for key, r in res.get("results", {}).items():
        print(f"[{key}] {r.get('title')}")
        for line in r.get("details", []):
            print(f"    {line}")
    if res.get("removed"):
        print(f"汇总: 删除 {res.get('changed', 0)} 条规则 · 失败 {res.get('failed', 0)} 项")
    else:
        print(f"汇总: 变更 {res.get('changed', 0)} 处 · 失败 {res.get('failed', 0)} 项"
              + ("（dry-run 未写入）" if res.get("dry_run") else ""))


def write_state(state_path: Path, res: dict, items=None) -> None:
    """记录上次选择（不写任何凭据）。下次安装默认沿用。`items` 不为 None 时覆盖 res 自带的 items。"""
    try:
        state = {
            "items": (list(items) if items is not None else (res.get("items") or [])),
            "zone_id": res.get("zone_id"),
            "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "changed": res.get("changed", 0),
            "failed": res.get("failed", 0),
        }
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        try:
            state_path.chmod(0o600)
        except OSError:
            pass
    except OSError as exc:
        print(f"警告: 写入状态文件失败 {state_path}: {exc}", file=sys.stderr)


def merge_state_items(state_path: Path, zone_id: str, res: dict, add=(), remove=()) -> None:
    """在保留既有选择的前提下，增/减状态文件 items（用于获取 --bot-fight on/off 的开关）。"""
    prev: dict = {}
    try:
        loaded = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            prev = loaded
    except Exception:  # noqa: BLE001
        prev = {}
    items = [str(x) for x in (prev.get("items") or [])]
    items = [x for x in items if x not in remove]
    for x in add:
        if x not in items:
            items.append(x)
    write_state(state_path, {"zone_id": prev.get("zone_id") or zone_id, **res}, items=items)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="cf-guard 可选 Cloudflare 防护加固（幂等）")
    ap.add_argument("--config", default="/etc/cf-guard/config.toml", help="cf-guard 配置文件（读取 zone_id / credentials_file）")
    ap.add_argument("--zone-id", default="", help="覆盖 config 里的 zone id（测试用）")
    ap.add_argument("--credentials-file", default="", help="覆盖 config 里的凭据文件路径")
    ap.add_argument("--items", default="", help="加固项编号（逗号分隔，如 1,2,3,4；all；none）")
    ap.add_argument("--dry-run", action="store_true", help="只预览，不写入 Cloudflare")
    ap.add_argument("--remove", action="store_true", help="删除本脚本添加的 [cf-guard] 规则（不动 zone settings）")
    ap.add_argument("--bot-fight", choices=("on", "off"), default="", help="单独开启/关闭 Bot Fight Mode（on=第 6 项，off=撤销第 6 项）")
    ap.add_argument("--list", action="store_true", help="列出加固项与说明")
    ap.add_argument("--json", action="store_true", help="输出 JSON 结果（便于脚本消费）")
    ap.add_argument("--state-file", default="", help="记录上次选择的 JSON 文件（默认 配置目录/hardening.json）")
    args = ap.parse_args(argv)

    if args.list:
        print(items_text())
        return 0

    cfg = None
    cfg_path = Path(args.config)
    if cfg_path.is_file():
        try:
            cfg = cf.load_config(cfg_path)
        except Exception as exc:  # noqa: BLE001
            print(f"读取配置失败 {cfg_path}: {exc}", file=sys.stderr)
            return 2

    zone_id = args.zone_id or (cfg or {}).get("zone_id") or ""
    cred_file = args.credentials_file or (cfg or {}).get("credentials_file") or ""
    if not zone_id or not cred_file:
        print("缺少 zone_id / credentials_file（用 --config 指定 cf-guard 配置，或 --zone-id 与 --credentials-file）", file=sys.stderr)
        return 2

    try:
        items = parse_items(args.items)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    if not args.remove and not args.bot_fight and not items:
        print("未选择任何加固项（--items 1,2,3,4 或 all；--bot-fight on|off；--list 查看说明）。跳过。")
        return 0

    try:
        auth = cf.load_auth(Path(cred_file))
    except Exception as exc:  # noqa: BLE001
        print(f"读取凭据失败: {exc}", file=sys.stderr)
        return 2

    state_path = Path(args.state_file) if args.state_file else (cfg_path.parent / "hardening.json")

    if args.bot_fight:
        res = run_bot_fight(auth, zone_id, enable=(args.bot_fight == "on"), dry_run=args.dry_run)
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            print_result(res)
        if not args.dry_run:
            if args.bot_fight == "on":
                merge_state_items(state_path, zone_id, res, add=("6",))
            else:
                merge_state_items(state_path, zone_id, res, remove=("6",))
        return 1 if res.get("failed") else 0

    res = run_remove(auth, zone_id, args.dry_run) if args.remove else run_hardening(auth, zone_id, items, args.dry_run)

    if args.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        print_result(res)

    if not args.dry_run and not args.remove:
        write_state(state_path, res)

    return 1 if res.get("failed") else 0


if __name__ == "__main__":
    sys.exit(main())
