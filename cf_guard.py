#!/usr/bin/env python3
"""Cloudflare Under Attack Mode guard (cf-guard).

Uses Cloudflare GraphQL httpRequestsAdaptiveGroups + zone settings API.
Auto-toggles security_level between 'under_attack' and the previous level.
When auto_bot_fight_mode is enabled, also turns on Bot Fight Mode together with
JavaScript Detections (required on Free zones) and restores both previous values.

Safety properties:
- dry_run=true by default: computes and logs decisions, never PATCHes.
- Never touches UAM if it wasn't started by this guard (manual override).
- Restores the previous security level after min hold + consecutive normal checks.
- Single-instance flock; atomic state/config writes; no third-party deps.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import fcntl
import json
import os
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

API_BASE = "https://api.cloudflare.com/client/v4"
__version__ = "1.1.0"
DEFAULT_CONFIG = Path("/etc/cf-guard/config.toml")
ALLOWED_MODES = {"off", "essentially_off", "low", "medium", "high", "under_attack"}

GRAPHQL_QUERY = """
query($z: String!, $ra: Time!, $rb: Time!, $ba: Time!, $bb: Time!) {
  viewer {
    zones(filter: {zoneTag: $z}) {
      recent: httpRequestsAdaptiveGroups(limit: 100, filter: {datetime_geq: $ra, datetime_lt: $rb}) {
        count
        avg { sampleInterval }
        dimensions { cacheStatus edgeResponseStatus }
      }
      baseline: httpRequestsAdaptiveGroups(limit: 100, filter: {datetime_geq: $ba, datetime_lt: $bb}) {
        count
        avg { sampleInterval }
        dimensions { cacheStatus edgeResponseStatus }
      }
    }
  }
}
"""


class GuardError(RuntimeError):
    pass


def log(level: str, event: str, **fields) -> None:
    rec = {
        "ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "level": level,
        "event": event,
    }
    rec.update(fields)
    print(json.dumps(rec, ensure_ascii=False, separators=(",", ":")), flush=True)


def _get_float(table: dict, key: str, default: float) -> float:
    val = table.get(key, default)
    try:
        f = float(val)
    except (TypeError, ValueError):
        raise GuardError(f"配置项 {key} 必须是数字")
    if f <= 0:
        raise GuardError(f"配置项 {key} 必须大于 0")
    return f


def _get_int(table: dict, key: str, default: int) -> int:
    val = table.get(key, default)
    if isinstance(val, bool) or not isinstance(val, int):
        try:
            val = int(val)
        except (TypeError, ValueError):
            raise GuardError(f"配置项 {key} 必须是整数")
    return val


def load_config(path: Path) -> dict:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise GuardError(f"无法读取配置 {path}: {exc}") from exc
    try:
        cfg = tomllib.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise GuardError(f"TOML 解析失败 {path}: {exc}") from exc

    cf = cfg.get("cloudflare") or {}
    g = cfg.get("guard") or {}
    zone = str(cf.get("zone_id", "")).strip()
    if len(zone) != 32 or any(c not in "0123456789abcdef" for c in zone.lower()):
        raise GuardError("cloudflare.zone_id 缺失或格式不对")
    cred_path = Path(str(cf.get("credentials_file", "/etc/cf-guard/cloudflare.ini")))

    out = {
        "zone_id": zone,
        "credentials_file": cred_path,
        "dry_run": bool(g.get("dry_run", True)),
        "auto_bot_fight_mode": bool(g.get("auto_bot_fight_mode", True)),
        "window_minutes": _get_int(g, "window_minutes", 5),
        "baseline_minutes": _get_int(g, "baseline_minutes", 60),
        "min_origin_requests": _get_float(g, "min_origin_requests", 120),
        "origin_multiplier": _get_float(g, "origin_multiplier", 5.0),
        "min_error_requests": _get_float(g, "min_error_requests", 10),
        "error_ratio": _get_float(g, "error_ratio", 0.2),
        "sustain_checks": _get_int(g, "sustain_checks", 3),
        "normal_checks": _get_int(g, "normal_checks", 5),
        "min_uam_minutes": _get_int(g, "min_uam_minutes", 10),
        "manual_override_cooldown_minutes": _get_int(g, "manual_override_cooldown_minutes", 120),
        "state_dir": Path(str(g.get("state_dir", "/var/lib/cf-guard"))),
    }
    if out["window_minutes"] < 1 or out["window_minutes"] > 60:
        raise GuardError("window_minutes 需在 1..60")
    if out["baseline_minutes"] < out["window_minutes"]:
        raise GuardError("baseline_minutes 必须 >= window_minutes")
    if not (0 < out["error_ratio"] <= 1):
        raise GuardError("error_ratio 需在 (0,1]")
    for k in ("sustain_checks", "normal_checks", "min_uam_minutes", "manual_override_cooldown_minutes"):
        if out[k] < 1:
            raise GuardError(f"{k} 必须 >= 1")
    if not 1 <= out["min_error_requests"]:
        raise GuardError("min_error_requests 必须 >= 1")

    # Warn once per run if secrets/config are group/world readable.
    for label, p in (("config", path), ("credentials", cred_path)):
        try:
            mode = p.stat().st_mode & 0o777
            if mode & 0o077:
                log("warning", "loose_permissions", file=str(p), mode=oct(mode), expected="600/700")
        except OSError:
            pass
    return out


def load_auth(cred_path: Path) -> dict:
    env_token = os.environ.get("CF_API_TOKEN") or os.environ.get("CLOUDFLARE_API_TOKEN")
    if env_token:
        return {"kind": "token-env", "headers": {"Authorization": f"Bearer {env_token}"}}
    try:
        text = cred_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GuardError(f"无法读取凭据文件 {cred_path}: {exc}") from exc
    data: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")) or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k.strip()] = v.strip().strip('"').strip("'")
    token = data.get("api_token") or data.get("cf_api_token") or data.get("dns_cloudflare_api_token")
    if token:
        return {"kind": "token-file", "headers": {"Authorization": f"Bearer {token}"}}
    email = data.get("dns_cloudflare_email") or data.get("email") or data.get("cf_email")
    key = data.get("dns_cloudflare_api_key") or data.get("api_key") or data.get("cf_api_key")
    if email and key:
        return {"kind": "global-key", "headers": {"X-Auth-Email": email, "X-Auth-Key": key}}
    raise GuardError(f"凭据文件 {cred_path} 没有可用的 api_token 或 email+api_key")


def cf_request(auth: dict, method: str, path: str, payload=None, timeout: int = 25, retries: int = 1):
    headers = {"Content-Type": "application/json", "User-Agent": "cf-guard/1.0"}
    headers.update(auth["headers"])
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(API_BASE + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", "replace") or "{}"
                return resp.status, json.loads(body)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read().decode("utf-8", "replace") or "{}"
                parsed = json.loads(body)
            except Exception:
                parsed = {"success": False, "errors": [{"message": f"HTTP {exc.code}"}]}
            if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            return exc.code, parsed
        except Exception as exc:  # network errors
            last_exc = exc
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise GuardError(f"请求失败 {method} {path}: {exc}") from exc
    raise GuardError(f"请求失败 {method} {path}: {last_exc}")


def get_security_level(auth: dict, zone_id: str) -> str:
    code, payload = cf_request(auth, "GET", f"/zones/{zone_id}/settings/security_level")
    if code != 200 or not payload.get("success"):
        raise GuardError(f"读取 security_level 失败 HTTP {code}: {payload.get('errors')}")
    value = str((payload.get("result") or {}).get("value", ""))
    if value not in ALLOWED_MODES:
        raise GuardError(f"未知 security_level: {value!r}")
    return value


def set_security_level(auth: dict, zone_id: str, value: str) -> None:
    if value not in ALLOWED_MODES:
        raise GuardError(f"拒绝设置未知 security_level: {value!r}")
    code, payload = cf_request(auth, "PATCH", f"/zones/{zone_id}/settings/security_level", {"value": value})
    if code != 200 or not payload.get("success"):
        raise GuardError(f"设置 security_level={value} 失败 HTTP {code}: {payload.get('errors')}")


def get_bot_management(auth: dict, zone_id: str):
    try:
        code, payload = cf_request(auth, "GET", f"/zones/{zone_id}/bot_management")
    except GuardError:
        return None
    if code != 200 or not payload.get("success"):
        return None
    result = payload.get("result")
    return result if isinstance(result, dict) else None


def get_bot_fight_mode(auth: dict, zone_id: str):
    bm = get_bot_management(auth, zone_id)
    return None if bm is None else bool(bm.get("fight_mode"))


def get_bot_state(auth: dict, zone_id: str):
    bm = get_bot_management(auth, zone_id)
    if bm is None:
        return None, None
    return bool(bm.get("fight_mode")), bool(bm.get("enable_js"))


def set_bot_state(auth: dict, zone_id: str, fight_mode: bool, enable_js: bool) -> dict:
    """Toggle Bot Fight Mode with the minimal Free-plan payload.

    Free zones only need {fight_mode, enable_js}; sending the full GET payload is
    rejected (10400). fight_mode cannot be enabled while enable_js is false, so
    callers must pass both. Other bot settings are left untouched by the API.
    """
    body = {"fight_mode": bool(fight_mode), "enable_js": bool(enable_js)}
    code, payload = cf_request(auth, "PUT", f"/zones/{zone_id}/bot_management", body)
    if code != 200 or not payload.get("success"):
        raise GuardError(f"更新 Bot Fight Mode 失败 HTTP {code}: {payload.get('errors')}")
    result = payload.get("result") or {}
    if "fight_mode" in result and bool(result.get("fight_mode")) != bool(fight_mode):
        raise GuardError("Bot Fight Mode 更新后 fight_mode 回读不一致")
    if "enable_js" in result and bool(result.get("enable_js")) != bool(enable_js):
        raise GuardError("Bot Fight Mode 更新后 enable_js 回读不一致")
    return result


def _sanitize_rows(rows: list) -> dict:
    total = origin = err5xx = err4xx = 0.0
    cache: dict[str, float] = {}
    status: dict[str, float] = {}
    intervals = set()
    for row in rows:
        avg = row.get("avg") or {}
        try:
            si = float(avg.get("sampleInterval") or 1)
        except (TypeError, ValueError):
            si = 1.0
        if si < 1:
            si = 1.0
        try:
            cnt = float(row.get("count") or 0)
        except (TypeError, ValueError):
            cnt = 0.0
        est = cnt * si
        intervals.add(si)
        total += est
        dims = row.get("dimensions") or {}
        cs = str(dims.get("cacheStatus") or "")
        st = str(dims.get("edgeResponseStatus") or "")
        if cs:
            cache[cs] = cache.get(cs, 0.0) + est
        if st:
            status[st] = status.get(st, 0.0) + est
        if cs not in ("hit", "stale"):
            origin += est
        if st.isdigit():
            num = int(st)
            if 500 <= num <= 599:
                err5xx += est
            elif 400 <= num <= 499:
                err4xx += est
    return {
        "rows": len(rows),
        "requests": round(total, 2),
        "origin_requests": round(origin, 2),
        "errors_5xx": round(err5xx, 2),
        "errors_4xx": round(err4xx, 2),
        "sample_intervals": sorted(intervals),
        "cache_status": {k: round(v, 2) for k, v in sorted(cache.items())},
        "status": {k: round(v, 2) for k, v in sorted(status.items())},
    }


def fetch_traffic(auth: dict, cfg: dict, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    w = cfg["window_minutes"]
    b = cfg["baseline_minutes"]
    recent_start = now - dt.timedelta(minutes=w)
    base_start = recent_start - dt.timedelta(minutes=b)

    def fmt(d: dt.datetime) -> str:
        return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    variables = {
        "z": cfg["zone_id"],
        "ra": fmt(recent_start),
        "rb": fmt(now),
        "ba": fmt(base_start),
        "bb": fmt(recent_start),
    }
    code, payload = cf_request(
        auth, "POST", "/graphql", {"query": GRAPHQL_QUERY, "variables": variables}, timeout=25
    )
    if code != 200 or payload.get("errors") or not payload.get("data"):
        raise GuardError(f"GraphQL 查询失败 HTTP {code}: {str(payload.get('errors'))[:400]}")
    zones = ((payload.get("data") or {}).get("viewer") or {}).get("zones") or []
    if not zones:
        raise GuardError("GraphQL 未返回 zone 数据")
    zone = zones[0]
    recent_raw = zone.get("recent") or []
    base_raw = zone.get("baseline") or []
    recent = _sanitize_rows(recent_raw)
    baseline = _sanitize_rows(base_raw)
    metrics = {
        "window_minutes": w,
        "baseline_minutes": b,
        "recent": recent,
        "baseline": baseline,
    }
    if len(recent_raw) >= 100 or len(base_raw) >= 100:
        metrics["warning"] = "adaptive groups hit limit=100; counts may be truncated"
    metrics.update(evaluate(metrics, cfg))
    return metrics


def evaluate(metrics: dict, cfg: dict) -> dict:
    recent = metrics["recent"]
    baseline = metrics["baseline"]
    w = cfg["window_minutes"]
    b = cfg["baseline_minutes"]
    origin_pm = recent["origin_requests"] / w
    base_origin_pm = baseline["origin_requests"] / b
    total = recent["requests"]
    err = recent["errors_5xx"]
    err_ratio = (err / total) if total > 0 else 0.0

    origin_spike = recent["origin_requests"] >= cfg["min_origin_requests"] and (
        base_origin_pm <= 0 or origin_pm >= base_origin_pm * cfg["origin_multiplier"]
    )
    error_spike = err >= cfg["min_error_requests"] and err_ratio >= cfg["error_ratio"]
    reasons = []
    if origin_spike:
        reasons.append(
            f"origin_requests {recent['origin_requests']} >= floor {cfg['min_origin_requests']} "
            f"and rate >= {cfg['origin_multiplier']}x baseline"
        )
    if error_spike:
        reasons.append(
            f"5xx {err} >= floor {cfg['min_error_requests']} and ratio {err_ratio:.2f} >= {cfg['error_ratio']}"
        )
    return {
        "triggered": bool(reasons),
        "reason": "; ".join(reasons) if reasons else "normal",
        "origin_per_min": round(origin_pm, 2),
        "baseline_origin_per_min": round(base_origin_pm, 2),
        "error_ratio": round(err_ratio, 3),
    }


def default_state() -> dict:
    return {
        "version": 2,
        "owned": False,
        "previous_level": None,
        "enabled_at": None,
        "trigger_streak": 0,
        "normal_streak": 0,
        "manual_override_until": 0,
        "bfm_owned": False,
        "bfm_previous": None,
        "bfm_previous_enable_js": None,
        "bfm_manual_override_until": 0,
        "last_decision": "",
        "last_observed_mode": None,
    }


def decide(state: dict, actual_mode: str, triggered: bool, now: float, cfg: dict):
    """Pure state machine. Returns (new_state, action_or_None)."""
    s = copy.deepcopy(default_state())
    s.update(copy.deepcopy(state or {}))
    dry = bool(cfg["dry_run"])

    # We thought we had enabled UAM, but someone changed it -> respect manual override.
    if s.get("owned") and actual_mode != "under_attack":
        s.update(
            owned=False,
            previous_level=None,
            enabled_at=None,
            trigger_streak=0,
            normal_streak=0,
            manual_override_until=now + cfg["manual_override_cooldown_minutes"] * 60,
            last_decision="manual_override_release",
            last_observed_mode=actual_mode,
        )
        return s, None

    # Someone else enabled UAM manually: never touch it, and stay out of the way for a while.
    if not s.get("owned") and actual_mode == "under_attack":
        s["trigger_streak"] = 0
        s["manual_override_until"] = max(
            int(s.get("manual_override_until") or 0),
            int(now + cfg["manual_override_cooldown_minutes"] * 60),
        )
        s["last_decision"] = "external_under_attack_untouched"
        s["last_observed_mode"] = actual_mode
        return s, None

    if s.get("owned"):
        if dry:
            s["last_decision"] = "owned_but_dry_run_no_action"
            s["last_observed_mode"] = actual_mode
            return s, None
        elapsed = now - float(s.get("enabled_at") or now)
        if triggered:
            s["normal_streak"] = 0
            s["last_decision"] = "stay_under_attack"
            s["last_observed_mode"] = actual_mode
            return s, None
        s["normal_streak"] = int(s.get("normal_streak") or 0) + 1
        if elapsed >= cfg["min_uam_minutes"] * 60 and s["normal_streak"] >= cfg["normal_checks"]:
            target = s.get("previous_level") or "medium"
            s["last_decision"] = "disable_requested"
            s["last_observed_mode"] = actual_mode
            return s, {"type": "disable", "target": target}
        s["last_decision"] = "waiting_for_recovery"
        s["last_observed_mode"] = actual_mode
        return s, None

    # Not owned, UAM not active.
    if now < float(s.get("manual_override_until") or 0):
        s["trigger_streak"] = 0
        s["last_decision"] = "manual_override_cooldown"
        s["last_observed_mode"] = actual_mode
        return s, None

    if triggered:
        s["trigger_streak"] = int(s.get("trigger_streak") or 0) + 1
        if s["trigger_streak"] >= cfg["sustain_checks"]:
            if dry:
                s["last_decision"] = "would_enable_under_attack_dry_run"
                s["last_observed_mode"] = actual_mode
                return s, {"type": "enable", "dry_run": True}
            s["last_decision"] = "enable_requested"
            s["last_observed_mode"] = actual_mode
            return s, {"type": "enable", "previous": actual_mode}
        s["last_decision"] = "trigger_pending"
        s["last_observed_mode"] = actual_mode
        return s, None

    s["trigger_streak"] = 0
    s["normal_streak"] = 0
    s["last_decision"] = "normal"
    s["last_observed_mode"] = actual_mode
    return s, None


def acquire_lock(state_dir: Path):
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    lock_path = state_dir / "lock"
    fh = open(lock_path, "a+")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fh.close()
        return None
    return fh


def load_state(state_dir: Path) -> dict:
    path = state_dir / "state.json"
    state = default_state()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            state.update(raw)
    except FileNotFoundError:
        pass
    except Exception as exc:
        log("warning", "state_corrupt", error=str(exc))
    return state


def save_state(state_dir: Path, state: dict) -> None:
    path = state_dir / "state.json"
    tmp = state_dir / "state.json.tmp"
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def do_check(cfg: dict, auth: dict, state_dir: Path) -> int:
    now = time.time()
    actual = get_security_level(auth, cfg["zone_id"])
    bm = get_bot_management(auth, cfg["zone_id"])
    bfm = None if bm is None else bool(bm.get("fight_mode"))
    bfm_js = None if bm is None else bool(bm.get("enable_js"))
    if auth["kind"] == "global-key":
        log("warning", "using_global_api_key", hint="建议换成 scoped API Token（Bearer），此脚本只需 Zone Settings:Edit + Bot Management:Edit + Analytics Read")

    try:
        metrics = fetch_traffic(auth, cfg)
    except GuardError as exc:
        st = load_state(state_dir)
        log("error", "metrics_failed", error=str(exc), actual_mode=actual, owned=bool(st.get("owned")), bfm_owned=bool(st.get("bfm_owned")))
        return 2

    state = load_state(state_dir)
    new_state, action = decide(state, actual, bool(metrics["triggered"]), now, cfg)

    # If the operator changed Bot Fight Mode / JS Detections while we owned it,
    # respect that and do not fight the human.
    if new_state.get("bfm_owned") and bm is not None and (bfm is not True or bfm_js is not True):
        log("warning", "bfm_manual_override", actual_fight_mode=bfm, actual_enable_js=bfm_js)
        new_state.update(
            bfm_owned=False,
            bfm_previous=None,
            bfm_previous_enable_js=None,
            bfm_manual_override_until=now + cfg["manual_override_cooldown_minutes"] * 60,
        )

    new_state["last_check"] = {
        "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "actual_mode": actual,
        "triggered": metrics["triggered"],
        "reason": metrics["reason"],
        "recent": metrics["recent"],
        "baseline": metrics["baseline"],
        "origin_per_min": metrics["origin_per_min"],
        "baseline_origin_per_min": metrics["baseline_origin_per_min"],
        "error_ratio": metrics["error_ratio"],
        "decision": new_state.get("last_decision"),
        "bot_fight_mode": bfm,
        "bot_enable_js": bfm_js,
        "dry_run": cfg["dry_run"],
        "auto_bot_fight_mode": cfg["auto_bot_fight_mode"],
    }

    performed = None
    bfm_action = None
    exit_code = 0

    def restore_owned_bfm() -> None:
        nonlocal bfm_action
        prev_fight = bool(new_state.get("bfm_previous") or False)
        prev_js_raw = new_state.get("bfm_previous_enable_js")
        prev_js = False if prev_js_raw is None else bool(prev_js_raw)
        set_bot_state(auth, cfg["zone_id"], prev_fight, prev_js)
        new_state.update(bfm_owned=False, bfm_previous=None, bfm_previous_enable_js=None)
        bfm_action = "restored"
        new_state["last_check"]["bot_fight_mode"] = prev_fight
        new_state["last_check"]["bot_enable_js"] = prev_js
        log("info", "bfm_restored", fight_mode=prev_fight, enable_js=prev_js)

    if action and action["type"] == "enable" and not action.get("dry_run"):
        set_security_level(auth, cfg["zone_id"], "under_attack")
        new_state.update(
            owned=True,
            previous_level=action.get("previous") or actual,
            enabled_at=now,
            trigger_streak=0,
            normal_streak=0,
            manual_override_until=0,
            last_decision="enabled_under_attack",
        )
        performed = "enable"
        new_state["last_check"]["actual_mode"] = "under_attack"
        new_state["last_check"]["decision"] = "enabled_under_attack"

        if cfg["auto_bot_fight_mode"]:
            if bm is None:
                log("warning", "bfm_unavailable", detail="无法读取 Bot Management 配置，本次未联动 Bot Fight Mode")
                bfm_action = "unavailable"
            elif bfm is True:
                log("info", "bfm_already_on")
            elif bfm is False:
                prev_js = bool(bfm_js) if bfm_js is not None else False
                try:
                    set_bot_state(auth, cfg["zone_id"], True, True)
                    new_state.update(
                        bfm_owned=True,
                        bfm_previous=False,
                        bfm_previous_enable_js=prev_js,
                        bfm_manual_override_until=0,
                    )
                    bfm_action = "enabled"
                    new_state["last_check"]["bot_fight_mode"] = True
                    new_state["last_check"]["bot_enable_js"] = True
                    log("info", "bfm_enabled", enable_js_was=prev_js)
                except GuardError as exc:
                    log("error", "bfm_enable_failed", error=str(exc))
                    bfm_action = "enable_failed"
                    exit_code = 2
    elif action and action["type"] == "disable":
        # Restore Bot Fight Mode first; only lift UAM after BFM restore succeeds.
        if new_state.get("bfm_owned"):
            try:
                restore_owned_bfm()
            except GuardError as exc:
                log("error", "bfm_restore_failed", error=str(exc))
                bfm_action = "restore_failed"
                save_state(state_dir, new_state)
                return 2
        try:
            set_security_level(auth, cfg["zone_id"], action["target"])
        except GuardError as exc:
            log("error", "uam_disable_failed", error=str(exc))
            save_state(state_dir, new_state)
            return 2
        new_state.update(
            owned=False,
            previous_level=None,
            enabled_at=None,
            normal_streak=0,
            trigger_streak=0,
            last_decision=f"disabled_to_{action['target']}",
        )
        performed = "disable"
        new_state["last_check"]["actual_mode"] = action["target"]
        new_state["last_check"]["decision"] = new_state["last_decision"]
    elif new_state.get("bfm_owned") and not new_state.get("owned"):
        # UAM was released by a manual override or was already restored; clean up BFM we own.
        try:
            restore_owned_bfm()
        except GuardError as exc:
            log("error", "bfm_restore_failed", error=str(exc))
            bfm_action = "restore_failed"
            exit_code = 2

    if action and action.get("dry_run"):
        if cfg["auto_bot_fight_mode"] and bfm is False:
            bfm_action = "would_enable"

    save_state(state_dir, new_state)
    hint = None
    if metrics["triggered"] and bfm is False and not cfg["dry_run"]:
        if cfg["auto_bot_fight_mode"]:
            if bfm_action == "enable_failed":
                hint = "Bot Fight Mode 自动联动开启失败；Under Attack Mode 仍已接管"
        else:
            hint = "Bot Fight Mode 自动联动已关闭（auto_bot_fight_mode=false）"
    log(
        "info",
        "check",
        dry_run=cfg["dry_run"],
        actual_mode=actual,
        triggered=metrics["triggered"],
        reason=metrics["reason"],
        recent=metrics["recent"],
        baseline=metrics["baseline"],
        origin_per_min=metrics["origin_per_min"],
        baseline_origin_per_min=metrics["baseline_origin_per_min"],
        error_ratio=metrics["error_ratio"],
        decision=new_state.get("last_decision"),
        action=performed or ("would_enable" if (action and action.get("dry_run")) else None),
        bfm_action=bfm_action,
        owned=new_state.get("owned"),
        bfm_owned=new_state.get("bfm_owned"),
        trigger_streak=new_state.get("trigger_streak"),
        normal_streak=new_state.get("normal_streak"),
        bot_fight_mode=bfm,
        bot_enable_js=bfm_js,
        auto_bot_fight_mode=cfg["auto_bot_fight_mode"],
        hint=hint,
    )
    return exit_code


def print_status(cfg: dict, auth: dict, state_dir: Path, with_metrics: bool) -> int:
    actual = get_security_level(auth, cfg["zone_id"])
    bm = get_bot_management(auth, cfg["zone_id"])
    bfm = None if bm is None else bool(bm.get("fight_mode"))
    bfm_js = None if bm is None else bool(bm.get("enable_js"))
    state = load_state(state_dir)
    out = {
        "zone_id": cfg["zone_id"],
        "dry_run": cfg["dry_run"],
        "config": {k: v for k, v in cfg.items() if k not in ("zone_id", "credentials_file", "state_dir")},
        "cloudflare": {"security_level": actual, "bot_fight_mode": bfm, "bot_enable_js": bfm_js},
        "state": state,
    }
    if with_metrics:
        out["metrics"] = fetch_traffic(auth, cfg)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Cloudflare Under Attack Mode guard")
    parser.add_argument("--version", action="version", version=f"cf-guard {__version__}")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG))
    parser.add_argument("--status", action="store_true", help="只读输出当前状态（不修改任何状态/Cloudflare）")
    parser.add_argument("--status-metrics", action="store_true", help="--status 并附带实时流量指标")
    args = parser.parse_args()
    try:
        cfg = load_config(Path(args.config))
        auth = load_auth(cfg["credentials_file"])
        state_dir = cfg["state_dir"]
        if args.status or args.status_metrics:
            return print_status(cfg, auth, state_dir, args.status_metrics)
        lock = acquire_lock(state_dir)
        if lock is None:
            log("warning", "already_running")
            return 0
        with lock:
            return do_check(cfg, auth, state_dir)
    except GuardError as exc:
        log("error", "guard_error", error=str(exc))
        return 2


if __name__ == "__main__":
    sys.exit(main())
