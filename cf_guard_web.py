#!/usr/bin/env python3
"""Loopback-only web backend for the cf-guard settings panel.

Serves the panel HTML and JSON endpoints:
  GET  /api/status     - config (writable guard settings) + latest guard state
  POST /api/config     - validate whitelisted guard settings and atomically write config.toml
  GET  /api/hardening  - optional Cloudflare hardening items + live per-item status
  POST /api/hardening  - preview / apply / remove / bot_off the hardening items (calls cf_hardening.py)

Designed to sit behind Cloudflare Tunnel + Cloudflare Access on
your own HTTPS origin; binds 127.0.0.1 only and never returns credentials.
The hardening endpoints read the configured credentials file to call the
Cloudflare API (same file/credentials cf_guard.py uses), but never send its
contents to the browser or logs.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import importlib.util
import io
import json
import os
import tempfile
import threading
import tomllib
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ALLOWED_KEYS = (
    "dry_run",
    "auto_bot_fight_mode",
    "window_minutes",
    "baseline_minutes",
    "min_origin_requests",
    "origin_multiplier",
    "min_error_requests",
    "error_ratio",
    "sustain_checks",
    "normal_checks",
    "min_uam_minutes",
    "manual_override_cooldown_minutes",
)
INT_KEYS = {
    "window_minutes": (1, 60),
    "baseline_minutes": (1, 1440),
    "sustain_checks": (1, 20),
    "normal_checks": (1, 50),
    "min_uam_minutes": (1, 720),
    "manual_override_cooldown_minutes": (1, 1440),
}
FLOAT_KEYS = {
    "min_origin_requests": (1.0, 1_000_000.0),
    "origin_multiplier": (1.0, 100.0),
    "min_error_requests": (1.0, 1_000_000.0),
    "error_ratio": (0.01, 1.0),
}
DEFAULTS = {
    "dry_run": True,
    "auto_bot_fight_mode": True,
    "window_minutes": 5,
    "baseline_minutes": 60,
    "min_origin_requests": 120.0,
    "origin_multiplier": 5.0,
    "min_error_requests": 10.0,
    "error_ratio": 0.2,
    "sustain_checks": 3,
    "normal_checks": 5,
    "min_uam_minutes": 10,
    "manual_override_cooldown_minutes": 120,
}


class ValidationError(ValueError):
    pass


# 同一时刻只允许一个加固操作（POST /api/hardening）在调用 Cloudflare API
HARDENING_LOCK = threading.Lock()


def load_hardening_module():
    """加载 cf_hardening.py（安装布局同目录，或仓库的 scripts/ 下）；找不到返回 None。"""
    here = Path(__file__).resolve().parent
    for cand in (here / "cf_hardening.py", here / "scripts" / "cf_hardening.py"):
        if cand.is_file():
            spec = importlib.util.spec_from_file_location("cf_hardening", cand)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


def read_hardening_state(path: Path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def validate_hardening_payload(mod, payload: dict) -> tuple[str, list[str]]:
    if not isinstance(payload, dict):
        raise ValidationError("请求体必须是 JSON 对象")
    action = payload.get("action")
    if action not in ("preview", "apply", "remove", "bot_off"):
        raise ValidationError("action 必须是 preview / apply / remove / bot_off")
    raw = payload.get("items")
    if raw is None:
        raw = []
    if not isinstance(raw, list):
        raise ValidationError("items 必须是数组")
    items: list[str] = []
    for x in raw:
        s = str(x).strip()
        if s not in mod.ITEM_INFO:
            raise ValidationError(f"未知加固项: {s}")
        if s not in items:
            items.append(s)
    if action in ("preview", "apply") and not items:
        raise ValidationError("请至少选择一个加固项")
    return action, ([] if action in ("remove", "bot_off") else items)


def render_config_toml(base: dict, new_guard: dict) -> str:
    cf = base.get("cloudflare") or {}
    if not cf.get("zone_id") or not cf.get("credentials_file"):
        raise ValidationError("配置缺少 cloudflare.zone_id / credentials_file")
    # Keep only known top-level credential settings and guard state_dir.
    q = lambda v: json.dumps(str(v), ensure_ascii=False)
    lines = [
        "# cf-guard 配置（由可视化管理面板写入；权限 600）",
        "# dry_run: true=仅观察 false=触发时自动切换 Cloudflare",
        "",
        "[cloudflare]",
        f"zone_id = {q(cf['zone_id'])}",
        f"credentials_file = {q(cf['credentials_file'])}",
        "",
        "[guard]",
    ]
    for key in ALLOWED_KEYS:
        val = new_guard[key]
        if isinstance(val, bool):
            lines.append(f"{key} = {'true' if val else 'false'}")
        elif isinstance(val, int):
            lines.append(f"{key} = {val}")
        else:
            lines.append(f"{key} = {val:.6g}")
    lines += ["", f"state_dir = {q(base.get('guard', {}).get('state_dir', '/var/lib/cf-guard'))}", ""]
    return "\n".join(lines)


def validate_guard_payload(base: dict, payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ValidationError("请求体必须是 JSON 对象")
    unknown = sorted(set(payload) - set(ALLOWED_KEYS))
    if unknown:
        raise ValidationError(f"不支持的字段: {', '.join(unknown)}")
    base_guard = base.get("guard") or {}
    out = {}
    for key in ALLOWED_KEYS:
        if key in payload:
            value = payload[key]
        else:
            value = base_guard.get(key, DEFAULTS[key])
        if key in ("dry_run", "auto_bot_fight_mode"):
            if not isinstance(value, bool):
                raise ValidationError(f"{key} 必须是布尔值")
            out[key] = value
        elif key in INT_KEYS:
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(f"{key} 必须是整数")
            lo, hi = INT_KEYS[key]
            if not lo <= value <= hi:
                raise ValidationError(f"{key} 需在 {lo}..{hi}")
            out[key] = value
        else:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValidationError(f"{key} 必须是数字")
            value = float(value)
            lo, hi = FLOAT_KEYS[key]
            if not lo <= value <= hi:
                raise ValidationError(f"{key} 需在 {lo}..{hi}")
            out[key] = value
    if out["baseline_minutes"] < out["window_minutes"]:
        raise ValidationError("baseline_minutes 必须 >= window_minutes")
    return out


def read_config(config_path: Path) -> tuple[dict, dict]:
    base = tomllib.loads(config_path.read_text(encoding="utf-8"))
    guard = base.get("guard") or {}
    view = {}
    for key in ALLOWED_KEYS:
        view[key] = guard.get(key, DEFAULTS[key])
    return base, view


def read_state(state_dir: Path) -> dict:
    path = state_dir / "state.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def write_config_atomic(config_path: Path, text: str) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".config.", suffix=".tmp", dir=str(config_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, config_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class Config:
    config_path: Path
    state_dir: Path
    html_path: Path
    public_origin: str


ROOT = Config()


def make_handler():
    class Handler(BaseHTTPRequestHandler):
        server_version = "cf-guard-web"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # keep access logs tiny and secret-free
            print(f"{self.address_string()} {fmt % args}", flush=True)

        def _common_headers(self, ctype: str, length: int) -> None:
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Connection", "close")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")

        def send_json(self, status: int, obj: dict) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.close_connection = True
            self.send_response(status)
            self._common_headers("application/json; charset=utf-8", len(body))
            self.end_headers()
            self.wfile.write(body)

        def send_html(self) -> None:
            try:
                body = ROOT.html_path.read_bytes()
            except OSError:
                self.send_json(500, {"ok": False, "error": "panel HTML 不存在"})
                return
            self.close_connection = True
            self.send_response(200)
            self._common_headers("text/html; charset=utf-8", len(body))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path in ("/", "/index.html", "/panel"):
                self.send_html()
            elif path == "/api/status":
                self.get_status()
            elif path == "/api/hardening":
                self.get_hardening()
            elif path == "/favicon.ico":
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_json(404, {"ok": False, "error": "not found"})

        def get_status(self):
            try:
                base, guard = read_config(ROOT.config_path)
                state = read_state(ROOT.state_dir)
                last = state.get("last_check") or {}
                base_cf = base.get("cloudflare") or {}
                base_guard = base.get("guard") or {}
                out = {
                    "ok": True,
                    "server_time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                    "base": {
                        "zone_id": str(base_cf.get("zone_id") or ""),
                        "credentials_file": str(base_cf.get("credentials_file") or "/etc/cf-guard/cloudflare.ini"),
                        "state_dir": str(base_guard.get("state_dir") or ROOT.state_dir),
                    },
                    "config": guard,
                    "guard": {
                        "owned": bool(state.get("owned")),
                        "bfm_owned": bool(state.get("bfm_owned")),
                        "last_decision": state.get("last_decision") or last.get("decision"),
                        "last_check_at": last.get("at"),
                        "dry_run": bool(guard["dry_run"]),
                    },
                    "cloudflare": {
                        "security_level": last.get("actual_mode") or state.get("last_observed_mode"),
                        "bot_fight_mode": last.get("bot_fight_mode"),
                        "bot_enable_js": last.get("bot_enable_js"),
                    },
                    "metrics": {
                        "triggered": last.get("triggered"),
                        "reason": last.get("reason"),
                        "origin_per_min": last.get("origin_per_min"),
                        "baseline_origin_per_min": last.get("baseline_origin_per_min"),
                        "error_ratio": last.get("error_ratio"),
                        "recent": last.get("recent"),
                        "baseline": last.get("baseline"),
                    },
                }
                self.send_json(200, out)
            except Exception as exc:
                self.send_json(500, {"ok": False, "error": f"读取状态失败: {exc}"})

        def get_hardening(self):
            """GET /api/hardening：加固项列表 + 上次选择 + Cloudflare 实时状态（只读）。"""
            mod = load_hardening_module()
            if mod is None:
                self.send_json(200, {"ok": True, "available": False,
                                     "error": "cf_hardening.py 未安装（请重新运行安装脚本升级到含加固功能的版本）"})
                return
            try:
                base, _ = read_config(ROOT.config_path)
            except Exception as exc:
                self.send_json(500, {"ok": False, "error": f"读取配置失败: {exc}"})
                return
            cf_cfg = base.get("cloudflare") or {}
            zone_id = str(cf_cfg.get("zone_id") or "")
            cred = Path(str(cf_cfg.get("credentials_file") or "/etc/cf-guard/cloudflare.ini"))
            last = read_hardening_state(ROOT.config_path.parent / "hardening.json")
            recommended = mod.parse_items(mod.RECOMMENDED)
            sel = last.get("items") if isinstance(last, dict) and isinstance(last.get("items"), list) and last.get("items") else recommended
            out = {
                "ok": True,
                "available": True,
                "zone_id": zone_id,
                "items": [{"id": k, "title": v[0], "desc": v[1]} for k, v in mod.ITEM_INFO.items()],
                "recommended": recommended,
                "selection": sel,
                "last": last,
                "state": {},
            }
            try:
                auth = mod.cf.load_auth(cred)
                out["state"] = mod.inspect_zone(auth, zone_id)
            except Exception as exc:
                out["state_error"] = str(exc)
            self.send_json(200, out)

        def _origin_ok(self) -> bool:
            if self.headers.get("X-CF-Guard-Request") != "1":
                return False
            origin = self.headers.get("Origin")
            if not origin:
                return False
            allowed = {ROOT.public_origin}
            host = self.headers.get("Host") or ""
            if host:
                allowed.add(f"https://{host}")
                allowed.add(f"http://{host}")
            return origin in allowed

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            if path not in ("/api/config", "/api/hardening"):
                self.send_json(404, {"ok": False, "error": "not found"})
                return
            if not self._origin_ok():
                self.send_json(403, {"ok": False, "error": "请求来源校验失败"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > 64 * 1024:
                self.send_json(413, {"ok": False, "error": "请求体过大或为空"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception as exc:
                self.send_json(400, {"ok": False, "error": f"请求体不是合法 JSON: {exc}"})
                return
            if path == "/api/config":
                self.post_config(payload)
            else:
                self.post_hardening(payload)

        def post_config(self, payload):
            try:
                base, _ = read_config(ROOT.config_path)
                guard = validate_guard_payload(base, payload)
                text = render_config_toml(base, guard)
                write_config_atomic(ROOT.config_path, text)
                print(
                    json.dumps(
                        {
                            "ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                            "event": "config_saved",
                            "dry_run": guard["dry_run"],
                        },
                        ensure_ascii=False,
                    ),
                    flush=True,
                )
                self.send_json(
                    200,
                    {
                        "ok": True,
                        "config": guard,
                        "message": "配置已保存；cf-guard.timer 会在下一分钟（≤60 秒）内按新配置运行",
                    },
                )
            except ValidationError as exc:
                self.send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:
                print(f"POST /api/config failed: {exc}", flush=True)
                self.send_json(500, {"ok": False, "error": f"保存失败: {exc}"})

        def post_hardening(self, payload):
            """POST /api/hardening：preview（dry-run）、apply（写入 Cloudflare）或 remove（删 [cf-guard] 规则）。"""
            mod = load_hardening_module()
            if mod is None:
                self.send_json(400, {"ok": False, "error": "cf_hardening.py 未安装（请重新运行安装脚本升级到含加固功能的版本）"})
                return
            try:
                action, items = validate_hardening_payload(mod, payload)
            except ValidationError as exc:
                self.send_json(400, {"ok": False, "error": str(exc)})
                return
            try:
                base, _ = read_config(ROOT.config_path)
                cf_cfg = base.get("cloudflare") or {}
                zone_id = str(cf_cfg.get("zone_id") or "")
                if not zone_id:
                    raise ValidationError("配置缺少 cloudflare.zone_id")
                cred = Path(str(cf_cfg.get("credentials_file") or "/etc/cf-guard/cloudflare.ini"))
                auth = mod.cf.load_auth(cred)
            except Exception as exc:
                self.send_json(400, {"ok": False, "error": f"读取配置或凭据失败: {exc}"})
                return
            if not HARDENING_LOCK.acquire(timeout=300):
                self.send_json(409, {"ok": False, "error": "另一次加固操作仍在进行，请稍后重试"})
                return
            try:
                if action == "remove":
                    res = mod.run_remove(auth, zone_id, dry_run=False)
                elif action == "bot_off":
                    res = mod.run_bot_fight(auth, zone_id, enable=False, dry_run=False)
                else:
                    res = mod.run_hardening(auth, zone_id, items, dry_run=(action == "preview"))
                if action == "apply":
                    mod.write_state(ROOT.config_path.parent / "hardening.json", res)
                elif action == "bot_off":
                    # 关闭第 6 项后，把 6 从“上次选择”里去掉（保留其余项）
                    st = read_hardening_state(ROOT.config_path.parent / "hardening.json") or {}
                    left = [str(x) for x in (st.get("items") or []) if str(x) != "6"]
                    mod.write_state(ROOT.config_path.parent / "hardening.json", res, items=left)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    mod.print_result(res)
                text = buf.getvalue()
                print(
                    json.dumps(
                        {
                            "ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                            "event": "hardening_" + action,
                            "zone_id": zone_id,
                            "items": items,
                            "changed": res.get("changed", 0),
                            "failed": res.get("failed", 0),
                        },
                        ensure_ascii=False,
                    ),
                    flush=True,
                )
                self.send_json(
                    200,
                    {
                        "ok": True,
                        "action": action,
                        "items": items,
                        "result": res,
                        "text": text,
                        "changed": res.get("changed", 0),
                        "failed": res.get("failed", 0),
                    },
                )
            except Exception as exc:
                print(f"POST /api/hardening failed: {exc}", flush=True)
                self.send_json(500, {"ok": False, "error": f"应用失败: {exc}"})
            finally:
                HARDENING_LOCK.release()

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/etc/cf-guard/config.toml")
    parser.add_argument("--state-dir", default="/var/lib/cf-guard")
    parser.add_argument("--html", default="/opt/cf-guard/web/index.html")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8790)
    parser.add_argument("--public-origin", default="https://guard.example.com")
    args = parser.parse_args()
    ROOT.config_path = Path(args.config)
    ROOT.state_dir = Path(args.state_dir)
    ROOT.html_path = Path(args.html)
    ROOT.public_origin = args.public_origin.rstrip("/")
    server = ThreadingHTTPServer((args.host, args.port), make_handler())
    print(f"cf-guard-web listening on http://{args.host}:{args.port} public={ROOT.public_origin}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
