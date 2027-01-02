#!/usr/bin/env bash
#
# cf-guard installer / upgrader
# Tested on Debian/Ubuntu with systemd; any Linux with Python 3.11+ works.
#
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DEFAULT_LIB_DIR="/opt/cf-guard"
DEFAULT_CONFIG_DIR="/etc/cf-guard"
DEFAULT_STATE_DIR="/var/lib/cf-guard"
DEFAULT_BIN_DIR="/usr/local/bin"

LIB_DIR="$DEFAULT_LIB_DIR"
CONFIG_DIR="$DEFAULT_CONFIG_DIR"
STATE_DIR="$DEFAULT_STATE_DIR"
BIN_DIR="$DEFAULT_BIN_DIR"

WITH_WEB=1
DO_SYSTEMD=1
DO_START=1
SKIP_VERIFY=0
FORCE=0
ZONE_ID=""
API_TOKEN=""
API_TOKEN_FILE=""
CREDS_FILE=""
EMAIL=""
API_KEY=""
PUBLIC_ORIGIN=""
CF_HARDENING=""
CF_HARDENING_DRY_RUN=0

usage() {
  cat <<'EOF'
cf-guard 安装 / 升级脚本

用法:
  sudo ./scripts/install.sh [选项]

常用:
  --zone-id ID           Cloudflare Zone ID（32 位十六进制）
  --api-token-file FILE  从文件读取 scoped API Token（推荐，文件内容只有 token）
  --api-token TOKEN      直接传入 token（不推荐：可能留在 shell 历史中）
  --credentials-file F   复制已有的 cloudflare.ini 凭据文件
  --email EMAIL          配合 --api-key 使用 Global API Key（旧式，不推荐）
  --api-key KEY          配合 --email 使用
  --public-origin URL    面板公网地址，例如 https://guard.example.com
                         写入 /etc/cf-guard/web.env
  --no-web               不安装、不启用 Web 设置面板
  --no-start             安装 systemd 单元但不 enable/start
  --skip-verify          跳过安装后的 Cloudflare API 验证
  --force                覆盖已有 config.toml / cloudflare.ini（会备份）
  --no-systemd           不安装 systemd 单元（用于打包/测试）
                         使用自定义目录时必须加此参数

Cloudflare 防护加固（安装时交互选择；下面的选项用于非交互指定）:
  --cf-hardening ITEMS   应用到该 zone 的加固项（编号逗号分隔，如 1,2,3,4）
                         1 HTTPS/TLS 基线（Always Use HTTPS / Automatic HTTPS Rewrites / TLS 1.2+ / TLS 1.3）
                         2 HSTS + nosniff 安全头
                         3 WAF 敏感路径拦截（.env/.git/phpmyadmin/wp-login.php 等，一条 block 规则）
                         4 速率限制（/admin /api/ /search /login /comment，30 次/10 秒/IP）
                         5 在 3 基础上追加 WordPress/PHP 特征拦截（仅非 WordPress/PHP 站点）
                         6 Bot Fight Mode（可能影响 RSS 阅读器 / API 客户端）
                         也可用 all / none
  --cf-hardening-dry-run 只预览加固计划（不写入 Cloudflare）
  --no-cf-hardening      跳过加固（等同 --cf-hardening none）
  说明：加固是幂等的——先读后写、只增改带 [cf-guard] 标记的规则，不覆盖你已有的规则；
        重复运行只补齐差异；撤销我们加的规则：cf_hardening.py --config … --remove

高级 / 测试:
  --lib-dir DIR          程序目录（默认 /opt/cf-guard）
  --config-dir DIR       配置目录（默认 /etc/cf-guard）
  --state-dir DIR        状态目录（默认 /var/lib/cf-guard）
  --bin-dir DIR          命令软链接目录（默认 /usr/local/bin）

不带参数且没有已有配置时，脚本会交互询问 Zone ID 和 API Token。
已有 /etc/cf-guard/config.toml 时默认保留配置、只升级程序和 systemd 单元。
EOF
}

die() { echo "错误: $*" >&2; exit 1; }
info() { echo "[cf-guard] $*"; }
warn() { echo "[cf-guard] 警告: $*" >&2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --zone-id)          ZONE_ID="${2:-}"; shift 2 ;;
    --api-token)        API_TOKEN="${2:-}"; shift 2 ;;
    --api-token-file)   API_TOKEN_FILE="${2:-}"; shift 2 ;;
    --credentials-file) CREDS_FILE="${2:-}"; shift 2 ;;
    --email)            EMAIL="${2:-}"; shift 2 ;;
    --api-key)          API_KEY="${2:-}"; shift 2 ;;
    --public-origin)    PUBLIC_ORIGIN="${2:-}"; shift 2 ;;
    --cf-hardening)     CF_HARDENING="${2:-}"; shift 2 ;;
    --cf-hardening-dry-run) CF_HARDENING_DRY_RUN=1; shift ;;
    --no-cf-hardening)  CF_HARDENING="none"; shift ;;
    --lib-dir)          LIB_DIR="${2:-}"; shift 2 ;;
    --config-dir)       CONFIG_DIR="${2:-}"; shift 2 ;;
    --state-dir)        STATE_DIR="${2:-}"; shift 2 ;;
    --bin-dir)          BIN_DIR="${2:-}"; shift 2 ;;
    --no-web)           WITH_WEB=0; shift ;;
    --no-systemd)       DO_SYSTEMD=0; shift ;;
    --no-start)         DO_START=0; shift ;;
    --skip-verify)      SKIP_VERIFY=1; shift ;;
    --force)            FORCE=1; shift ;;
    -h|--help)          usage; exit 0 ;;
    *) die "未知参数: $1（--help 查看用法）" ;;
  esac
done

[[ "$EUID" -eq 0 ]] || die "请使用 root 运行（例如 sudo ./scripts/install.sh）"
command -v python3 >/dev/null 2>&1 || die "找不到 python3，请先安装 Python 3.11 或更新版本"
PYTHON_BIN="$(command -v python3)"
"$PYTHON_BIN" - <<'PY' || die "需要 Python 3.11+（内置 tomllib）；当前版本过低。Debian/Ubuntu: sudo apt install python3"
import sys
if sys.version_info < (3, 11):
    raise SystemExit(1)
PY

# 默认路径下允许自定义；走 systemd 时必须使用标准路径，避免单元文件指向错位
if [[ "$DO_SYSTEMD" -eq 1 ]]; then
  if [[ "$LIB_DIR" != "$DEFAULT_LIB_DIR" || "$CONFIG_DIR" != "$DEFAULT_CONFIG_DIR" || \
        "$STATE_DIR" != "$DEFAULT_STATE_DIR" || "$BIN_DIR" != "$DEFAULT_BIN_DIR" ]]; then
    die "自定义目录仅支持 --no-systemd（systemd 单元使用 /opt/cf-guard、/etc/cf-guard、/var/lib/cf-guard）"
  fi
fi
for p in "$LIB_DIR" "$CONFIG_DIR" "$STATE_DIR" "$BIN_DIR"; do
  [[ "$p" = /* ]] || die "目录必须是绝对路径: $p"
  [[ "$p" != *[[:space:]]* ]] || die "目录不能包含空白字符: $p"
done

[[ -f "$REPO_DIR/config.example.toml" ]] || die "找不到仓库文件 $REPO_DIR/config.example.toml"
[[ -f "$REPO_DIR/cf_guard.py" && -f "$REPO_DIR/cf_guard_web.py" && -f "$REPO_DIR/web/index.html" ]] && \
  [[ -f "$REPO_DIR/scripts/cf_hardening.py" ]] || \
  die "仓库文件不完整，请从完整仓库目录运行此脚本"

CONFIG_FILE="$CONFIG_DIR/config.toml"
CREDENTIALS_DEST="$CONFIG_DIR/cloudflare.ini"
EXISTING_CONFIG=0
[[ -f "$CONFIG_FILE" ]] && EXISTING_CONFIG=1

if [[ "$EXISTING_CONFIG" -eq 1 && "$FORCE" -eq 0 ]]; then
  info "检测到已有配置 $CONFIG_FILE，将保留配置和凭据（只升级程序/页面/systemd 单元）"
else
  # 需要生成配置：Zone ID 必填
  if [[ -z "$ZONE_ID" ]]; then
    if [[ -t 0 ]]; then
      read -r -p "Cloudflare Zone ID（32 位十六进制）: " ZONE_ID
    else
      die "缺少 --zone-id（已有配置想升级时不要加 --force）"
    fi
  fi
  ZONE_ID="$(printf '%s' "$ZONE_ID" | tr 'A-F' 'a-f')"
  [[ "$ZONE_ID" =~ ^[0-9a-f]{32}$ ]] || die "Zone ID 必须是 32 位十六进制字符（在 Cloudflare 域名 Overview → API 处复制）"

  # 准备凭据内容
  if [[ -n "$CREDS_FILE" ]]; then
    [[ -f "$CREDS_FILE" ]] || die "找不到 --credentials-file: $CREDS_FILE"
  elif [[ -n "$API_TOKEN_FILE" ]]; then
    [[ -f "$API_TOKEN_FILE" ]] || die "找不到 --api-token-file: $API_TOKEN_FILE"
  elif [[ -n "$API_TOKEN" ]]; then
    warn "通过 --api-token 传参可能留在 shell 历史/进程列表，建议下次用 --api-token-file 或交互输入"
  elif [[ -n "$EMAIL" && -n "$API_KEY" ]]; then
    warn "正在使用 Global API Key；建议改用 scoped API Token（Zone Settings:Edit + Analytics:Read + Bot Management:Edit）"
  elif [[ -t 0 ]]; then
    echo "建议在 Cloudflare 创建 scoped API Token："
    echo "  Zone → Zone Settings → Edit"
    echo "  Zone → Analytics → Read"
    echo "  Zone → Bot Management → Edit（不启用 Bot Fight Mode 自动联动时并非必需）"
    read -r -s -p "Cloudflare API Token（输入不回显）: " API_TOKEN
    echo
    if [[ -z "$API_TOKEN" ]]; then
      echo "没有输入 API Token，改用 Global API Key 方式（不推荐）："
      read -r -p "Cloudflare 账号邮箱: " EMAIL
      read -r -s -p "Global API Key（输入不回显）: " API_KEY
      echo
    fi
  else
    die "缺少凭据：请用 --api-token-file、--credentials-file 或 --email/--api-key（--help 查看）"
  fi
fi

# 基础目录和代码安装
install -d -m 0755 "$LIB_DIR" "$LIB_DIR/web" "$BIN_DIR"
install -d -m 0700 "$CONFIG_DIR" "$STATE_DIR"

install -m 0755 "$REPO_DIR/cf_guard.py" "$LIB_DIR/cf_guard.py"
install -m 0755 "$REPO_DIR/cf_guard_web.py" "$LIB_DIR/cf_guard_web.py"
install -m 0755 "$REPO_DIR/scripts/cf_hardening.py" "$LIB_DIR/cf_hardening.py"
install -m 0644 "$REPO_DIR/web/index.html" "$LIB_DIR/web/index.html"
ln -sfn "$LIB_DIR/cf_guard.py" "$BIN_DIR/cf-guard"

if [[ "$EXISTING_CONFIG" -eq 1 && "$FORCE" -eq 0 ]]; then
  info "保留已有配置和凭据: $CONFIG_FILE"
else
  if [[ "$EXISTING_CONFIG" -eq 1 ]]; then
    TS="$(date -u +%Y%m%dT%H%M%SZ)"
    if [[ -f "$CONFIG_FILE" ]]; then cp -a "$CONFIG_FILE" "$CONFIG_FILE.bak.$TS"; chmod 600 "$CONFIG_FILE.bak.$TS"; fi
    if [[ -f "$CREDENTIALS_DEST" ]]; then cp -a "$CREDENTIALS_DEST" "$CREDENTIALS_DEST.bak.$TS"; chmod 600 "$CREDENTIALS_DEST.bak.$TS"; fi
    info "已备份旧配置: *.bak.$TS"
  fi

  # 写 credentials（600）；优先 --credentials-file / --api-token-file / 交互值
  CREDENTIALS_TMP="$(mktemp "$CONFIG_DIR/.cloudflare.ini.XXXXXX")"
  chmod 600 "$CREDENTIALS_TMP"
  if [[ -n "$CREDS_FILE" ]]; then
    cp "$CREDS_FILE" "$CREDENTIALS_TMP"
  else
    if [[ -n "$API_TOKEN_FILE" && -z "$API_TOKEN" ]]; then
      API_TOKEN="$(tr -d '\r\n' < "$API_TOKEN_FILE")"
    fi
    if [[ -n "$API_TOKEN" ]]; then
      printf '%s' "$API_TOKEN" | grep -Eq '^[A-Za-z0-9._-]+$' || { rm -f "$CREDENTIALS_TMP"; die "API Token 格式异常（不应包含空白或引号）"; }
      printf 'api_token = "%s"\n' "$API_TOKEN" > "$CREDENTIALS_TMP"
    elif [[ -n "$EMAIL" && -n "$API_KEY" ]]; then
      printf '%s' "$EMAIL" | grep -Eq '^[^"[:space:]]+$' || { rm -f "$CREDENTIALS_TMP"; die "邮箱格式异常"; }
      printf '%s' "$API_KEY" | grep -Eq '^[A-Za-z0-9._-]+$' || { rm -f "$CREDENTIALS_TMP"; die "API Key 格式异常"; }
      printf 'dns_cloudflare_email = "%s"\ndns_cloudflare_api_key = "%s"\n' "$EMAIL" "$API_KEY" > "$CREDENTIALS_TMP"
    else
      rm -f "$CREDENTIALS_TMP"
      die "没有可用凭据"
    fi
  fi
  chmod 600 "$CREDENTIALS_TMP"
  mv -f "$CREDENTIALS_TMP" "$CREDENTIALS_DEST"

  # 从模板生成 config.toml（只替换 zone_id / credentials_file / state_dir）
  CONFIG_TMP="$(mktemp "$CONFIG_DIR/.config.toml.XXXXXX")"
  "$PYTHON_BIN" - "$REPO_DIR/config.example.toml" "$CONFIG_TMP" "$ZONE_ID" "$CREDENTIALS_DEST" "$STATE_DIR" <<'PY'
import re
import sys
from pathlib import Path

src, dst, zone, cred, state = sys.argv[1:]

def q(v: str) -> str:
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'

text = Path(src).read_text(encoding="utf-8")
for key, value in (("zone_id", zone), ("credentials_file", cred), ("state_dir", state)):
    text, n = re.subn(rf"(?m)^{re.escape(key)}\s*=.*$", f"{key} = {q(value)}", text, count=1)
    if n != 1:
        raise SystemExit(f"模板缺少 {key}")
Path(dst).write_text(text, encoding="utf-8")
PY
  chmod 600 "$CONFIG_TMP"
  mv -f "$CONFIG_TMP" "$CONFIG_FILE"
  info "已写入配置: $CONFIG_FILE（权限 600，默认 dry_run=true）"
fi

# Web 面板公网地址（可选；未设置时使用单元里的 https://guard.example.com 默认值）
if [[ "$WITH_WEB" -eq 1 && -n "$PUBLIC_ORIGIN" ]]; then
  [[ "$PUBLIC_ORIGIN" =~ ^https?://[^[:space:]]+$ ]] || die "--public-origin 必须是 http(s):// 开头的 URL 且不含空白"
  printf 'CF_GUARD_PUBLIC_ORIGIN=%s\n' "$PUBLIC_ORIGIN" > "$CONFIG_DIR/web.env"
  chmod 640 "$CONFIG_DIR/web.env"
  info "已写入面板公网地址: $PUBLIC_ORIGIN"
fi

# 安装后验证：读取配置 + 调用 Cloudflare API；失败则不启动服务
if [[ "$SKIP_VERIFY" -eq 1 ]]; then
  info "已跳过 Cloudflare API 验证（--skip-verify）"
else
  info "正在通过 Cloudflare API 验证配置与凭据…"
  VERIFY_OUT="$(mktemp)"
  if "$PYTHON_BIN" "$LIB_DIR/cf_guard.py" --config "$CONFIG_FILE" --status-metrics >"$VERIFY_OUT" 2>&1; then
    "$PYTHON_BIN" - "$VERIFY_OUT" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
cf = d.get("cloudflare") or {}
print("  API 验证通过：security_level=%s, bot_fight_mode=%s, bot_enable_js=%s" % (
    cf.get("security_level"), cf.get("bot_fight_mode"), cf.get("bot_enable_js")))
PY
  else
    cat "$VERIFY_OUT" >&2
    rm -f "$VERIFY_OUT"
    die "Cloudflare API 验证失败：请检查 Zone ID、Token 权限（Zone Settings:Edit、Analytics:Read、Bot Management:Edit）、网络连通性；修正后重新运行安装脚本"
  fi
  rm -f "$VERIFY_OUT"
fi

# ---------- 可选：Cloudflare 防护加固（幂等；可重复运行，也可用 --remove 撤销我们加的规则）----------
HARDENING_STATE="$CONFIG_DIR/hardening.json"
LAST_HARDENING=""
if [[ -f "$HARDENING_STATE" ]]; then
  LAST_HARDENING="$("$PYTHON_BIN" - "$HARDENING_STATE" <<'PY' || true
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
    print(",".join(str(x) for x in (d.get("items") or [])))
except Exception:
    print("")
PY
)"
fi
hardening_args=(--config "$CONFIG_FILE" --state-file "$HARDENING_STATE")
[[ "$CF_HARDENING_DRY_RUN" -eq 1 ]] && hardening_args+=(--dry-run)

run_hardening() {   # $1 = items（编号 CSV 或 all）
  if "$PYTHON_BIN" "$LIB_DIR/cf_hardening.py" "${hardening_args[@]}" --items "$1"; then
    return 0
  fi
  warn "部分 Cloudflare 加固项未完成（详见上方输出）；本地服务安装不受影响"
  warn "修正权限/额度后重跑安装脚本即可（幂等），或手动执行："
  warn "  $PYTHON_BIN $LIB_DIR/cf_hardening.py --config $CONFIG_FILE --items $1"
  return 1
}

if [[ "$CF_HARDENING" == "none" || "$CF_HARDENING" == "0" ]]; then
  info "已跳过 Cloudflare 防护加固（none）"
elif [[ -n "$CF_HARDENING" ]]; then
  info "应用 Cloudflare 防护加固：$CF_HARDENING"
  run_hardening "$CF_HARDENING" || true
elif [[ -t 0 ]]; then
  echo
  echo "==== Cloudflare 防护加固（可选；幂等，可重复运行或撤销）===="
  "$PYTHON_BIN" "$LIB_DIR/cf_hardening.py" --list
  echo
  DEFAULT_SEL="${LAST_HARDENING:-1,2,3,4}"
  read -r -p "选择要应用的编号（如 1,2,3,4；all / none）[默认 $DEFAULT_SEL]: " HARDEN_SEL || HARDEN_SEL=""
  HARDEN_SEL="${HARDEN_SEL:-$DEFAULT_SEL}"
  case "$HARDEN_SEL" in
    none|N|n|no|No|NO|0)
      info "已跳过 Cloudflare 防护加固"
      ;;
    *)
      echo "→ 预览（--dry-run，不写入 Cloudflare）："
      if "$PYTHON_BIN" "$LIB_DIR/cf_hardening.py" --config "$CONFIG_FILE" --state-file "$HARDENING_STATE" --items "$HARDEN_SEL" --dry-run; then
        if [[ "$CF_HARDENING_DRY_RUN" -eq 1 ]]; then
          info "已按 --cf-hardening-dry-run 只做预览，未写入 Cloudflare"
        else
          read -r -p "确认把以上变更应用到 Cloudflare？[y/N] " CONFIRM_HARDEN || CONFIRM_HARDEN=""
          if [[ "$CONFIRM_HARDEN" =~ ^[Yy]$ ]]; then
            run_hardening "$HARDEN_SEL" || true
          else
            info "已取消加固（之后可重跑安装脚本，或用 cf_hardening.py 手动执行）"
          fi
        fi
      else
        warn "加固预览失败（凭据权限 / 网络？）；已跳过，可稍后重跑安装脚本"
      fi
      ;;
  esac
else
  info "非交互环境且未指定 --cf-hardening：跳过 Cloudflare 加固（可加 --cf-hardening 1,2,3,4 或 --no-cf-hardening）"
fi

# systemd 安装 / 启动
if [[ "$DO_SYSTEMD" -eq 1 ]]; then
  command -v systemctl >/dev/null 2>&1 || die "找不到 systemctl；无 systemd 的环境请加 --no-systemd"
  install -d -m 0755 /etc/systemd/system
  install -m 0644 "$REPO_DIR/systemd/cf-guard.service" /etc/systemd/system/cf-guard.service
  install -m 0644 "$REPO_DIR/systemd/cf-guard.timer" /etc/systemd/system/cf-guard.timer
  if [[ "$WITH_WEB" -eq 1 ]]; then
    install -m 0644 "$REPO_DIR/systemd/cf-guard-web.service" /etc/systemd/system/cf-guard-web.service
  fi
  info "已安装 systemd 单元到 /etc/systemd/system"

  if [[ "$DO_START" -eq 1 ]]; then
    if [[ -d /run/systemd/system ]]; then
      systemctl daemon-reload
      systemctl enable --now cf-guard.timer
      if [[ "$WITH_WEB" -eq 1 ]]; then
        systemctl enable cf-guard-web.service
        systemctl restart cf-guard-web.service
      fi
      systemctl start cf-guard.service || warn "首次 cf-guard.service 运行返回非零，请查看 journalctl -u cf-guard -n 30"
      if [[ "$WITH_WEB" -eq 1 ]]; then
        info "服务已启用：cf-guard.timer + cf-guard-web.service"
      else
        info "服务已启用：cf-guard.timer"
      fi
    else
      warn "当前环境未运行 systemd（/run/systemd/system 不存在），跳过 enable/start；可稍后手动 systemctl daemon-reload"
    fi
  else
    info "已跳过启动（--no-start）；稍后运行: sudo systemctl daemon-reload && sudo systemctl enable --now cf-guard.timer"
  fi
else
  info "已跳过 systemd 安装（--no-systemd）"
fi

cat <<EOF

============================================================
 cf-guard 安装完成
------------------------------------------------------------
 程序目录  : $LIB_DIR
 配置文件  : $CONFIG_FILE（600，默认 dry_run=true）
 凭据文件  : $CREDENTIALS_DEST（600）
 状态目录  : $STATE_DIR（700，state.json 600）
 CLI       : $BIN_DIR/cf-guard
 Web 面板  : http://127.0.0.1:8790（只监听本机；$([[ "$WITH_WEB" -eq 1 ]] && echo "已安装" || echo "已跳过 --no-web")）
 加固记录  : $CONFIG_DIR/hardening.json（记录上次选择的加固项与最近一次结果）

 Cloudflare 防护加固（可随时重跑或撤销）：
   sudo python3 $LIB_DIR/cf_hardening.py --config $CONFIG_FILE --items 1,2,3,4
   sudo python3 $LIB_DIR/cf_hardening.py --config $CONFIG_FILE --items 1,2,3,4 --dry-run
   sudo python3 $LIB_DIR/cf_hardening.py --config $CONFIG_FILE --remove   # 只删 [cf-guard] 标记的规则

 常用命令：
   sudo $BIN_DIR/cf-guard --status-metrics
   sudo systemctl list-timers cf-guard.timer
   sudo journalctl -u cf-guard -n 30 --no-pager
   sudo journalctl -u cf-guard-web -n 30 --no-pager

 下一步：
   1. 先保持 dry_run=true 观察 24–48 小时日志；
   2. 确认没有误报后，把 $CONFIG_FILE 里的 dry_run 改为 false
      （或在 Web 面板关闭“仅观察”开关并保存）；
   3. 不要把 8790 直接暴露公网；远程访问请用 SSH 隧道、
      Cloudflare Tunnel + Access 或内网反向代理。
============================================================
EOF
