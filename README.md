# cf-guard

> 让 Cloudflare 在站点真的被攻击时，自动打开 Under Attack Mode（以及可选的 Bot Fight Mode），而不是靠人守夜。

[![CI](https://github.com/izyw/cf-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/izyw/cf-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)

`cf-guard` 是一个自托管的 Cloudflare Under Attack Mode 自动守护程序：它每分钟通过 Cloudflare 官方 Analytics API 对比“最近窗口”和“基线”的到源站请求量 / 5xx 错误率，命中阈值后调用 Cloudflare API 自动调整安全级别，攻击结束后自动恢复。带一个只监听 `127.0.0.1` 的可视化设置面板。

> 无第三方 Python 依赖，只用标准库；纯 systemd timer 驱动；默认 `dry_run` 只观察不改设置。

![cf-guard web panel](docs/screenshot.png)

---

## 它适合谁 / 它不做什么

**适合：**

- 站点在 Cloudflare 后面（免费套餐即可使用本工具所需的 API），源站是小型 VPS / 家庭服务器；
- 想要在持续 CC / 刷接口 / 源站压力升高时自动开启 **Under Attack Mode**，恢复后自动还原；
- 想要一个简单的网页表单来改阈值，而不用每次 SSH 改 TOML。

**它不做什么：**

- **不是 DDoS 清洗器。** 海量攻击由 Cloudflare 边缘网络吸收；cf-guard 只负责在检测到异常时切换 Cloudflare 的开关。
- **不防护绕过 Cloudflare 直连源站的攻击。** 请用防火墙只允许 Cloudflare IP 回源，或使用 Cloudflare Tunnel。
- **不能修复源站自身故障。** 如果 5xx 来自你的程序/数据库，打开 Under Attack Mode 不会让程序恢复。
- **不处理缓存命中流量。** 判定只看“到源站请求”（非 `hit`/`stale`）；只打 Cloudflare 缓存的攻击不会让 cf-guard 触发（这类流量本身由边缘消化）。
- **不保证 SLA。** 这是个人自托管工具，关键业务请自行监控并配置 Cloudflare 侧的保护。

---

## 功能

- 每分钟查询 Cloudflare GraphQL `httpRequestsAdaptiveGroups`：最近 `window_minutes` 对比前 `baseline_minutes` 的基线；
- 到源站请求突增（绝对下限 + 相对基线倍数）或 5xx 错误率突增（绝对下限 + 占比）触发；
- 连续 `sustain_checks` 次命中 → `security_level = under_attack`；连续 `normal_checks` 次正常且保持满 `min_uam_minutes` → 恢复原始安全级别；
- **只操作自己开启的模式**：人工在 Cloudflare 改过安全级别，脚本让出控制权并冷却 `manual_override_cooldown_minutes`；
- **Bot Fight Mode 联动（可选）**：开启 UAM 时同步开启 `fight_mode` + `enable_js`（JavaScript Detections），恢复时按攻击前状态还原；
- **dry-run 模式**：默认只写状态/日志，绝不 PATCH/PUT Cloudflare；
- 单实例 flock、防重入、状态与配置原子写入（`state.json` / `config.toml` 权限 600）；
- 自托管 Web 面板（仅回环监听，POST 带 Origin + `X-CF-Guard-Request` 校验）；
- 通用 systemd 服务/定时器、安装脚本、完整单元测试与仿真脚本。

---

## 快速开始

### 1. 前置条件

- Linux 服务器 + systemd（Debian 12/13、Ubuntu 22.04/24.04 等已验证；其他带 systemd 的发行版也可以）；
- **Python 3.11+**（需要标准库 `tomllib`；无需 pip 安装任何包）；
- 一个接入 Cloudflare 的域名（Zone），DNS 记录为橙云 **Proxied**；
- 服务器 root 权限（安装脚本用 `sudo` 运行）。

> 强烈建议同时把源站 80/443 只放行 Cloudflare IP 段，避免源站 IP 泄漏后被绕过直接攻击。本文档末尾有 nftables / Tunnel 的提示。

### 2. 创建 Cloudflare API Token（推荐 scoped token）

Cloudflare Dashboard → 右上角头像 → **My Profile → API Tokens → Create Token → Create Custom Token**：

| Permission | 用途 |
|---|---|
| **Zone → Zone Settings → Edit** | 读取/修改 `security_level`（Under Attack Mode） |
| **Zone → Analytics → Read** | 查询 GraphQL `httpRequestsAdaptiveGroups` 流量指标 |
| **Zone → Bot Management → Edit** | 读取 Bot Fight Mode；启用自动联动时需要修改 `fight_mode` / `enable_js`（若准备关闭 BFM 联动，可只加 Read） |
| **Zone → Zone WAF → Edit** | 仅当安装时选择 Cloudflare 加固项 3/4/5（自定义 WAF 规则 / 速率限制）或随后运行 `cf_hardening.py` 时需要 |

- **Zone Resources** 选择 `Include → Specific zone → 你的域名`，做到最小权限；
- 保存后复制生成的 token（只显示一次）；
- 在域名 **Overview** 页面右侧 API 区域复制 **Zone ID**（32 位十六进制）。

> 不推荐使用 Global API Key。若你暂时用 Global Key，本程序也支持 `dns_cloudflare_email` + `dns_cloudflare_api_key`，但权限范围太大，建议之后尽快换 scoped token。

### 3. 一键安装（推荐）

```bash
git clone https://github.com/izyw/cf-guard.git
cd cf-guard
sudo ./scripts/install.sh --public-origin https://guard.example.com
```

脚本会交互式询问：

1. **Cloudflare Zone ID**；
2. **Cloudflare API Token**（输入时不回显）；
3. 凭据验证通过后，列出可选的 **Cloudflare 防护加固项**（HTTPS/TLS 基线、HSTS、WAF 敏感路径拦截、速率限制等，见下文第 5 节）：默认推荐 `1,2,3,4`，先预览（`--dry-run`）再确认应用，也可以 `none` 跳过。

`--public-origin` 是给 Web 面板用的“浏览器地址栏中的准确源站”，比如 `https://guard.example.com`；不用 Web 面板可加 `--no-web`。

也可以完全非交互执行（适合自动化；token 放在只读文件里比命令行参数安全）：

```bash
printf '%s\n' 'YOUR_CLOUDFLARE_API_TOKEN' > /root/cf-token
chmod 600 /root/cf-token

sudo ./scripts/install.sh \
  --zone-id 0123456789abcdef0123456789abcdef \
  --api-token-file /root/cf-token \
  --public-origin https://guard.example.com
```

安装脚本会：

- 安装程序到 `/opt/cf-guard/`，创建命令软链接 `/usr/local/bin/cf-guard`；
- 生成 `/etc/cf-guard/config.toml`（**默认 `dry_run = true`，安全只观察**）和 `/etc/cf-guard/cloudflare.ini`（权限 600）；
- 创建状态目录 `/var/lib/cf-guard/`（700）；
- 调用 Cloudflare API 验证 Zone ID 与 Token 权限（失败则不启动服务）；
- **可选**：按你的选择应用 Cloudflare 防护加固（先预览再确认，幂等；见第 5 节）；
- 安装 systemd 单位并启用 `cf-guard.timer`（每分钟运行）和 `cf-guard-web.service`（仅监听 `127.0.0.1:8790`）；
- 已存在 `/etc/cf-guard/config.toml` 时**保留原配置只升级代码/页面/unit**；需要重写配置加 `--force`（旧配置自动备份）。
- **全程幂等**：任意时刻中断（SSH 断开 / Ctrl+C）后重新运行同一条命令即可继续——已有配置与凭据会保留，已应用的加固项会被识别为已满足，systemd 单元重复安装无副作用。

其他选项看 `sudo ./scripts/install.sh --help`。常用：

| 选项 | 说明 |
|---|---|
| `--api-token-file FILE` | 从文件读 token（推荐，文件内容只有一行 token） |
| `--api-token TOKEN` | 直接传 token（不推荐，可能留在 shell 历史） |
| `--credentials-file FILE` | 复制已有的 `cloudflare.ini` |
| `--email EMAIL --api-key KEY` | 使用 Global API Key（不推荐） |
| `--public-origin URL` | 写入 `/etc/cf-guard/web.env` 的面板访问地址 |
| `--no-web` | 不安装、不启动 Web 面板 |
| `--no-start` | 安装 systemd unit 但不 enable/start |
| `--skip-verify` | 跳过安装后的 Cloudflare API 验证（离线/测试） |
| `--cf-hardening ITEMS` | 非交互指定 Cloudflare 加固项（如 `1,2,3,4`、`all`、`none`；见第 5 节） |
| `--cf-hardening-dry-run` | 只预览加固计划，不写入 Cloudflare |
| `--no-cf-hardening` | 跳过加固（等同 `--cf-hardening none`） |
| `--force` | 覆盖已有 `config.toml` / `cloudflare.ini`（自动备份） |
| `--no-systemd` | 不安装 systemd（配合自定义目录做打包/测试） |

### 4. 安装后确认

```bash
sudo cf-guard --version
sudo cf-guard --status-metrics          # 只读：当前配置、Cloudflare 状态、最近/基线流量
sudo systemctl is-active cf-guard.timer cf-guard-web.service
sudo systemctl list-timers cf-guard.timer
sudo journalctl -u cf-guard -n 30 --no-pager
curl -fsS http://127.0.0.1:8790/api/status | python3 -m json.tool
```

`cf-guard.timer` 启用后约 1 分钟内会有第一次 `check` 日志（JSON Lines，`event=check`）。

### 5. Cloudflare 防护加固（可选，安装过程中选择）

安装脚本在验证凭据之后、安装 systemd 单元之前，会问你要不要顺手给这个 zone 加一组推荐的 Cloudflare 防护（**先 `--dry-run` 预览，确认后才写入**）：

| 编号 | 加固项 | 内容 |
|---|---|---|
| 1 | HTTPS / TLS 基线 | `always_use_https=on`、`automatic_https_rewrites=on`、`min_tls_version=1.2`、`tls_1_3=on`（已是 `zrt` 时不降级） |
| 2 | HSTS + nosniff | `security_header`：HSTS `max-age=31536000` + `includeSubDomains` + `nosniff`，不启用 `preload`；已有更长 `max-age` / 已开 `preload` 时保留不降级 |
| 3 | WAF 敏感路径拦截（一条 `block` 规则） | 对 `lower(http.request.uri.path)` 用 `starts_with` / `ends_with`：`/.env*` 变体、`/.git`、`/.svn`、`/.hg`、`/.ds_store`、`/.aws`、`/.config/gcloud`、`/phpmyadmin`、`/pma`、`/adminer`、`/wp-login.php`、`/xmlrpc.php`、`/phpinfo`、`/_profiler`、`/_environment`、`/cgi-bin`、`/actuator`、`/server-status`、`/vendor/phpunit`、`credentials.json`、`service-account.json`、`-sa.json`、`adminsdk.json`、`key.json` 等 |
| 4 | 速率限制（一条 `block` 规则） | 同一 IP 10 秒内对 `/admin`、`/api/`、`/search`、`/login`、`/comment` 超过 30 次 → 429 阻断 10 秒（`characteristics=["cf.colo.id","ip.src"]`；Cloudflare 免费套餐 `period` 只能 10 秒） |
| 5 | 在 3 的基础上追加 WordPress/PHP 特征拦截 | 追加 `/wp-*`、`/wordpress` 前缀与 `*.php` 后缀；**仅当本站不是 WordPress/PHP 站点时选** |
| 6 | Bot Fight Mode | 开启 Bot Fight Mode + JavaScript Detections（可能影响 RSS 阅读器 / API 客户端；不选它 cf-guard 仍会在 UAM 触发时自动联动 BFM）。**反向可关**：面板「关闭 Bot Fight Mode」按钮或 `cf_hardening.py --bot-fight off`（幂等；关闭后第 6 项状态变回「未设置」，`hardening.json` 去掉 6） |

推荐选择 `1,2,3,4`（默认）；可输入 `all` 或 `none`（跳过）。

> 装好之后也可以随时在 **Web 面板**底部的「Cloudflare 防护加固」卡片里勾选加固项、查看每项实时状态（已满足 / 部分 / 未设置）、预览、应用或删除 `[cf-guard]` 规则 —— 见下文「网页面板」。

安全性与幂等（为什么可以放心重复运行）：

- **只读后写**：每个设置/规则先 GET 当前值，已满足目标就不写；第二次运行通常显示 `变更 0 处`。
- **只动自己标记的规则**：WAF 自定义规则与速率限制规则的 description 以 `[cf-guard]` 开头；更新/删除只针对这些规则，你原本已有的规则原样保留、不被覆盖。
- **不越界**：不改 DNS、不改 `ssl` 模式（需源站证书匹配，要改请在控制台）、不改 `security_level`、不碰缓存/重定向规则。
- **额度满了不硬来**：Cloudflare Free 的自定义 WAF 规则与速率限制各只有 1 条额度——zone 里已有一条不是 `[cf-guard]` 的规则时，新增会失败并提示你先去控制台合并/删除；脚本不会替换它。
- **失败不阻断安装**：权限不足或某项失败只在末尾警告（`cf_hardening.py` 返回 1），本地服务照样装好；补好权限后重跑安装脚本或跑 `cf_hardening.py` 即可补齐。
- **中断可续**：安装脚本任意时刻被打断（SSH 断开、Ctrl+C），重新执行 `sudo ./scripts/install.sh` 即会保留已有配置/凭据，继续做验证、加固（已应用的项识别为已满足，不重复写）与 systemd 安装。
- 上次选择记录在 `/etc/cf-guard/hardening.json`（600，不含凭据），下次运行安装脚本会把它作为默认值；`--dry-run` 不写它。

手动运行 / 调整 / 撤销：

```bash
sudo python3 /opt/cf-guard/cf_hardening.py --list                                  # 列出加固项
sudo python3 /opt/cf-guard/cf_hardening.py --config /etc/cf-guard/config.toml --items 1,2,3,4 --dry-run  # 只预览
sudo python3 /opt/cf-guard/cf_hardening.py --config /etc/cf-guard/config.toml --items 1,2,3,4            # 应用 / 补齐
sudo python3 /opt/cf-guard/cf_hardening.py --config /etc/cf-guard/config.toml --remove                   # 只删 [cf-guard] 规则（不动 zone settings）
sudo python3 /opt/cf-guard/cf_hardening.py --config /etc/cf-guard/config.toml --bot-fight off            # 关闭 Bot Fight Mode（第 6 项反向；on 为开启）
```

非交互安装时：

```bash
sudo ./scripts/install.sh --zone-id … --api-token-file /root/cf-token --cf-hardening 1,2,3,4
sudo ./scripts/install.sh --cf-hardening-dry-run      # 只预览加固（配合 --cf-hardening）
sudo ./scripts/install.sh --no-cf-hardening           # 跳过加固
```

> 所需权限：项 1/2 用 `Zone Settings: Edit`；项 3/4/5 需要 `Zone → Zone WAF → Edit`；项 6 需要 `Zone → Bot Management → Edit`。
> 只做 UAM 自动守护、不选加固项（也没有 `Zone WAF` 权限）时，安装与运行完全不受影响。

---

## 配置说明

配置文件：`/etc/cf-guard/config.toml`（权限 600），模板见 [`config.example.toml`](config.example.toml)。

```toml
[cloudflare]
zone_id = "0123456789abcdef0123456789abcdef"
credentials_file = "/etc/cf-guard/cloudflare.ini"

[guard]
dry_run = true
auto_bot_fight_mode = true

window_minutes = 5
baseline_minutes = 60

min_origin_requests = 120
origin_multiplier = 5.0

min_error_requests = 10
error_ratio = 0.2

sustain_checks = 3
normal_checks = 5
min_uam_minutes = 10
manual_override_cooldown_minutes = 120

state_dir = "/var/lib/cf-guard"
```

| 配置项 | 默认 | 含义 / 建议 |
|---|---:|---|
| `dry_run` | `true` | `true` 只计算并记录决策（`would_enable_under_attack_dry_run`），绝不改 Cloudflare；确认观察结果后才改为 `false` |
| `auto_bot_fight_mode` | `true` | UAM 触发时是否联动开启 Bot Fight Mode + `enable_js`；关闭后只处理 UAM。**Free 套餐开启 `fight_mode` 必须同时开 `enable_js`**，cf-guard 已自动处理 |
| `window_minutes` | `5` | 最近多久的流量窗口；1–60，建议 5 |
| `baseline_minutes` | `60` | 基线回看时长；需 ≥ `window_minutes`，建议 60 |
| `min_origin_requests` | `120` | 5 分钟窗口内到源站请求的**绝对下限**；防止小站/夜间低基线误报 |
| `origin_multiplier` | `5.0` | 近窗口到源站速率（次/分）需 ≥ 基线速率 × 此倍数 |
| `min_error_requests` | `10` | 5 分钟窗口内 5xx 请求绝对下限 |
| `error_ratio` | `0.2` | 5xx 占最近窗口总请求的最低比例（0–1） |
| `sustain_checks` | `3` | 连续命中多少次检查才真正开启（每分钟一次） |
| `normal_checks` | `5` | 连续正常多少次才允许关闭 |
| `min_uam_minutes` | `10` | 开启后最少保持多久（分钟）才允许恢复 |
| `manual_override_cooldown_minutes` | `120` | 检测到人工修改安全级别后，暂停自动动作多久（分钟） |

### 到源站请求触发公式

```text
近 window_minutes 内到源站请求 >= min_origin_requests
且
近窗口到源站速率（次/分）>= 基线到源站速率（次/分）× origin_multiplier
```

也就是 5 分钟窗口下需要：

```text
5 分钟到源站请求 >= max(min_origin_requests, origin_multiplier × 基线次/分 × window_minutes)
```

**或** 5xx 条件同时满足：

```text
5xx 请求 >= min_error_requests 且 5xx 占总请求比例 >= error_ratio
```

任意一组条件连续 `sustain_checks` 次命中即触发开启流程。

> 注意“单分钟突发”：因为窗口是 5 分钟，如果攻击/爬虫在一分钟内集中打到超过阈值，这一分钟的请求会在窗口里保留约 5 分钟；连续 3 次检查都可能看到它并触发。`sustain_checks=3` 不能防止这种单分钟突发，只能防止零散波动。

### 阈值设置建议（给第一次使用的人）

1. **先保持 `dry_run = true` 观察 24–48 小时**，看 `journalctl -u cf-guard` 里 `origin_per_min`、`baseline_origin_per_min`、`triggered` 与自己的真实访问量；不要一上来就自动切 UAM。
2. **小博客/个人站**：可以从默认 `min_origin_requests = 120`、`origin_multiplier = 5.0` 开始（约 24 次/分钟到源站的底线）；如果日志显示长期只有几次/分钟、且你想要更灵敏，可降到 80 或 60。**不建议低于 60**，否则一次爬虫抓取几十个未缓存页面就可能误触。
3. **5xx 阈值**：默认 `10 次 + 20%` 合理，不要为了“更灵敏”把 `min_error_requests` 降到 1–3；少量 5xx 常常来自偶发错误而不是攻击。
4. **保持时间**：`min_uam_minutes=10`、`normal_checks=5`、`manual_override_cooldown_minutes=120` 不建议调得太短，避免攻击间歇性中断导致反复开关 UAM。
5. **Bot Fight Mode**：`auto_bot_fight_mode = true` 时 UAM 会连带开启 BFM + JavaScript Detections；这会影响 RSS 阅读器、API 客户端、监控机器人等非浏览器访问。如果站点有这类调用方，建议改为 `false`。Free 套餐只支持 Bot Fight Mode（本程序只处理它，不处理 Super Bot Fight Mode）。
6. **优先级**：先用 Cloudflare 的缓存、WAF、Rate Limiting、DDoS 自动防护做第一层；cf-guard 是“持续异常时自动提高挑战等级”的第二层。不要把它当成唯一防线。

改完配置后不需要重启：`cf-guard.timer` 下一分钟（≤60 秒）就会按新配置运行。也可以在 Web 面板修改并保存。

### 用仿真脚本理解触发规模

```bash
python3 scripts/simulate_attack.py
```

脚本直接调用 `cf_guard.py` 的 `evaluate()` / `decide()`，按 5 分钟滑窗 + 1 分钟检查模拟不同攻击速率、单分钟突发、5xx 比例，输出“第几分钟触发/不触发”。改脚本顶部的 `CFG` 即可测试自己的阈值；它**不发送任何网络请求**。

---

## 网页面板（可选）

安装脚本默认会安装并启动：

```text
http://127.0.0.1:8790
```

它**只监听回环地址**，不是公网服务。后端 `cf_guard_web.py` 提供：

- `GET /`：静态面板页面（`/opt/cf-guard/web/index.html`）；
- `GET /api/status`：配置 + 最近一次检查状态/指标（不含凭据内容）；
- `POST /api/config`：校验白名单字段后原子写 `config.toml`（600）。必须带 `X-CF-Guard-Request: 1`，且 `Origin` 必须是 `--public-origin` 或与 `Host` 匹配的来源；
- `GET /api/hardening`：加固项列表、上次选择（`hardening.json`）与各加固项在 Cloudflare 上的**实时状态**（applied / partial / missing / unknown，只读查询，不返回凭据）；
- `POST /api/hardening`：`{"action": "preview"|"apply"|"remove"|"bot_off", "items": ["1","2",…]}` —— 预览（dry-run）/ 应用所选加固项 / 删除 `[cf-guard]` 规则 / 关闭 Bot Fight Mode（`bot_off`，第 6 项的反向操作，无需 `items`）；与 `/api/config` 同样的 `X-CF-Guard-Request: 1` + Origin 校验，同一时刻只允许一个加固操作。

### 远程访问方式 A：SSH 隧道（最简单）

```bash
ssh -L 8790:127.0.0.1:8790 user@your-server
# 然后在自己电脑浏览器打开 http://127.0.0.1:8790
```

### 远程访问方式 B：Cloudflare Tunnel + Access（推荐）

新建一个独立 Tunnel，并只在 Cloudflare Access 后面发布：

```yaml
# ~/.cloudflared/config.yml 示例
tunnel: <TUNNEL-UUID>
credentials-file: /etc/cloudflared/<TUNNEL-UUID>.json
ingress:
  - hostname: guard.example.com
    service: http://127.0.0.1:8790
  - service: http_status:404
```

1. 在 Cloudflare Zero Trust → Access → Applications 创建 Self-hosted 应用，域名填 `guard.example.com`，策略限定为你自己的邮箱（OTP / 身份提供商）；
2. 安装时加 `--public-origin https://guard.example.com`（或编辑 `/etc/cf-guard/web.env` 写入 `CF_GUARD_PUBLIC_ORIGIN=https://guard.example.com` 后 `sudo systemctl restart cf-guard-web.service`）；
3. **不要**给 8790 端口做公网端口转发或 Nginx 裸反代；只让 Tunnel + Access 访问它。

> 面板功能：自动/观察模式开关、Bot Fight Mode 联动开关、阈值滑块、修改后 TOML 预览、保存/重置/复制、30 秒自动刷新状态；底部「Cloudflare 防护加固」卡片可勾选加固项（1–6）、查看每项实时状态徽章（已满足 / 部分 / 未设置 / 未知）、「预览更改」（dry-run）、「应用所选」、「关闭 Bot Fight Mode」（第 6 项的反向操作）、「删除 [cf-guard] 规则」与刷新加固状态。有未保存修改时刷新不会覆盖表单。
>
> 注意：加固卡片的应用/删除会真实修改 Cloudflare 上的设置与规则，面板本身请务必只经 SSH 隧道、Cloudflare Tunnel + Access 或内网访问，不要暴露公网。

---

## 它是怎么工作的

每次 `cf-guard.timer` 触发 `cf_guard.py`：

1. `GET /zones/{zone_id}/settings/security_level` 读取当前级别；
2. `GET /zones/{zone_id}/bot_management` 读取 `fight_mode` / `enable_js`（失败会降级为 `None`，不影响 UAM 判定）；
3. 用 `POST /graphql` 一次查询取：
   - 最近 `window_minutes` 的 `httpRequestsAdaptiveGroups`；
   - 此前 `baseline_minutes` 的同一份数据作基线；
   - 按 `cacheStatus` / `edgeResponseStatus` 分组，并按 `count × avg.sampleInterval` 还原采样量；
4. 源站请求 = `cacheStatus` 不是 `hit`/`stale` 的请求；5xx = `edgeResponseStatus` 为 500–599；
5. 用纯函数 `evaluate()` 算是否命中，`decide()` 状态机更新连续计数/归属状态；
6. 只有满足动作条件且 `dry_run=false` 才调用 Cloudflare API：
   - 开启：`PATCH security_level = under_attack`；若 `auto_bot_fight_mode=true`，再 `PUT bot_management {"fight_mode": true, "enable_js": true}`；
   - 恢复：先还原 BFM（若 `bfm_owned`），再 `PATCH` 回攻击前记录的安全级别；
7. 写 `/var/lib/cf-guard/state.json`（600）并输出一行 JSON 日志。

安全/归属原则：

- 不是自己打开的 UAM（当前 `owned=false` 且实际已是 `under_attack`）：**永不自动关闭**，并冷却 `manual_override_cooldown_minutes`；
- 自己 owns 的 UAM 被别人改成非 `under_attack`：立即释放所有权并进入冷却；
- 自己 owns 的 BFM 被人手动改过：尊重手动设置，不再抢控制；
- `dry_run=true`：不发送任何 PATCH/PUT，只记录 `would_enable`；
- flock 防止 timer 重入；配置/状态原子替换；不读取或输出凭据内容到日志/面板。

### 常用只读命令

```bash
sudo cf-guard --status                     # 当前 Cloudflare 设置 + 最近状态
sudo cf-guard --status-metrics             # 附带最近/基线实时流量（会调用 GraphQL）
sudo cf-guard --config /etc/cf-guard/config.toml --status-metrics

sudo journalctl -u cf-guard -n 50 --no-pager
sudo journalctl -u cf-guard-web -n 30 --no-pager
sudo systemctl list-timers cf-guard.timer
```

日志是 JSON Lines，关键字段：`event=check`、`dry_run`、`actual_mode`、`triggered`、`reason`、`origin_per_min`、`baseline_origin_per_min`、`error_ratio`、`decision`、`action`、`bfm_action`、`owned`、`bfm_owned`。

---

## 手动安装（不想用安装脚本）

安装脚本做的事情完全透明，也可以手动完成（以下为默认路径）：

```bash
# 1) 程序与页面
sudo install -d -m 755 /opt/cf-guard /opt/cf-guard/web /usr/local/bin
sudo install -m 755 cf_guard.py cf_guard_web.py /opt/cf-guard/
sudo install -m 644 web/index.html /opt/cf-guard/web/index.html
sudo ln -sfn /opt/cf-guard/cf_guard.py /usr/local/bin/cf-guard

# 2) 配置目录
sudo install -d -m 700 /etc/cf-guard /var/lib/cf-guard
sudo cp config.example.toml /etc/cf-guard/config.toml
sudo chmod 600 /etc/cf-guard/config.toml
# 编辑 /etc/cf-guard/config.toml：替换 zone_id；保持 dry_run=true 起步

# 3) 凭据（600，只包含一行 api_token = "..."）
sudo sh -c 'printf "api_token = \"%s\"\n" "YOUR_SCOPED_TOKEN" > /etc/cf-guard/cloudflare.ini'
sudo chmod 600 /etc/cf-guard/cloudflare.ini

# 4) systemd
sudo install -m 644 systemd/cf-guard.service systemd/cf-guard.timer systemd/cf-guard-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cf-guard.timer
sudo systemctl enable --now cf-guard-web.service

# 5) 验证
sudo cf-guard --status-metrics
sudo journalctl -u cf-guard -n 20 --no-pager
```

需要自定义目录时，systemd unit 里路径是默认固定值，请相应修改 unit 文件或直接用安装脚本的 `--lib-dir/--config-dir/--state-dir` + `--no-systemd`（仅测试/打包场景）。

---

## 升级与卸载

### 升级

```bash
cd cf-guard
git pull
sudo ./scripts/install.sh            # 保留 /etc/cf-guard 配置与凭据
```

脚本会替换 `/opt/cf-guard/` 下的代码/页面、更新 systemd 单位并重启 Web 服务；如果你之前应用过 Cloudflare 加固，会再次列出加固项（默认沿用上次选择），回车即可补齐差异或重跑 `cf_hardening.py`。若要重新生成凭证/配置：`sudo ./scripts/install.sh --force`（会先备份旧文件）。

### 卸载

```bash
sudo systemctl disable --now cf-guard.timer cf-guard-web.service cf-guard.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/cf-guard.service /etc/systemd/system/cf-guard.timer /etc/systemd/system/cf-guard-web.service
sudo systemctl daemon-reload
sudo rm -rf /opt/cf-guard /usr/local/bin/cf-guard

# 确认不再需要后，再删除配置（含 Cloudflare token!）与状态：
# sudo rm -rf /etc/cf-guard /var/lib/cf-guard
```

---

## 故障排查 FAQ

**安装时提示需要 Python 3.11+ / `No module named tomllib`**

系统 Python 太旧。Debian/Ubuntu：`sudo apt update && sudo apt install python3`；确认 `python3 --version` ≥ 3.11。安装脚本本身要求 root，但不需要 pip 或虚拟环境。

**`Cloudflare API 验证失败`（401/403/10000 等）**

按顺序检查：

1. `--zone-id` 是 32 位十六进制，不是域名、不是 Account ID；
2. Token 权限包含 `Zone → Zone Settings → Edit`、`Zone → Analytics → Read`、`Zone → Bot Management → Edit`（或 Read）；要应用加固项 3/4/5 还需 `Zone → Zone WAF → Edit`；
3. Token 的 Zone Resources 包含这个域名；
4. Token 没被撤销/过期；凭证文件是 `api_token = "..."` 且没有 BOM/多余字符；
5. 手动验证：`sudo cf-guard --status-metrics` 看具体错误。

如果只是排查安装，可先 `--skip-verify`，但服务在凭据修正前不会正常工作。

**加固项报权限不足 / 额度已满 / 想撤销**

- `FAIL … HTTP 400: 9106: Authentication failed` / `403` / `10000`：Token 缺少对应权限 —— 项 1/2 要 `Zone Settings: Edit`；项 3/4/5 要 `Zone → Zone WAF → Edit`；项 6 要 `Zone → Bot Management → Edit`。改好 Token 后重跑 `install.sh` 或 `cf_hardening.py --config … --items …`（幂等，已完成的项不会重复写）即可补齐；本地服务安装不受影响。
- 新增 WAF/速率限制规则失败，错误里提到 quota / 额度：Cloudflare **Free 套餐自定义 WAF 规则与速率限制各只有 1 条额度**。如果 zone 里已有一条不是 `[cf-guard]` 标记的规则，脚本不会替换它；请到 Cloudflare 控制台（Security → WAF）删除/合并那条规则后重跑，或跳过该项。
- 想撤销：`sudo python3 /opt/cf-guard/cf_hardening.py --config /etc/cf-guard/config.toml --remove` 只删除带 `[cf-guard]` 标记的 WAF / 速率限制规则；zone settings（HTTPS/HSTS 等）请在控制台手动改回（或参考 `--dry-run` 输出里的原值）。
- `--dry-run` 显示 `WOULD ADD` 但实际应用失败：多半是额度问题（Free 1 条已被占用）或 Token 缺 `Zone WAF:Edit`，看实际错误内容。

**不需要 Bot Fight Mode，但它读取为 `未知` 或没有自动开启**

本程序会忽略 BFM 读取/写入失败（只影响 BFM，不影响 UAM）。检查 token 的 Bot Management 权限；或在 `/etc/cf-guard/config.toml` 设 `auto_bot_fight_mode = false`。

**面板打不开 / 403 请求来源校验失败**

- 面板只监听 `127.0.0.1:8790`，请用 SSH 隧道或 Cloudflare Tunnel；不要直接公网暴露；
- `POST /api/config` 需要浏览器 `Origin` 等于 `--public-origin` 或与 `Host` 匹配；如果你通过 `https://guard.example.com` 访问，确保 `/etc/cf-guard/web.env` 中 `CF_GUARD_PUBLIC_ORIGIN=https://guard.example.com`（无尾斜杠）并重启 `cf-guard-web.service`；
- 反向代理必须保留原始 `Host` 头（Cloudflare Tunnel 会保留）。

**Timer 正常但日志没有 `check` / 没有把 UAM 打开**

- `sudo systemctl list-timers cf-guard.timer` 看下次触发；
- `sudo journalctl -u cf-guard -n 50 --no-pager`；
- `dry_run` 仍为 `true`；
- 未命中阈值：看 `origin_per_min`、`baseline_origin_per_min`、`error_ratio`；修改后最多等 60 秒；
- 人工在 Cloudflare 改过安全级别 → 脚本会让出控制并冷却 120 分钟（`manual_override_cooldown`），这是预期行为；
- 大量缓存命中不会计入到源站请求（设计如此）。

**UAM 一直不关闭 / 关不掉**

- 脚本只会关闭它自己开启的 UAM（`owned=true`）；外部开启的永远不会被自动关闭，请在 Cloudflare 手动关；
- 需要保持至少 `min_uam_minutes` 且连续 `normal_checks` 次正常才会自动恢复；源站压力没降下来之前保持 UAM 是安全设计，不要急着强关。

**防火墙 / 源站被绕过**

本工具不修改防火墙。建议只让 Cloudflare IP 段访问源站 80/443，并隐藏源站 IP（如 Cloudflare Tunnel）。如果你的域名历史解析记录泄露了源站 IP，Cloudflare 被绕过时本工具也无能为力。

---

## 安全说明

- 仓库不含任何真实域名、Zone ID、IP、Token、Cookie 或用户数据；示例统一使用保留域名 `example.com` 与占位符（如 `0123...cdef`）。
- 凭据保存在 `/etc/cf-guard/cloudflare.ini`（600），配置文件 `config.toml`（600），状态 `state.json`（600）；Web 后端从不向浏览器或日志返回凭据内容（`/api/hardening` 端点会读取该凭据文件调用 Cloudflare API，与 `cf_guard.py` 相同）；
- 服务以 root 运行以写入状态和调用 `systemctl` 管理的本机配置，但启用了 systemd 沙箱（`ProtectSystem=strict`、`NoNewPrivileges`、`RestrictAddressFamilies`、空 `CapabilityBoundingSet` 等）；
- **请优先使用 scoped API Token**，按 Zone 限定权限与资源；如果曾把 Global Key 写进脚本/仓库/截图，立即到 Cloudflare 轮换；
- 可选加固 `cf_hardening.py` 只写 README 第 5 节列出的 zone settings 与 description 以 `[cf-guard]` 开头的规则；不改 DNS / `ssl` 模式 / `security_level`，不动其它规则；`/etc/cf-guard/hardening.json`（600）只记录所选编号与结果，不含凭据；`--remove` 只删除 `[cf-guard]` 规则；
- 如果发现安全问题，请通过本仓库 GitHub Security Advisories 私下报告，不要直接公开 issue。

---

## 开发与测试

```bash
git clone https://github.com/izyw/cf-guard.git
cd cf-guard

# 51 个单元测试（含 BFM 联动状态机、Cloudflare 加固规划/状态与 /api/hardening 端点，不访问网络）
python3 -m unittest discover -s tests -v

# 语法检查
python3 -m py_compile cf_guard.py cf_guard_web.py scripts/cf_hardening.py scripts/simulate_attack.py tests/test_cf_guard.py tests/test_cf_guard_web.py tests/test_cf_hardening.py
bash -n scripts/install.sh

# 本地起一个隔离 Web 后端（示例，使用临时/已有配置）
python3 cf_guard_web.py --config /etc/cf-guard/config.toml --state-dir /var/lib/cf-guard --html web/index.html --public-origin http://127.0.0.1:8790 --port 8790
```

仓库结构：

```text
cf-guard/
├── cf_guard.py                 # 核心检测/状态机/Cloudflare API 客户端
├── cf_guard_web.py             # 回环 Web 面板后端
├── config.example.toml         # 配置模板（占位 Zone ID）
├── web/index.html              # 独立面板前端（无外部依赖）
├── systemd/
│   ├── cf-guard.service
│   ├── cf-guard.timer
│   └── cf-guard-web.service
├── scripts/
│   ├── install.sh              # 安装/升级脚本（交互式；含可选 Cloudflare 加固步骤）
│   ├── cf_hardening.py         # 可选 Cloudflare 防护加固（幂等，安装脚本调用 / 可单独运行）
│   └── simulate_attack.py      # 阈值/攻击规模仿真（无网络）
├── tests/
│   ├── test_cf_guard.py
│   ├── test_cf_guard_web.py
│   └── test_cf_hardening.py
├── .github/workflows/ci.yml    # Python 3.11/3.12/3.13 单测
├── LICENSE (MIT)
└── README.md
```

CI 在 Python 3.11、3.12、3.13 上运行同一套 51 个单元测试与语法检查。

---

## 英文速览（English Quick Start）

`cf-guard` is a small self-hosted daemon that watches Cloudflare HTTP analytics and automatically enables **Under Attack Mode** (and optionally **Bot Fight Mode + JavaScript Detections**) when origin request volume or 5xx ratio exceeds your thresholds. It restores the previous settings afterwards, respects manual changes, and defaults to a safe `dry_run` mode.

Requirements: Linux + systemd, Python 3.11+ (stdlib only), a Cloudflare zone on any plan. Recommended API token permissions: `Zone → Zone Settings → Edit`, `Zone → Analytics → Read`, `Zone → Bot Management → Edit`; add `Zone → Zone WAF → Edit` if you pick the optional hardening items 3/4/5 during install.

```bash
git clone https://github.com/izyw/cf-guard.git
cd cf-guard
sudo ./scripts/install.sh --public-origin https://guard.example.com
# interactive prompts: Zone ID + API token, then optional Cloudflare hardening (1,2,3,4 recommended, previewed first)
# non-interactive: add --cf-hardening 1,2,3,4 (or none)
# then edit /etc/cf-guard/config.toml: set dry_run = false after observing logs
```

The web panel binds to `127.0.0.1:8790` only; expose it through an SSH tunnel or Cloudflare Tunnel + Access, never directly. See the Chinese sections above for configuration details, threshold tuning, manual installation, troubleshooting, and security notes.

---

## License

[MIT](LICENSE) © 2026 izyw. Not affiliated with Cloudflare, Inc. Cloudflare and Under Attack Mode are trademarks of Cloudflare, Inc.
