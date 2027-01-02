# Changelog

## v1.1.0 — 2027-01-02

Optional Cloudflare hardening (install-time), idempotent installer, and Web panel controls for hardening.

- **Optional Cloudflare hardening** (`scripts/cf_hardening.py`, also installed as `/opt/cf-guard/cf_hardening.py`): six items — (1) HTTPS/TLS baseline (`always_use_https`, `automatic_https_rewrites`, `min_tls_version=1.2`, `tls_1_3`), (2) HSTS + `nosniff` security header, (3) WAF custom rule blocking sensitive probe paths (`.env*` variants, `.git/.svn/.hg`, `/phpmyadmin`, `/wp-login.php`, `/xmlrpc.php`, `/phpinfo`, `/cgi-bin`, `/actuator`, `/server-status`, `/_profiler`, `/.config/gcloud`, `/vendor/phpunit`, cloud credential JSON files…), (4) rate limiting rule (30 req / 10 s per IP on `/admin`, `/api/`, `/search`, `/login`, `/comment`), (5) extra WordPress/PHP probes (`/wp-*`, `/wordpress`, `*.php`; only for non-WP/PHP sites), (6) Bot Fight Mode + JavaScript Detections. Uses Cloudflare expressions that are actually supported (`lower`/`starts_with`/`ends_with`, no `contains()`), respects Free-plan limits (`period=10`, `characteristics=[cf.colo.id, ip.src]`, one rule per phase) and never replaces rules it does not own.
- **Safe & idempotent by design**: read-before-write (satisfied settings/rules are left alone), only modifies the listed zone settings and rules whose description starts with `[cf-guard]`, never touches DNS / `ssl` mode / `security_level` / other rules, quota or permission failures are reported without aborting the install, `--dry-run` previews without writing, `--remove` deletes only `[cf-guard]` rules. Last selection is stored in `/etc/cf-guard/hardening.json` (600, no credentials).
- **Installer** (`scripts/install.sh`): after credential verification it offers the hardening items interactively (default `1,2,3,4`, previewed with `--dry-run` before confirmation, `none` skips); non-interactive flags `--cf-hardening ITEMS`, `--cf-hardening-dry-run`, `--no-cf-hardening`. Rerunning the installer after any interruption keeps existing config/credentials, recognises already-applied items (0 changes) and completes the remaining steps.
- **Web panel** (`cf_guard_web.py` + `web/index.html`): new "Cloudflare 防护加固" card with checkboxes for items 1–6, live per-item status badges (applied / partial / missing / unknown), **Preview changes** (dry-run), **Apply selected**, **Remove [cf-guard] rules**, refresh, and full text output. New endpoints `GET /api/hardening` (items + saved selection + live status) and `POST /api/hardening` (`preview` / `apply` / `remove`), guarded by the same `X-CF-Guard-Request: 1` + Origin checks and a single-flight lock; credentials are never returned to the browser.
- **Reverse Bot Fight Mode**: item 6 can be turned back off — Web panel button "关闭 Bot Fight Mode" (`POST /api/hardening {"action":"bot_off"}`) and CLI `cf_hardening.py --bot-fight off` (or `on`); idempotent, removes `6` from `hardening.json` and item 6 status goes back to "missing".
- Docs/FAQ: token permission `Zone → Zone WAF → Edit` for items 3/4/5, quota/permission/rollback troubleshooting, security notes.
- Tests: 51 unit tests (hardening planning/idempotency/remove, bot-fight on/off toggle, zone inspection states, `/api/hardening` HTTP tests with a fake Cloudflare API, payload validation); CI syntax checks include the new files.

## v1.0.0 — 2026-12-27

First public release.

- Automatic Cloudflare Under Attack Mode guard based on GraphQL `httpRequestsAdaptiveGroups` (origin request rate vs 60-minute baseline, plus 5xx volume/ratio).
- Optional Bot Fight Mode + JavaScript Detections linkage (minimal Free-plan API payload; restores previous `fight_mode` / `enable_js` state).
- Safe ownership state machine: respects manual Cloudflare changes, only restores modes it enabled, dry-run mode, flock and atomic state/config writes.
- Loopback-only web settings panel with responsive dark UI, dynamic status, TOML preview, save/reset/copy and 30-second auto refresh.
- Generic `scripts/install.sh` installer (interactive or non-interactive, scoped API token, systemd units, API preflight verification) and hardened systemd units.
- 29 unit tests covering thresholds, sampling, state machine, BFM flows and web validation; attack-scale simulator.
- MIT license.
