# Changelog

## v1.0.0 — 2026-12-27

First public release.

- Automatic Cloudflare Under Attack Mode guard based on GraphQL `httpRequestsAdaptiveGroups` (origin request rate vs 60-minute baseline, plus 5xx volume/ratio).
- Optional Bot Fight Mode + JavaScript Detections linkage (minimal Free-plan API payload; restores previous `fight_mode` / `enable_js` state).
- Safe ownership state machine: respects manual Cloudflare changes, only restores modes it enabled, dry-run mode, flock and atomic state/config writes.
- Loopback-only web settings panel with responsive dark UI, dynamic status, TOML preview, save/reset/copy and 30-second auto refresh.
- Generic `scripts/install.sh` installer (interactive or non-interactive, scoped API token, systemd units, API preflight verification) and hardened systemd units.
- 29 unit tests covering thresholds, sampling, state machine, BFM flows and web validation; attack-scale simulator.
- MIT license.
