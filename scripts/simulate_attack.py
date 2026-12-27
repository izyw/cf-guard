#!/usr/bin/env python3
"""Dry simulation of cf-guard thresholds (no network, no Cloudflare changes).

Uses the real evaluate()/decide() functions from cf_guard.py with 1-minute ticks
and a 5-minute sliding window (sum of the last 5 one-minute buckets).
"""
import importlib.util
from pathlib import Path
from collections import deque

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / 'cf_guard.py'
spec = importlib.util.spec_from_file_location('cf_guard', SRC)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

CFG = {
    'dry_run': False,
    'auto_bot_fight_mode': True,
    'window_minutes': 5,
    'baseline_minutes': 60,
    'min_origin_requests': 120,
    'origin_multiplier': 5.0,
    'min_error_requests': 10,
    'error_ratio': 0.2,
    'sustain_checks': 3,
    'normal_checks': 5,
    'min_uam_minutes': 10,
    'manual_override_cooldown_minutes': 120,
}


def simulate(baseline_pm, origin_buckets, error_buckets=None, total_buckets=None, max_minutes=30):
    """Return minute at which decide() returns enable, or None."""
    if error_buckets is None:
        error_buckets = [0] * len(origin_buckets)
    if total_buckets is None:
        total_buckets = [max(o, 0) for o in origin_buckets]
    state = g.default_state()
    q_o, q_e, q_t = deque(maxlen=5), deque(maxlen=5), deque(maxlen=5)
    for minute in range(max_minutes):
        i = minute if minute < len(origin_buckets) else len(origin_buckets) - 1
        q_o.append(origin_buckets[i] if minute < len(origin_buckets) else 0)
        q_e.append(error_buckets[i] if minute < len(error_buckets) else 0)
        q_t.append(total_buckets[i] if minute < len(total_buckets) else 0)
        recent_o, recent_e, recent_t = sum(q_o), sum(q_e), sum(q_t)
        metrics = {
            'window_minutes': 5,
            'baseline_minutes': 60,
            'recent': {'requests': recent_t, 'origin_requests': recent_o, 'errors_5xx': recent_e},
            'baseline': {'requests': baseline_pm * 60, 'origin_requests': baseline_pm * 60, 'errors_5xx': 0},
        }
        ev = g.evaluate(metrics, CFG)
        state, action = g.decide(state, 'medium', ev['triggered'], minute * 60, CFG)
        if action and action.get('type') == 'enable':
            return minute + 1
    return None


print('== threshold math ==')
for b in (0.7, 2.0, 5.5):
    print(f'baseline {b}/min: origin needs in 5m = max(60, 5*{b}*5) = {max(60, 5*b*5):.1f}')

print('\n== A. one-minute burst then no traffic (origin requests in minute 1) ==')
print('baseline\\burst\t30\t60\t80\t100\t120\t140\t160\t200')
for b in (0.7, 2.0, 5.5):
    row = []
    for n in (30, 60, 80, 100, 120, 140, 160, 200):
        result = simulate(b, [n], max_minutes=10)
        row.append('—' if result is None else f'{result}m')
    print(f'{b}/min\t\t' + '\t'.join(row))

print('\n== B. steady origin requests/min (enable minute; — = never in 20 min) ==')
print('baseline\\rate\t8\t10\t12\t15\t20\t24\t30\t40\t60')
for b in (0.7, 2.0, 5.5):
    row = []
    for r in (8, 10, 12, 15, 20, 24, 30, 40, 60):
        result = simulate(b, [r] * 20, max_minutes=20)
        row.append('—' if result is None else f'{result}m')
    print(f'{b}/min\t\t' + '\t'.join(row))

print('\n== C. sustained 5xx surge (total req/min, 5xx/min, steady) ==')
for total, err in ((50, 9), (50, 10), (50, 11), (100, 20), (100, 21), (30, 6), (30, 7), (200, 40)):
    err_b = [err] * 20
    tot_b = [total] * 20
    result = simulate(1.0, [0] * 20, error_buckets=err_b, total_buckets=tot_b, max_minutes=20)
    print(f'total {total}/min, 5xx {err}/min (ratio {err/total:.2f}): ' + ('never' if result is None else f'enable at minute {result}'))

print('\n== D. one-minute 5xx burst then normal 60 total req/min (errors only in minute 1) ==')
for err in (5, 10, 12, 20, 30, 36, 40, 50, 60):
    result = simulate(1.0, [0] * 20, error_buckets=[err] + [0] * 19, total_buckets=[60] * 20, max_minutes=10)
    print(f'minute1 total=60 5xx={err} (ratio {err/60:.2f}), then normal 60/min: ' + ('never' if result is None else f'enable at minute {result}'))
