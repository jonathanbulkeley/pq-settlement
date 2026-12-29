#!/usr/bin/env python3
"""Draft 10.1: the old cohort against a slow, biggest-first attacker (model/DRAFT10_1.md).

Corrections to draft 10 (draft10_studies.py, kept unchanged): the tail includes the census's largest
output of 3,233 BTC; same-day escrows settle in the attacker's break order (largest first), with
smallest-first as the opposite bound; peak days, tail delays and outputs per day are reported.

Working assumptions: the coins that matter are the old cohort (outputs ten years or older at the
trigger), and attacks are slow for four years, if they happen at all, then accelerate; the attacker
always breaks the largest coins first.

Coins, shaped from the census at block 981,699 (docs/CENSUS_REFERENCE.md):
  patoshi   20,400 outputs of 50 BTC, no owner response;
  other50   13,000 outputs of 50 BTC;
  tail       1,500 outputs: one of 3,233 BTC plus 1,499 truncated-Pareto outputs from 50 BTC,
             190,000 BTC in all.
A fraction of the other50 and tail outputs have a living owner who acts on the trigger: an E3
commitment (a spend, under the freeze) after a response time taken from deterministic exponential
quantiles with a 30-day mean (owner_response.response_days); there is no random sampling.
Attack rate: none, 1 or 10 keys a day for the first four years after the trigger, then 100 a day.
"""
import csv
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scenario_model as m
from owner_response import response_days

SLOW_YEARS, FAST_RATE, MEAN_DAYS, REACT_DAYS = 4, 100.0, 30.0, 1.0
RAMP, L_DAYS = 2, 2 * 365
LIVE = (0.05, 0.10, 0.20)
SLOW_RATES = (0.0, 1.0, 10.0)
YEARS = (1, 2, 3, 4, 5, 6, 8, 10)
POLICIES = (("es8_today", None, 0), ("no_ceiling", 10_000, 0), ("share_s0_20", 10_000, 2_000),
            ("ceiling_75", 7_500, 0), ("ceiling_50", 5_000, 0), ("ceiling_25", 2_500, 0),
            ("freeze_sunset_before", None, 0), ("freeze_sunset_after_2y", None, 0))


TAIL_N, TAIL_LO, TAIL_MAX, TAIL_TOTAL = 1_500, 50.0, 3_233.0, 190_000.0


def _pareto_q(n, lo, hi, alpha):
    return [lo / (1 - ((i + 0.5) / n) * (1 - (lo / hi) ** alpha)) ** (1 / alpha) for i in range(n)]


def tail_sizes(n=TAIL_N, lo=TAIL_LO, top=TAIL_MAX, total=TAIL_TOTAL):
    """The census's largest output exactly, plus n-1 deterministic truncated-Pareto quantiles on
    [lo, top] whose shape alpha is solved by bisection so that the n outputs total `total` exactly
    up to float rounding; no rescaling, so no output exceeds `top`."""
    rest = total - top
    a_lo, a_hi = 0.05, 20.0                     # total falls as alpha rises
    for _ in range(200):
        a = (a_lo + a_hi) / 2
        if sum(_pareto_q(n - 1, lo, top, a)) > rest:
            a_lo = a
        else:
            a_hi = a
    q = _pareto_q(n - 1, lo, top, (a_lo + a_hi) / 2)
    q[-1] += rest - sum(q)                      # absorb the bisection residue (well under 1e-6 BTC)
    return q + [top]


def build(live):
    coins = [m.Coin(50.0, "B") for _ in range(20_400)]                      # patoshi
    for group in ([50.0] * 13_000, tail_sizes()):
        n_live = round(len(group) * live)
        step = len(group) / n_live if n_live else math.inf
        live_idx = {int(k * step) for k in range(n_live)} if n_live else set()
        for i, amt in enumerate(group):
            coins.append(m.Coin(amt, "A" if i in live_idx else "B"))
    owners = [c for c in coins if c.pop == "A"]
    for c, d in zip(owners, response_days(len(owners), MEAN_DAYS)):
        c.strat = "e3_prompt"
        c.own_day = d
    for r, c in enumerate(sorted(coins, key=lambda c: -c.amount)):       # biggest first; stable within 50s
        c.rank = r
    return coins


def settle_ordered(coins, cap, order):
    """m.settle breaks same-day ties by list position, so the list is put in the intended order first:
    'attack' = break order (largest first), 'smallest_first' = the reverse."""
    ordered = sorted(coins, key=lambda c: c.rank, reverse=(order == "smallest_first"))
    return m.settle(ordered, cap, "fifo")


def break_day(rank, slow_rate):
    """Day the rank-th key is broken: slow_rate a day for SLOW_YEARS, then FAST_RATE a day."""
    slow_days = SLOW_YEARS * 365
    n_slow = slow_rate * slow_days
    if rank < n_slow:
        return rank / slow_rate
    return slow_days + (rank - n_slow) / FAST_RATE


def resolve_coin(c, policy, strategy, slow_rate):
    t_b = break_day(c.rank, slow_rate)
    acts = []
    if c.pop == "A":
        acts.append(("owner", "E3", c.own_day))
    if policy == "es8_today":
        acts.append(("attacker", "E5", t_b))
    elif strategy == "burst":
        acts.append(("attacker", "E5", max(t_b, L_DAYS)))
    else:                                                                   # insured
        own_spend = c.own_day + m.K_DAYS if c.pop == "A" else math.inf
        challenge = own_spend + REACT_DAYS if own_spend < L_DAYS else math.inf
        acts.append(("attacker", "E3", t_b, max(challenge, t_b + m.K_DAYS)))
        acts.append(("attacker", "E5", max(t_b, L_DAYS)))
    r = m.resolve(acts)
    if r is None:
        c.winner = "unclaimed"
    else:
        c.winner, c.kind, c.grade_day, c.escrow_day = r


def run_es8(live, slow_rate, policy, smax, s0, strategy, cap, order="attack"):
    coins = build(live)
    for c in coins:
        resolve_coin(c, policy, strategy, slow_rate)
    mb, md = settle_ordered(coins, cap, order)
    shared = policy != "es8_today"
    by_year = {y: dict(att=0.0, own=0.0, burn=0.0) for y in YEARS}
    tot = dict(att=0.0, own=0.0, burn=0.0, unsettled=0.0)
    for c in coins:
        if c.winner not in ("owner", "attacker") or c.settle_day > m.HORIZON:
            tot["unsettled"] += c.amount
            continue
        f = m.share_bps(c.grade_day, s0, smax, RAMP) / 10_000 if shared else 1.0
        paid, burn = c.amount * f, c.amount * (1 - f)
        key = "att" if c.winner == "attacker" else "own"
        tot[key] += paid; tot["burn"] += burn
        for y in YEARS:
            if c.settle_day <= y * 365:
                by_year[y][key] += paid; by_year[y]["burn"] += burn
    owned = sum(c.amount for c in coins if c.pop == "A")
    esc = [c for c in coins if c.winner in ("owner", "attacker")]
    tail = [c for c in esc if c.amount > TAIL_LO]
    per_day = {}
    for c in esc:
        per_day[c.settle_day] = per_day.get(c.settle_day, 0) + 1
    extra = dict(tail_max_delay=max((c.settle_day - math.ceil(c.escrow_day + m.W_DAYS) for c in tail), default=0),
                 last_settle_day=max((c.settle_day for c in esc), default=0),
                 max_outputs_per_day=max(per_day.values(), default=0))
    return tot, by_year, owned, md, extra


def run_freeze(live, slow_rate, policy):
    """Freeze: sunset at the trigger ('before') or two years after it; spends before it are final."""
    coins = build(live)
    sunset = 0.0 if policy == "freeze_sunset_before" else 2 * 365.0
    by_year = {y: dict(att=0.0, own=0.0, burn=0.0) for y in YEARS}
    tot = dict(att=0.0, own=0.0, burn=0.0, unsettled=0.0)
    for c in coins:
        t_b = break_day(c.rank, slow_rate)
        t_o = c.own_day if c.pop == "A" else math.inf
        if min(t_b, t_o) < sunset:
            key, t = ("own", t_o) if t_o < t_b else ("att", t_b)
            tot[key] += c.amount
            for y in YEARS:
                if t <= y * 365:
                    by_year[y][key] += c.amount
        elif c.pop == "A":
            got = c.amount * m.ZK_FRACTION                                  # seed-proof recovery after the sunset
            tot["own"] += got; tot["unsettled"] += c.amount - got
            for y in YEARS:
                by_year[y]["own"] += got
        else:
            tot["unsettled"] += c.amount
    owned = sum(c.amount for c in coins if c.pop == "A")
    return tot, by_year, owned, None, dict(tail_max_delay="", last_settle_day="", max_outputs_per_day="")


def main(out_path):
    rows = []
    for live in LIVE:
        for slow_rate in SLOW_RATES:
            for policy, smax, s0 in POLICIES:
                if policy.startswith("freeze"):
                    variants = [("immediate", None)]
                elif policy == "es8_today":
                    variants = [("immediate", None), ("immediate", 50.0)]
                else:
                    variants = [(st, cap) for st in ("burst", "insured") for cap in (None, 50.0)]
                results = []
                for strategy, cap in variants:
                    orders = ("attack", "smallest_first") if cap else ("attack",)   # order matters only under a cap
                    for order in orders:
                        if policy.startswith("freeze"):
                            res = run_freeze(live, slow_rate, policy)
                        else:
                            res = run_es8(live, slow_rate, policy, smax, s0, strategy, cap, order)
                        results.append((strategy, cap, order, res))
                # under a share the attacker picks the strategy with the larger total take (cap does not change amounts)
                if policy not in ("es8_today",) and not policy.startswith("freeze"):
                    best = max(("burst", "insured"), key=lambda st: next(r[3][0]["att"] for r in results if r[0] == st and r[1] is None))
                else:
                    best = "immediate"
                for strategy, cap, order, (tot, by_year, owned, md, extra) in results:
                    row = dict(live=live, slow_rate=slow_rate, policy=policy, strategy=strategy,
                               cap=cap if cap else "none", queue=order if cap else "", chosen=int(strategy == best),
                               attacker_btc=round(tot["att"]), owner_btc=round(tot["own"]),
                               owner_pct=round(100 * tot["own"] / owned, 1) if owned else "",
                               burned_btc=round(tot["burn"]), frozen_or_unsettled_btc=round(tot["unsettled"]),
                               peak_day_btc=round(md) if md is not None else "", **extra)
                    for y in YEARS:
                        row[f"att_y{y}"] = round(by_year[y]["att"])
                    rows.append(row)
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"{len(rows)} rows -> {out_path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "model/draft10_1.csv")
