#!/usr/bin/env python3
"""Draft 10.3: the census's ten-year cohort, key by key; block-level settlement metrics, owner
placement sensitivity and output-size sensitivity (model/DRAFT10_3.md).

Population, attacker and policies are draft 10.2's (draft10_2_studies.py, kept unchanged). New here:
  - Settlement reports blocks per day (from scenario_model.settle's stats), the largest block value
    and the largest daily value, and every capped run asserts the 144-block limit.
  - The cap is SETTLEMENT_CAP.md option 1: settlement inputs are packed into blocks up to C = 50 BTC,
    and an input above C settles alone in its own block. It is a packing threshold with a one-input
    exception, not a hard bound on value per block.
  - Living-owner placement: "stress" (draft 10.2: even spacing from the largest key, response times in
    the interleaved quantile order, so the largest key is a living owner responding first), "midpoint"
    (even spacing offset by half a step, so the largest key is dormant), and "random" (a seeded
    random choice of living keys and a seeded random assignment of the response quantiles).
  - Output sizes within a multi-output key: "even" (draft 10.2), "skewed" (geometric, each output half
    the one before), "concentrated" (one output holds 90%, the rest share 10% evenly).
  - Keys under 1 BTC: the bin-mean estimate of what the attacker reaches, and a strict upper bound
    using each bin's upper limit and total.
"""
import csv
import math
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scenario_model as m
from owner_response import response_days
import draft10_1_studies as d1
import draft10_2_studies as d2

KEYS, REMAINDER = d2.KEYS, d2.REMAINDER
LIVE, SLOW_RATES, YEARS, POLICIES = d2.LIVE, d2.SLOW_RATES, d2.YEARS, d2.POLICIES
CAP = 50.0
PLACEMENTS = ("stress", "midpoint")
SPLITS = ("even", "skewed", "concentrated")
SEEDS = range(100)
RANDOM_POLICIES = (("es8_today", None, 0), ("share_s0_20", 10_000, 2_000), ("ceiling_50", 5_000, 0))
REM_BIN_HI = {"a<0.01": 0.01, "b0.01-0.1": 0.1, "c0.1-1": 1.0}


def build(live, placement="stress", seed=None):
    coins = []
    n_pat = 0
    for i, k in enumerate(KEYS):
        c = m.Coin(k["btc"], "B")
        c.n_out, c.cls, c.idx = k["n"], k["cls"], i
        c.patoshi = (k["cls"] == "p2pk" and k["n"] == 1 and k.get("bin") == "exact50xn" and n_pat < d2.PATOSHI_KEYS)
        n_pat += c.patoshi
        coins.append(c)
    order = sorted(coins, key=lambda c: (-c.amount, 0 if c.patoshi else 1, c.idx))
    for r, c in enumerate(order):
        c.rank = r
    others = [c for c in order if not c.patoshi]
    n_live = round(len(others) * live)
    days = response_days(n_live, d1.MEAN_DAYS)
    if placement == "random":
        rng = random.Random(seed)
        chosen = sorted(rng.sample(range(len(others)), n_live))
        rng.shuffle(days)
    else:
        step = len(others) / n_live
        off = 0.5 if placement == "midpoint" else 0.0
        chosen = [int((j + off) * step) for j in range(n_live)]
    for j, i in enumerate(chosen):
        c = others[i]
        c.pop, c.strat, c.own_day = "A", "e3_prompt", days[j]
    return order


def output_amounts(amount, n, split):
    if n == 1 or split == "even":
        return [amount / n] * n
    if split == "skewed":
        w = [0.5 ** i for i in range(n)]
    else:                                              # concentrated
        w = [0.9] + [0.1 / (n - 1)] * (n - 1)
    t = sum(w)
    return [amount * x / t for x in w]


def settle_outputs(coins, cap, order, split="even"):
    """Settle each key's outputs as separate settlement inputs, same-day ties in break order or its
    reverse. Returns metrics: peak daily BTC, outputs, blocks and largest block value."""
    keys = sorted(coins, key=lambda c: c.rank, reverse=(order == "smallest_first"))
    if cap is None:                                    # no cap: every escrow settles at s = e + W
        per_btc, per_n = {}, {}
        for c in keys:
            if c.winner in ("owner", "attacker"):
                c.settle_day = math.ceil(c.escrow_day + m.W_DAYS)
                per_btc[c.settle_day] = per_btc.get(c.settle_day, 0.0) + c.amount
                per_n[c.settle_day] = per_n.get(c.settle_day, 0) + c.n_out
        return dict(max_daily_btc=max(per_btc.values(), default=0.0), max_outputs_per_day=max(per_n.values(), default=0),
                    max_blocks_per_day="", max_block_btc="")
    outs = []
    for c in keys:
        if c.winner not in ("owner", "attacker"):
            continue
        for a in output_amounts(c.amount, c.n_out, split):
            o = m.Coin(a, "B")
            o.winner, o.escrow_day, o.parent = c.winner, c.escrow_day, c
            outs.append(o)
    stats = {}
    mb, md = m.settle(outs, cap, "fifo", stats)
    per_n = {}
    for o in outs:
        per_n[o.settle_day] = per_n.get(o.settle_day, 0) + 1
        p = o.parent
        p.settle_day = o.settle_day if p.settle_day == math.inf else max(p.settle_day, o.settle_day)
    assert stats.get("max_blocks", 0) <= m.BPD, stats
    return dict(max_daily_btc=md, max_outputs_per_day=max(per_n.values(), default=0),
                max_blocks_per_day=stats.get("max_blocks", 0), max_block_btc=mb)


def run_es8(live, slow_rate, policy, smax, s0, strategy, cap, order="attack", split="even", placement="stress", seed=None):
    coins = build(live, placement, seed)
    for c in coins:
        c.settle_day = math.inf
        d1.resolve_coin(c, policy, strategy, slow_rate)
    met = settle_outputs(coins, cap, order, split)
    tot, by_year = d2.tally(coins, policy != "es8_today", smax, s0)
    own = [c for c in coins if c.pop == "A"]
    owned = sum(c.amount for c in own)
    top = coins[0]
    big = [c for c in coins if c.amount > 50.0 and c.winner in ("owner", "attacker")]
    met.update(big_key_max_delay=max((c.settle_day - math.ceil(c.escrow_day + m.W_DAYS) for c in big), default=0),
               last_settle_day=max((c.settle_day for c in coins if c.winner in ("owner", "attacker")), default=0),
               largest_key_living=int(top.pop == "A"))
    return tot, by_year, owned, met


def run_freeze(live, slow_rate, policy, placement="stress", seed=None):
    coins = build(live, placement, seed)
    sunset = 0.0 if policy == "freeze_sunset_before" else 2 * 365.0
    by_year = {y: dict(att=0.0, own=0.0, burn=0.0) for y in YEARS}
    tot = dict(att=0.0, own=0.0, burn=0.0, unsettled=0.0)
    for c in coins:
        t_b = d1.break_day(c.rank, slow_rate)
        t_o = c.own_day if c.pop == "A" else math.inf
        if min(t_b, t_o) < sunset:
            key, t = ("own", t_o) if t_o < t_b else ("att", t_b)
            tot[key] += c.amount
            for y in YEARS:
                if t <= y * 365:
                    by_year[y][key] += c.amount
        elif c.pop == "A":
            got = c.amount * m.ZK_FRACTION
            tot["own"] += got; tot["unsettled"] += c.amount - got
            for y in YEARS:
                by_year[y]["own"] += got
        else:
            tot["unsettled"] += c.amount
    owned = sum(c.amount for c in coins if c.pop == "A")
    met = dict(max_daily_btc=None, max_outputs_per_day="", max_blocks_per_day="", max_block_btc="",
               big_key_max_delay="", last_settle_day="", largest_key_living=int(coins[0].pop == "A"))
    return tot, by_year, owned, met


def row(live, slow_rate, policy, strategy, cap, order, split, placement, best, res):
    tot, by_year, owned, met = res
    r = dict(placement=placement, split=split, live=live, slow_rate=slow_rate, policy=policy, strategy=strategy,
             cap=cap if cap else "none", queue=order, chosen=int(strategy == best),
             attacker_btc=round(tot["att"]), owner_btc=round(tot["own"]),
             owner_pct=round(100 * tot["own"] / owned, 1) if owned else "",
             burned_btc=round(tot["burn"]), frozen_or_unsettled_btc=round(tot["unsettled"]))
    for k in ("max_daily_btc", "max_block_btc"):
        r[k] = round(met[k]) if isinstance(met[k], float) else met[k]
    for k in ("max_blocks_per_day", "max_outputs_per_day", "big_key_max_delay", "last_settle_day", "largest_key_living"):
        r[k] = met[k]
    for y in YEARS:
        r[f"att_y{y}"] = round(by_year[y]["att"])
    return r


def remainder_reach(slow_rate, days):
    """Keys under 1 BTC reached by `days`: (keys, bin-mean BTC estimate, strict upper bound BTC).
    The bound gives the reached keys the largest values the bins allow: each key at most its bin's
    upper limit, each bin at most its total."""
    keys, est = d2.remainder_reach(slow_rate, days)
    items = []                                     # (value per key, number of keys) the bins allow
    for g in REMAINDER:
        hi = REM_BIN_HI[_bin(g)]
        full = min(g["count"], int(g["btc"] // hi))
        items.append((hi, full))
        part = g["btc"] - full * hi
        if part > 0 and full < g["count"]:
            items.append((part, 1))
    left, bound = keys, 0.0
    for v, n in sorted(items, reverse=True):       # the most valuable keys first: a true maximum
        t = min(left, n)
        bound += t * v
        left -= t
        if left <= 0:
            break
    return keys, est, bound


def _bin(g):
    for name, lo, hi in d2.BIN_LIMITS:
        if g["mean"] < hi:
            return name


def pct(v, q):
    s = sorted(v)
    return s[min(len(s) - 1, int(q * (len(s) - 1) + 0.5))]


def main(out_path):
    rows = []
    for placement in PLACEMENTS:
        for live in LIVE:
            for slow_rate in SLOW_RATES:
                for policy, smax, s0 in POLICIES:
                    if policy.startswith("freeze"):
                        rows.append(row(live, slow_rate, policy, "immediate", None, "", "", placement, "immediate",
                                        run_freeze(live, slow_rate, policy, placement)))
                        continue
                    strats = ("immediate",) if policy == "es8_today" else ("burst", "insured")
                    runs = {st: run_es8(live, slow_rate, policy, smax, s0, st, None, placement=placement) for st in strats}
                    best = max(runs, key=lambda st: runs[st][0]["att"])
                    for st in strats:
                        rows.append(row(live, slow_rate, policy, st, None, "", "", placement, best, runs[st]))
                    splits = SPLITS if placement == "stress" else ("even",)
                    for split in splits:
                        for order in ("attack", "smallest_first"):
                            rows.append(row(live, slow_rate, policy, best, CAP, order, split, placement, best,
                                            run_es8(live, slow_rate, policy, smax, s0, best, CAP, order, split, placement)))
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)

    rnd_path = out_path.replace(".csv", "_owner_random.csv")
    summ_path = out_path.replace(".csv", "_owner_random_summary.csv")
    with open(rnd_path, "w", newline="") as f, open(summ_path, "w", newline="") as g:
        w = csv.writer(f); s = csv.writer(g)
        w.writerow(["live", "slow_rate", "policy", "strategy", "seed", "largest_key_living", "owned_btc", "owner_btc",
                    "owner_pct", "attacker_btc"])
        s.writerow(["live", "slow_rate", "policy", "seeds", "largest_key_living_seeds", "owner_pct_mean", "owner_pct_p5",
                    "owner_pct_p50", "owner_pct_p95", "owner_pct_min", "owner_pct_max", "attacker_btc_mean"])
        for live in LIVE:
            for slow_rate in SLOW_RATES:
                for policy, smax, s0 in RANDOM_POLICIES:
                    strats = ("immediate",) if policy == "es8_today" else ("burst", "insured")
                    pcts, atts, tops = [], [], 0
                    for seed in SEEDS:
                        runs = {st: run_es8(live, slow_rate, policy, smax, s0, st, None, placement="random", seed=seed)
                                for st in strats}
                        st = max(runs, key=lambda k: runs[k][0]["att"])
                        tot, _, owned, met = runs[st]
                        p = 100 * tot["own"] / owned
                        pcts.append(p); atts.append(tot["att"]); tops += met["largest_key_living"]
                        w.writerow([live, slow_rate, policy, st, seed, met["largest_key_living"], round(owned),
                                    round(tot["own"]), round(p, 1), round(tot["att"])])
                    s.writerow([live, slow_rate, policy, len(pcts), tops, round(sum(pcts) / len(pcts), 1),
                                round(pct(pcts, 0.05), 1), round(pct(pcts, 0.5), 1), round(pct(pcts, 0.95), 1),
                                round(min(pcts), 1), round(max(pcts), 1), round(sum(atts) / len(atts))])

    rem_path = write_remainder(out_path)
    print(f"{len(rows)} rows -> {out_path}; random placement -> {rnd_path}, {summ_path}; remainder -> {rem_path}")


def write_remainder(out_path):
    rem_path = out_path.replace(".csv", "_remainder.csv")
    with open(rem_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["slow_rate", "year", "keys_reached", "btc_bin_mean_estimate", "btc_upper_bound", "keys_total", "btc_total"])
        kt, bt = sum(g["count"] for g in REMAINDER), sum(g["btc"] for g in REMAINDER)
        for slow_rate in SLOW_RATES:
            for y in (5, 10, 20):
                k, e, b = remainder_reach(slow_rate, y * 365)
                w.writerow([slow_rate, y, k, round(e), round(b), kt, round(bt)])
    return rem_path


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "model/draft10_3.csv")
