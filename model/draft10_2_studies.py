#!/usr/bin/env python3
"""Draft 10.2: the census's ten-year cohort, key by key, against a slow, biggest-first attacker
(model/DRAFT10_2.md).

Draft 10.1 (draft10_1_studies.py, kept unchanged) used a synthetic 1.86M BTC population of outputs.
Draft 10.2 builds the population from the census's per-key dump of band b4 at block 981,699
(addr981699_b4.tsv on the census VM), through two extracts kept in model/census_b4/:
  b4_bins.tsv    every key, binned by class, output count (1, 2-10, 11+) and amount;
  b4_top150.tsv  the 150 largest keys exactly (class, outputs, amount).
The attacker breaks keys, and one break takes every output under the key.

Population.
  - The 150 largest keys are exact. Every other key takes its bin's mean amount, and its bin's
    outputs split as evenly as integers allow. The loader checks each mean against its bin's bounds.
  - Keys of 1 BTC or more are simulated. Keys under 1 BTC are a remainder: they are ranked after the
    simulated keys and reported only as what the attacker can reach by the horizon.
  - Patoshi: 20,400 of the single-output 50 BTC P2PK keys (Bitquery's estimate of 1.02M BTC unspent on
    1 September 2026, a dated external estimate, not a census measurement). No owner response.
  - Living owners: a fraction of every other simulated key, spread evenly through the size order,
    acting on the trigger with an E3 commitment after deterministic exponential quantiles with a
    30-day mean (owner_response.response_days). There is no random sampling.
  - Settlement: each key's amount is split evenly across its outputs, and outputs settle as separate
    inputs. Same-day ties follow the attacker's break order, or the reverse as the opposite bound.
"""
import csv
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scenario_model as m
from owner_response import response_days
import draft10_1_studies as d1                      # resolve_coin, break_day, rates and policies

DATA = os.path.join(HERE, "census_b4")
B4_BTC, B4_KEYS, B4_OUTPUTS = 2_023_598.79043454, 1_881_058, 6_317_500
PATOSHI_KEYS = 20_400
SIM_MIN_BTC = 1.0
SMALL_BINS = ("a<0.01", "b0.01-0.1", "c0.1-1")
BIN_LIMITS = (("a<0.01", 0.0, 0.01), ("b0.01-0.1", 0.01, 0.1), ("c0.1-1", 0.1, 1.0), ("d1-10", 1.0, 10.0),
              ("e10-50", 10.0, 50.0), ("f50-100", 50.0, 100.0), ("g100-500", 100.0, 500.0),
              ("h500-1000", 500.0, 1000.0), ("i1000+", 1000.0, math.inf))
LIVE, SLOW_RATES, YEARS, POLICIES = d1.LIVE, d1.SLOW_RATES, d1.YEARS, d1.POLICIES


def nb_of(n):
    return "n1" if n == 1 else ("n2-10" if n <= 10 else "n11+")


def bin_of(n, btc):
    """Same rule as the census awk: exact multiples of 50 BTC per output first, then amount bins."""
    if round(btc * 1e8) == n * 5_000_000_000:
        return "exact50xn"
    for name, lo, hi in BIN_LIMITS:
        if btc < hi:
            return name


def _read(name):
    with open(os.path.join(DATA, name)) as f:
        return list(csv.DictReader((l for l in f if not l.startswith("#")), delimiter="\t"))


def load_keys():
    """Returns (keys, remainder). keys: dicts cls, n, btc, exact; remainder: dicts cls, n, btc, count."""
    top = [dict(cls=r["class"], n=int(r["outputs"]), btc=float(r["btc"]), exact=True) for r in _read("b4_top150.tsv")]
    top_min = min(t["btc"] for t in top)
    keys, remainder = list(top), []
    for r in _read("b4_bins.tsv"):
        cls, nb, b = r["class"], r["nbucket"], r["bin"]
        k, o, btc = int(r["keys"]), int(r["outputs"]), float(r["btc"])
        inside = [t for t in top if t["cls"] == cls and nb_of(t["n"]) == nb and bin_of(t["n"], t["btc"]) == b]
        k -= len(inside); o -= sum(t["n"] for t in inside); btc -= sum(t["btc"] for t in inside)
        if k == 0:
            assert o == 0 and abs(btc) < 0.01, (cls, nb, b)
            continue
        mean = btc / k
        if b != "exact50xn":
            lo, hi = next((lo, hi) for name, lo, hi in BIN_LIMITS if name == b)
            hi = min(hi, top_min)                    # every key outside the top 150 is no larger than its smallest
            assert lo - 0.01 <= mean <= hi + 0.01, (cls, nb, b, mean)
        base, extra = divmod(o, k)
        assert base >= 1
        if b in SMALL_BINS:
            remainder.append(dict(cls=cls, n_out=o, btc=btc, count=k, mean=mean))
            continue
        for i in range(k):
            keys.append(dict(cls=cls, n=base + (1 if i < extra else 0), btc=mean, exact=False, bin=b))
    return keys, remainder


KEYS, REMAINDER = load_keys()


def build(live):
    coins = []
    n_pat = 0
    for i, k in enumerate(KEYS):
        c = m.Coin(k["btc"], "B")
        c.n_out, c.cls, c.idx = k["n"], k["cls"], i
        c.patoshi = (k["cls"] == "p2pk" and k["n"] == 1 and k.get("bin") == "exact50xn" and n_pat < PATOSHI_KEYS)
        n_pat += c.patoshi
        coins.append(c)
    order = sorted(coins, key=lambda c: (-c.amount, 0 if c.patoshi else 1, c.idx))   # break order
    for r, c in enumerate(order):
        c.rank = r
    others = [c for c in order if not c.patoshi]
    n_live = round(len(others) * live)
    if n_live:
        step = len(others) / n_live
        for j in range(n_live):
            others[int(j * step)].pop = "A"
    owners = [c for c in order if c.pop == "A"]
    for c, d in zip(owners, response_days(len(owners), d1.MEAN_DAYS)):
        c.strat, c.own_day = "e3_prompt", d
    return order                                   # list in break order


def settle_outputs(coins, cap, order):
    """Settle each key's outputs as separate inputs; same-day ties in break order or its reverse.
    Sets each key's settle_day to its last output's. Returns (peak_day_btc, max_outputs_per_day)."""
    keys = sorted(coins, key=lambda c: c.rank, reverse=(order == "smallest_first"))
    if cap is None:                                 # no cap: every escrow settles at s = e + W
        per_btc, per_n = {}, {}
        for c in keys:
            if c.winner in ("owner", "attacker"):
                c.settle_day = math.ceil(c.escrow_day + m.W_DAYS)
                per_btc[c.settle_day] = per_btc.get(c.settle_day, 0.0) + c.amount
                per_n[c.settle_day] = per_n.get(c.settle_day, 0) + c.n_out
        return max(per_btc.values(), default=0.0), max(per_n.values(), default=0)
    outs = []
    for c in keys:
        if c.winner not in ("owner", "attacker"):
            continue
        for _ in range(c.n_out):
            o = m.Coin(c.amount / c.n_out, "B")
            o.winner, o.escrow_day, o.parent = c.winner, c.escrow_day, c
            outs.append(o)
    _, md = m.settle(outs, cap, "fifo")
    per_n = {}
    for o in outs:
        per_n[o.settle_day] = per_n.get(o.settle_day, 0) + 1
        p = o.parent
        p.settle_day = o.settle_day if p.settle_day == math.inf else max(p.settle_day, o.settle_day)
    return md, max(per_n.values(), default=0)


def tally(coins, shared, smax, s0):
    by_year = {y: dict(att=0.0, own=0.0, burn=0.0) for y in YEARS}
    tot = dict(att=0.0, own=0.0, burn=0.0, unsettled=0.0)
    for c in coins:
        if c.winner not in ("owner", "attacker") or c.settle_day > m.HORIZON:
            tot["unsettled"] += c.amount
            continue
        f = m.share_bps(c.grade_day, s0, smax, d1.RAMP) / 10_000 if shared else 1.0
        paid, burn = c.amount * f, c.amount * (1 - f)
        key = "att" if c.winner == "attacker" else "own"
        tot[key] += paid; tot["burn"] += burn
        for y in YEARS:
            if c.settle_day <= y * 365:
                by_year[y][key] += paid; by_year[y]["burn"] += burn
    return tot, by_year


def run_es8(live, slow_rate, policy, smax, s0, strategy, cap, order="attack"):
    coins = build(live)
    for c in coins:
        c.settle_day = math.inf
        d1.resolve_coin(c, policy, strategy, slow_rate)
    md, max_n = settle_outputs(coins, cap, order)
    tot, by_year = tally(coins, policy != "es8_today", smax, s0)
    owned = sum(c.amount for c in coins if c.pop == "A")
    big = [c for c in coins if c.amount > 50.0 and c.winner in ("owner", "attacker")]
    extra = dict(big_key_max_delay=max((c.settle_day - math.ceil(c.escrow_day + m.W_DAYS) for c in big), default=0),
                 last_settle_day=max((c.settle_day for c in coins if c.winner in ("owner", "attacker")), default=0),
                 max_outputs_per_day=max_n)
    return tot, by_year, owned, md, extra


def run_freeze(live, slow_rate, policy):
    """Freeze: sunset at the trigger or two years after it; spends before it are final."""
    coins = build(live)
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
    return tot, by_year, owned, None, dict(big_key_max_delay="", last_settle_day="", max_outputs_per_day="")


def remainder_reach(slow_rate, days):
    """Keys under 1 BTC, ranked after the simulated keys, biggest bin mean first: how many keys and how
    much BTC the attacker has broken by `days`. An upper bound on what the remainder can lose."""
    r = len(KEYS)
    lo, hi = r, r + sum(g["count"] for g in REMAINDER)
    while lo < hi:                                   # first rank whose break day is at or after `days`
        mid = (lo + hi) // 2
        if d1.break_day(mid, slow_rate) < days:
            lo = mid + 1
        else:
            hi = mid
    reached, keys, btc = lo - r, 0, 0.0
    for g in sorted(REMAINDER, key=lambda g: -g["mean"]):
        take = min(g["count"], reached - keys)
        if take <= 0:
            break
        keys += take; btc += take * g["mean"]
    return keys, btc


def main(out_path):
    rows = []
    for live in LIVE:
        for slow_rate in SLOW_RATES:
            for policy, smax, s0 in POLICIES:
                if policy.startswith("freeze"):
                    runs = [("immediate", None, "", run_freeze(live, slow_rate, policy))]
                    best = "immediate"
                else:
                    strats = ("immediate",) if policy == "es8_today" else ("burst", "insured")
                    runs = [(st, None, "", run_es8(live, slow_rate, policy, smax, s0, st, None)) for st in strats]
                    best = max(runs, key=lambda r: r[3][0]["att"])[0]
                    for order in ("attack", "smallest_first"):     # the cap moves timing only: chosen strategy
                        runs.append((best, 50.0, order, run_es8(live, slow_rate, policy, smax, s0, best, 50.0, order)))
                for strategy, cap, order, (tot, by_year, owned, md, extra) in runs:
                    row = dict(live=live, slow_rate=slow_rate, policy=policy, strategy=strategy,
                               cap=cap if cap else "none", queue=order, chosen=int(strategy == best),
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
    rem_path = out_path.replace(".csv", "_remainder.csv")
    with open(rem_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["slow_rate", "year", "keys_reached", "btc_reached", "keys_total", "btc_total"])
        kt, bt = sum(g["count"] for g in REMAINDER), sum(g["btc"] for g in REMAINDER)
        for slow_rate in SLOW_RATES:
            for y in (5, 10, 20):
                k, b = remainder_reach(slow_rate, y * 365)
                w.writerow([slow_rate, y, k, round(b), kt, round(bt)])
    loss_path = out_path.replace(".csv", "_owner_losses.csv")
    with open(loss_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["live", "slow_rate", "owned_btc", "lost_btc", "lost_keys", "largest_key_lost_btc",
                    "owner_pct", "owner_pct_excl_largest_key"])
        for live in LIVE:
            for slow_rate in SLOW_RATES:
                w.writerow([live, slow_rate] + owner_losses(live, slow_rate))
    print(f"{len(rows)} rows -> {out_path}; remainder -> {rem_path}; owner losses -> {loss_path}")


def owner_losses(live, slow_rate):
    """ES8 without a share: living owners' losses, and recovery with and without the largest key
    (rank 0, 31,000 BTC), which the even spacing always marks as a living owner."""
    coins = build(live)
    for c in coins:
        c.settle_day = math.inf
        d1.resolve_coin(c, "es8_today", "immediate", slow_rate)
    own = [c for c in coins if c.pop == "A"]
    owned = sum(c.amount for c in own)
    lost = [c for c in own if c.winner == "attacker"]
    top = next(c for c in coins if c.rank == 0)
    top_lost = top.amount if top in lost else 0.0
    lost_btc = sum(c.amount for c in lost)
    ex_owned = owned - (top.amount if top.pop == "A" else 0.0)
    return [round(owned), round(lost_btc), len(lost), round(top_lost), round(100 * (owned - lost_btc) / owned, 1),
            round(100 * (ex_owned - (lost_btc - top_lost)) / ex_owned, 1)]


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "model/draft10_2.csv")
