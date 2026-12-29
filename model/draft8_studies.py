#!/usr/bin/env python3
"""Draft 8: three adversarial experiments on owner response (model/DRAFT8.md).

1. spending:  a patient attacker under a share spreads his spends instead of one burst at the ramp's end.
2. awareness: a fraction of unprepared owners act on the trigger; the rest wait for the first visible theft.
3. clusters:  outputs are grouped into wallets that share one response time (random draws, many seeds).
Large case, 80% held by owners who can act, tau = 3 years, 25% seed-proof fraction, two-year ramp.
"""
import csv
import math
import os
import random
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scenario_model as m
from owner_response import response_days

POP_A, TAU, RAMP, L_DAYS = 0.8, 3.0, 2, 2 * 365
SHARE_POLICIES = (("no_ceiling", 10_000, 0), ("no_ceiling_s0_20", 10_000, 2_000), ("ceiling_50", 5_000, 0))
ALL_POLICIES = (("es8_today", "immediate", None, 0),) + tuple((n, "patient", s, s0) for n, s, s0 in SHARE_POLICIES) + \
               (("freeze", "immediate", None, 0),)
SCHEDULES = {   # attacker spend day for the r-th of N targets (before max with its break day)
    "burst": lambda r, N: L_DAYS,
    "spread_after": lambda r, N: L_DAYS + 180 * r / N,          # over 180 days after the ramp ends
    "spread_second_year": lambda r, N: L_DAYS / 2 + (L_DAYS / 2) * r / N,
    "spread_whole_ramp": lambda r, N: L_DAYS * r / N,
}


def case(I):
    return m.build_case("large", [(1_000, 1_000.0, POP_A)], 1 - math.exp(-I / TAU))


def targets(coins):
    return sorted((c for c in coins if not (c.pop == "A" and c.prepared)), key=lambda c: c.rank)


def unprepared(coins):
    return [c for c in coins if c.pop == "A" and not c.prepared]


def settle_and_pay(coins, policy, attacker, smax, s0, rate, I):
    if policy == "freeze":
        return m.run_freeze(coins, attacker, rate, I)
    shared = policy != "es8_today"
    m.claims_es8(coins, attacker, rate, RAMP if shared else None, shared=shared)
    m.settle(coins, None, "fifo")
    return m.payouts(coins, s0 if shared else 0, smax if shared else 10_000, RAMP if shared else None)


def alarm_day(coins, policy, attacker, rate, I):
    """First attacker spend visible on chain."""
    ts = targets(coins)
    if not ts or not rate:
        return math.inf
    eff = rate * (2 if attacker == "competing" else 1)
    if policy == "freeze":
        sunset = (m.SUNSET_YEARS - I) * 365
        t = ts[0].rank / eff
        return t if t < sunset else math.inf
    days = [max(c.rank / eff, c.att_day) if c.att_day is not None else
            (max(c.rank / eff, L_DAYS) if (attacker == "patient" and policy != "es8_today") else c.rank / eff) for c in ts]
    return min(days)


def unprep_recovery(coins, r):
    up = unprepared(coins)
    val = sum(c.amount for c in up)
    prepared_val = sum(c.amount for c in coins if c.pop == "A") - val
    return 100 * (r["owner"] - prepared_val) / val if val else None


def assign_owner_days(coins, policy, attacker, rate, I, mean, aware):
    """aware: fraction of unprepared owners who count from the trigger; the rest count from the first theft."""
    up = unprepared(coins)
    n = len(up)
    days = response_days(n, mean)
    k = round(aware * n)
    alarm = alarm_day(coins, policy, attacker, rate, I)
    for i, c in enumerate(up):
        scheduled = ((i * 104_729) % n) < k if n else False
        c.strat = "e3_prompt"
        c.own_day = days[i] if scheduled else alarm + days[i]


def exp_spending(rows):
    for rate in (10, 100, 1000):
        for I in (1, 3, 5, 10):
            for sched, f in SCHEDULES.items():
                for policy, smax, s0 in SHARE_POLICIES:
                    for aware in (0.0, 1.0):
                        coins = case(I)
                        ts = targets(coins)
                        for j, c in enumerate(ts):
                            c.att_day = f(j, len(ts))
                        assign_owner_days(coins, policy, "patient", rate, I, 30, aware)
                        r = settle_and_pay(coins, policy, "patient", smax, s0, rate, I)
                        rows.append(dict(experiment="spending", schedule=sched, policy=policy, rate=rate,
                                         trigger_after_y=I, mean_days=30, aware=aware, cluster=1,
                                         unprep_pct=round(unprep_recovery(coins, r), 1),
                                         attacker_btc=round(r["attacker"]), owner_btc=round(r["owner"])))


def exp_awareness(rows):
    for mean in (7, 30, 180):
        for rate in (10, 100, 1000):
            for I in (1, 3, 5, 10):
                for aware in (0.0, 0.25, 0.5, 0.75, 1.0):
                    for policy, att, smax, s0 in ALL_POLICIES:
                        coins = case(I)
                        assign_owner_days(coins, policy, att, rate, I, mean, aware)
                        r = settle_and_pay(coins, policy, att, smax, s0, rate, I)
                        rows.append(dict(experiment="awareness", schedule="", policy=policy, rate=rate,
                                         trigger_after_y=I, mean_days=mean, aware=aware, cluster=1,
                                         unprep_pct=round(unprep_recovery(coins, r), 1),
                                         attacker_btc=round(r["attacker"]), owner_btc=round(r["owner"])))


def exp_clusters(rows, seeds=200):
    for rate in (10, 100, 1000):
        for g in (1, 10, 50):
            for policy, att, smax, s0 in ALL_POLICIES:
                vals = []
                for seed in range(seeds):
                    coins = case(3)
                    up = unprepared(coins)
                    rng = random.Random(seed)
                    order = list(range(len(up)))
                    rng.shuffle(order)                                   # wallets unrelated to break order
                    cluster_day = {}
                    for pos, idx in enumerate(order):
                        cid = pos // g
                        if cid not in cluster_day:
                            cluster_day[cid] = rng.expovariate(1 / 30)
                        up[idx].strat = "e3_prompt"
                        up[idx].own_day = cluster_day[cid]               # scheduled: counted from the trigger
                    r = settle_and_pay(coins, policy, att, smax, s0, rate, 3)
                    vals.append(unprep_recovery(coins, r))
                vals.sort()
                rows.append(dict(experiment="clusters", schedule="", policy=policy, rate=rate, trigger_after_y=3,
                                 mean_days=30, aware=1.0, cluster=g, unprep_pct=round(statistics.mean(vals), 1),
                                 p5=round(vals[int(0.05 * seeds)], 1), p95=round(vals[int(0.95 * seeds) - 1], 1)))


def main(out_path):
    rows = []
    exp_spending(rows)
    exp_awareness(rows)
    exp_clusters(rows)
    keys = []
    for r in rows:
        for k in r:
            if k not in keys:
                keys.append(k)
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys, restval="")
        w.writeheader(); w.writerows(rows)
    print(f"{len(rows)} rows -> {out_path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "model/draft8.csv")
