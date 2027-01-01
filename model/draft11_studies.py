#!/usr/bin/env python3
"""Draft 11: mixed attacker strategies, and the silent attacker under every policy (model/DRAFT11.md).

Draft 9 gave ES8 without a share (es8_today) an attacker who spends each coin as its key is broken,
on the ground that "waiting gains nothing" without a share (RESULTS.md, section 6). It left mixed
strategies open: the attacker chose one strategy for every coin in a setting.

In the draft 9 world a reactive owner starts the response clock at the first attacker action visible
on chain, whichever coin it concerns. E3 commitments are anchored as hashes and are not visible as
claims on a coin. So what the attacker does with each coin matters to owners only through one number:
the day of his first visible action, D. Before D he can commit by E3 to every key as it is broken and
stay silent; from D on he spends (E5, keeping the E3 commitment to challenge with). A per-coin mix of
spend times collapses to this family, because the earliest visible spend sets D for every owner.

silent_D: an E3 commitment as each key is broken. No visible action before day D. At D, E5 spends of
every coin broken so far, and challenges of any owner escrow still open; after D, an E5 spend as each
key is broken, and a challenge one day after any owner escrow. D = 0 is the immediate attacker.

The grid is draft 9's: the large case, 80% held by owners who can act, tau = 3 years, trigger three
years after activation, wallet-level awareness and response (30-day mean), two-year ramp for the
share policies. The draft 9 strategies are kept for the share policies, and the attacker takes the
best of all strategies in each setting.
"""
import csv
import math
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scenario_model as m
import draft9_studies as d9

D_GRID = (0, 7, 14, 28, 56, 91, 182, 365, 730, 1825)
ONE_BLOCK = 1 / m.BPD


def resolve_silent(coins, up, plan, D, rate):
    """Holder of each coin against silent_D. Owners' days are already set from the alarm."""
    ts = sorted((c for c in coins if not (c.pop == "A" and c.prepared)), key=lambda c: c.rank)
    for c in ts:
        t_b = c.rank / rate
        acts = []
        own_spend = math.inf
        if c.pop == "A" and c.own_day is not None and c.own_day < math.inf:
            acts.append(("owner", "E3", c.own_day))
            own_spend = c.own_day + m.K_DAYS
        if own_spend < math.inf:
            challenge = max(D, own_spend + d9.REACT_DAYS)        # silent until D, then one day after the owner
        else:
            challenge = max(D, t_b + m.K_DAYS) + ONE_BLOCK       # after his own E5 spend: it opens the escrow
        acts.append(("attacker", "E3", t_b, max(challenge, t_b + m.K_DAYS)))
        acts.append(("attacker", "E5", max(t_b, D)))
        r = m.resolve(acts)
        if r is None:
            c.winner = "unclaimed"
        else:
            c.winner, c.kind, c.grade_day, c.escrow_day = r
    for c in coins:
        if c.pop == "A" and c.prepared:
            c.winner, c.kind, c.grade_day, c.escrow_day = "owner_prepared", "", 0.0, 0.0


def run_silent(policy, smax, s0, D, rate, aware_frac, corr, seed):
    coins, up, plan = d9.build(aware_frac, corr, seed)
    d9.owner_days(coins, up, plan, D)                         # alarm at his first visible action
    resolve_silent(coins, up, plan, D, rate)
    m.settle(coins, None, "fifo")
    if policy == "es8_today":
        r = m.payouts(coins, 0, 10_000, None)
    else:
        r = m.payouts(coins, s0, smax, d9.RAMP)
    val = sum(c.amount for c in up)
    prepared_val = sum(c.amount for c in coins if c.pop == "A") - val
    return 100 * (r["owner"] - prepared_val) / val, r["attacker"]


def run_silent_freeze(D, rate, aware_frac, corr, seed):
    """BIP-361-style freeze against silent_D: keys are broken as before, but the attacker holds every
    broken key and spends at max(break, D), before the sunset. A spend before the sunset is final, so an
    owner who moves first keeps the coin. The alarm for reactive owners is his first spend, at D."""
    coins, up, plan = d9.build(aware_frac, corr, seed)
    d9.owner_days(coins, up, plan, D)
    sunset = (m.SUNSET_YEARS - d9.I) * 365
    owner = attacker = 0.0
    for c in coins:
        if c.pop == "A" and c.prepared:
            owner += c.amount
            continue
        t_att = max(c.rank / rate, D)
        t_own = c.own_day if (c.pop == "A" and c.own_day is not None) else math.inf
        if min(t_att, t_own) < sunset:
            if t_own < t_att:
                owner += c.amount
            else:
                attacker += c.amount
        elif c.pop == "A":
            owner += c.amount * m.ZK_FRACTION
    val = sum(c.amount for c in up)
    prepared_val = sum(c.amount for c in coins if c.pop == "A") - val
    return 100 * (owner - prepared_val) / val, attacker


def main_freeze(out_path, seeds=300):
    rows = []
    for rate in (10, 100, 1000):
        for corr in ("none", "large_first", "small_first"):
            for aware in (0.0, 0.25, 0.5, 0.75, 1.0):
                base = dict(rate=rate, corr=corr, aware=aware, seeds=seeds)
                res = {"immediate": [d9.run_once("freeze", "", None, 0, rate, aware, corr, s)[:2] for s in range(seeds)]}
                for D in D_GRID:
                    res[f"silent_{D}"] = [run_silent_freeze(D, rate, aware, corr, s) for s in range(seeds)]
                take = {st: statistics.mean(a for _, a in v) for st, v in res.items()}
                chosen = max(take, key=lambda st: take[st])
                for st, v in res.items():
                    mu, p5, p95 = summary([u for u, _ in v])
                    rows.append(dict(base, policy="freeze", strategy=st, unprep_mean=mu, unprep_p5=p5, unprep_p95=p95,
                                     attacker_mean=round(take[st]), attacker_mean_raw=repr(take[st]),
                                     chosen=int(st == chosen)))
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"{len(rows)} rows -> {out_path}")


def summary(vals):
    v = sorted(vals)
    n = len(v)
    return round(statistics.mean(v), 1), round(v[int(0.05 * n)], 1), round(v[int(0.95 * n) - 1], 1)


def main(out_path, seeds=100, rates=(10, 100, 1000)):
    rows = []
    policies = [("es8_today", 10_000, 0)] + list(d9.SHARE_POLICIES)
    for rate in rates:
        for corr in ("none", "large_first", "small_first"):
            for aware in (0.0, 0.25, 0.5, 0.75, 1.0):
                base = dict(rate=rate, corr=corr, aware=aware, seeds=seeds)
                for policy, smax, s0 in policies:
                    res = {}
                    if policy == "es8_today":
                        res["immediate"] = [d9.run_once(policy, "", None, 0, rate, aware, corr, s)[:2] for s in range(seeds)]
                    else:
                        for st in d9.STRATEGIES:
                            res[st] = [d9.run_once(policy, st, smax, s0, rate, aware, corr, s)[:2] for s in range(seeds)]
                    for D in D_GRID:
                        res[f"silent_{D}"] = [run_silent(policy, smax, s0, D, rate, aware, corr, s) for s in range(seeds)]
                    take = {st: statistics.mean(a for _, a in v) for st, v in res.items()}
                    chosen = max(take, key=lambda st: take[st])
                    for st, v in res.items():
                        mu, p5, p95 = summary([u for u, _ in v])
                        rows.append(dict(base, policy=policy, strategy=st, unprep_mean=mu, unprep_p5=p5, unprep_p95=p95,
                                         attacker_mean=round(take[st]), attacker_mean_raw=repr(take[st]),
                                         chosen=int(st == chosen)))
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"{len(rows)} rows -> {out_path}")


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "freeze":
    main_freeze(sys.argv[2] if len(sys.argv) > 2 else "model/draft11_freeze.csv")
elif __name__ == "__main__":
    rates = tuple(int(x) for x in sys.argv[3].split(",")) if len(sys.argv) > 3 else (10, 100, 1000)
    main(sys.argv[1] if len(sys.argv) > 1 else "model/draft11.csv", int(sys.argv[2]) if len(sys.argv) > 2 else 100, rates)
