#!/usr/bin/env python3
"""Owner-response sensitivity (model/OWNER_RESPONSE.md).

Unprepared owners who can act make an E3 commitment (under the freeze, a spend) on a day drawn
deterministically from an exponential response-time distribution. Scheduled owners count that day
from the trigger; reactive owners count it from the first attacker spend visible on chain.
Varied: mean response time, share of the large case held by owners who can act, scheduled or
reactive, attack rate and trigger time. Owners' recovery is measured against each policy's rational
attacker: immediate for es8_today and the freeze, patient under a share.
"""
import csv
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scenario_model as m

MEANS = (7, 30, 180)
POP_A = (0.5, 0.8, 0.95)
MODES = ("scheduled", "reactive")
RATES = (10, 100, 1000)
TRIGGERS = (1, 3, 5, 10)
TAU, RAMP = 3.0, 2
POLICIES = (("es8_today", "immediate", None, 0), ("no_ceiling", "patient", 10_000, 0),
            ("no_ceiling_s0_20", "patient", 10_000, 2_000), ("ceiling_50", "patient", 5_000, 0),
            ("freeze", "immediate", None, 0))


def response_days(n, mean):
    """Deterministic exponential quantiles, interleaved so that size order and response order are unrelated."""
    q = [-mean * math.log(1 - (i + 0.5) / n) for i in range(n)]
    return [q[(i * 7919) % n] for i in range(n)] if n else q


def first_attacker_spend(coins, policy, attacker, rate, I):
    """Day the first attacker spend appears on chain under this policy; inf if none."""
    targets = [c for c in coins if not (c.pop == "A" and c.prepared)]
    if not targets or not rate:
        return math.inf
    t0 = min(c.rank for c in targets) / (rate * (2 if attacker == "competing" else 1))
    if policy == "freeze":
        sunset = (m.SUNSET_YEARS - I) * 365
        return t0 if t0 < sunset else math.inf
    if attacker == "patient" and policy != "es8_today":
        return max(t0, RAMP * 365)
    return t0


def run(policy, attacker, smax, s0, popA, mean, mode, rate, I):
    p = 1 - math.exp(-I / TAU)
    coins = m.build_case("large", [(1_000, 1_000.0, popA)], p)
    unprep = [c for c in coins if c.pop == "A" and not c.prepared]
    base = first_attacker_spend(coins, policy, attacker, rate, I) if mode == "reactive" else 0.0
    for c, d in zip(unprep, response_days(len(unprep), mean)):
        c.strat = "e3_prompt"                       # label only: every unprepared owner here responds
        c.own_day = base + d
    held = sum(c.amount for c in coins if c.pop == "A")
    unprep_val = sum(c.amount for c in unprep)
    if policy == "freeze":
        r = m.run_freeze(coins, attacker, rate, I)
    else:
        shared = policy != "es8_today"
        m.claims_es8(coins, attacker, rate, RAMP if shared else None, shared=shared)
        m.settle(coins, None, "fifo")               # the cap changes timing, not amounts
        r = m.payouts(coins, s0 if shared else 0, smax if shared else 10_000, RAMP if shared else None)
    prepared_val = held - unprep_val
    return r["owner"], held, (r["owner"] - prepared_val) / unprep_val if unprep_val else None, base


def main(out_path):
    rows = []
    for popA in POP_A:
        for mean in MEANS:
            for mode in MODES:
                for rate in RATES:
                    for I in TRIGGERS:
                        row = dict(popA=popA, mean_days=mean, mode=mode, rate=rate, trigger_after_y=I,
                                   prepared=round(1 - math.exp(-I / TAU), 3))
                        for policy, att, smax, s0 in POLICIES:
                            own, held, unprep_frac, base = run(policy, att, smax, s0, popA, mean, mode, rate, I)
                            row[policy] = round(own)
                            row[f"{policy}_unprep_pct"] = round(100 * unprep_frac, 1) if unprep_frac is not None else ""
                            if mode == "reactive":
                                row[f"{policy}_alarm_day"] = round(base, 1) if base < math.inf else "none"
                        row["held_btc"] = round(held)
                        rows.append(row)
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
    main(sys.argv[1] if len(sys.argv) > 1 else "model/owner_response.csv")
