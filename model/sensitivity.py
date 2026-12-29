#!/usr/bin/env python3
"""Sensitivity of the scenario model's conclusions to its main assumptions (model/SENSITIVITY.md).

Varies the preparation curve (TAU), the freeze's seed-proof recovery fraction, the behaviour mix of
unprepared owners and the attack rate, for the large case, and records owners' recovery against each
policy's rational attacker: immediate for es8_today and the freeze, patient under a share.
"""
import csv
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scenario_model as m

TAUS = (1.0, 3.0, 10.0)
ZKS = (0.1, 0.25, 0.5, 0.9)
MIXES = {
    "even": None,
    "passive": {"none": 6, "race": 1, "e3_prompt": 1, "e3_watch": 1, "delayed": 1},
    "prompt": {"race": 7, "e3_prompt": 7, "e3_watch": 2, "delayed": 2, "none": 2},
}
RATES = (10, 100, 1000)
TRIGGERS = (1, 3, 5, 10)
RAMP = 2
POLICIES = (("es8_today", "immediate", None, 0), ("no_ceiling", "patient", 10_000, 0),
            ("no_ceiling_s0_20", "patient", 10_000, 2_000), ("ceiling_50", "patient", 5_000, 0),
            ("freeze", "immediate", None, 0))


def owner_recovery(policy, attacker, smax, s0, p, mix, rate, I):
    coins = m.build_case("large", m.CASES["large"], p, mix=mix)
    if policy == "freeze":
        return m.run_freeze(coins, attacker, rate, I)["owner"]
    if policy == "es8_today":
        m.claims_es8(coins, attacker, rate, None, shared=False)
        m.settle(coins, None, "fifo")
        return m.payouts(coins, 0, 10_000, None)["owner"]
    m.claims_es8(coins, attacker, rate, RAMP, shared=True)
    m.settle(coins, None, "fifo")              # the cap changes timing, not amounts (RESULTS.md §3)
    return m.payouts(coins, s0, smax, RAMP)["owner"]


def main(out_path):
    rows = []
    for tau in TAUS:
        for zk in ZKS:
            m.ZK_FRACTION = zk
            for mix_name, mix in MIXES.items():
                for rate in RATES:
                    for I in TRIGGERS:
                        p = 1 - math.exp(-I / tau)
                        r = dict(tau_y=tau, zk=zk, mix=mix_name, rate=rate, trigger_after_y=I, prepared=round(p, 3))
                        for policy, att, smax, s0 in POLICIES:
                            r[policy] = round(owner_recovery(policy, att, smax, s0, p, mix, rate, I))
                        rows.append(r)
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"{len(rows)} rows -> {out_path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "model/sensitivity.csv")
