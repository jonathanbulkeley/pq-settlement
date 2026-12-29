#!/usr/bin/env python3
"""Draft 9: wallet-level awareness and response against an adaptive attacker (model/DRAFT9.md).

Unprepared owners' outputs are grouped into wallets of heavy-tailed size. Each wallet shares one
awareness flag (acts on the trigger, or only on the first visible theft) and one response time.
Awareness and response speed can be uncorrelated with wallet size, favour large wallets, or favour
small ones. Under a share, the patient attacker chooses, scenario by scenario, the best of:
  burst    E5 spends of every broken coin at the end of the ramp;
  batches  E5 spends in four equal batches over the ramp's second year;
  insured  an E3 commitment as each key is broken, with the spend held back; if an owner later
           creates an escrow for the coin, a challenge one day later (the earlier bound wins, graded
           at the commitment); otherwise an E5 spend at the end of the ramp, graded there.
  insured_late  as insured, but each challenge comes one day before the owner's escrow would settle,
           delaying the first visible spend as long as the rules allow.
Reactive owners start their response clock at the first visible attacker spend, computed from the actual
sequence of events (draft 9.1): for insured strategies, the first challenge of an aware owner's escrow.
es8_today and the freeze face their rational immediate attacker. Large case, 80% held by owners who
can act, tau = 3 years, 25% seed-proof fraction, two-year ramp, trigger three years after activation.
"""
import csv
import math
import os
import random
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scenario_model as m

POP_A, TAU, RAMP, L_DAYS, I = 0.8, 3.0, 2, 2 * 365, 3
MEAN_DAYS, REACT_DAYS = 30.0, 1.0
SHARE_POLICIES = (("no_ceiling", 10_000, 0), ("no_ceiling_s0_20", 10_000, 2_000), ("ceiling_50", 5_000, 0))
STRATEGIES = ("burst", "batches", "insured", "insured_late")
CHALLENGE_DELAY = {"insured": REACT_DAYS, "insured_late": m.W_DAYS - 1.0}


def wallet_sizes(n, rng, alpha=1.2, cap=100):
    """Heavy-tailed wallet sizes (discrete Pareto, minimum 1, capped) covering n outputs."""
    sizes = []
    while sum(sizes) < n:
        sizes.append(min(cap, int(1 / (1 - rng.random()) ** (1 / alpha))))
    sizes[-1] -= sum(sizes) - n
    return [s for s in sizes if s > 0]


def build(aware_frac, corr, seed):
    """Coins plus, for each unprepared owner's output, (scheduled?, response days)."""
    rng = random.Random(seed)
    coins = m.build_case("large", [(1_000, 1_000.0, POP_A)], 1 - math.exp(-I / TAU))
    up = [c for c in coins if c.pop == "A" and not c.prepared]
    order = list(range(len(up)))
    rng.shuffle(order)                                    # wallets unrelated to break order
    sizes = wallet_sizes(len(up), rng)
    wallets, pos = [], 0
    for s in sizes:
        wallets.append([up[i] for i in order[pos:pos + s]]); pos += s
    days = sorted(rng.expovariate(1 / MEAN_DAYS) for _ in wallets)   # ascending: fastest first
    if corr == "none":
        rank = list(range(len(wallets))); rng.shuffle(rank)
    else:
        by_size = sorted(range(len(wallets)), key=lambda w: (len(wallets[w]), rng.random()), reverse=(corr == "large_first"))
        rank = [0] * len(wallets)
        for r, w in enumerate(by_size):
            rank[w] = r                                   # rank 0 = most aware and fastest
    target = round(aware_frac * len(up))
    aware_out, plan = 0, {}
    for w in sorted(range(len(wallets)), key=lambda w: rank[w]):
        aware = aware_out + len(wallets[w]) <= target       # never exceed the requested aware fraction
        if aware:
            aware_out += len(wallets[w])
        for c in wallets[w]:
            plan[id(c)] = (aware, days[rank[w]])
    return coins, up, plan


def owner_days(coins, up, plan, alarm):
    for c in up:
        aware, d = plan[id(c)]
        c.strat = "e3_prompt"
        c.own_day = d if aware else alarm + d


def visible_alarm(coins, up, plan, policy, strategy, rate):
    """First attacker spend visible on chain, from the actual sequence of events."""
    base = first_spend(coins, policy, strategy, rate)
    if policy in ("es8_today", "freeze") or strategy not in CHALLENGE_DELAY:
        return base
    first = base
    for c in up:
        aware, d = plan[id(c)]
        if not aware:
            continue
        own_spend = d + m.K_DAYS
        if c.rank / rate < d and own_spend < L_DAYS:      # attacker's bound is earlier: he challenges
            first = min(first, own_spend + CHALLENGE_DELAY[strategy])
    return first


def first_spend(coins, policy, strategy, rate):
    ts = sorted((c for c in coins if not (c.pop == "A" and c.prepared)), key=lambda c: c.rank)
    if not ts:
        return math.inf
    t0 = ts[0].rank / rate
    if policy == "freeze":
        sunset = (m.SUNSET_YEARS - I) * 365
        return t0 if t0 < sunset else math.inf
    if policy == "es8_today":
        return t0
    return L_DAYS / 2 if strategy == "batches" else L_DAYS        # insured commitments are not visible spends


def resolve_share(coins, strategy, rate):
    """Holder of each coin under a share policy for the chosen attacker strategy."""
    ts = sorted((c for c in coins if not (c.pop == "A" and c.prepared)), key=lambda c: c.rank)
    N = len(ts)
    for j, c in enumerate(ts):
        t_b = c.rank / rate
        acts = []
        if c.pop == "A" and c.own_day is not None and c.own_day < math.inf:
            acts.append(("owner", "E3", c.own_day))
        if strategy == "burst":
            acts.append(("attacker", "E5", max(t_b, L_DAYS)))
        elif strategy == "batches":
            acts.append(("attacker", "E5", max(t_b, L_DAYS / 2 + (L_DAYS / 2) * (j * 4 // N) / 3)))
        else:                                                         # insured or insured_late
            own_spend = c.own_day + m.K_DAYS if (c.pop == "A" and c.own_day is not None) else math.inf
            challenge = own_spend + CHALLENGE_DELAY[strategy] if own_spend < L_DAYS else math.inf
            acts.append(("attacker", "E3", t_b, max(challenge, t_b + m.K_DAYS)))
            acts.append(("attacker", "E5", max(t_b, L_DAYS)))
        r = m.resolve(acts)
        if r is None:
            c.winner = "unclaimed"
        else:
            c.winner, c.kind, c.grade_day, c.escrow_day = r
    for c in coins:
        if c.pop == "A" and c.prepared:
            c.winner, c.kind, c.grade_day, c.escrow_day = "owner_prepared", "", 0.0, 0.0


def run_once(policy, strategy, smax, s0, rate, aware_frac, corr, seed):
    coins, up, plan = build(aware_frac, corr, seed)
    owner_days(coins, up, plan, visible_alarm(coins, up, plan, policy, strategy, rate))
    actual_aware = sum(1 for c in up if plan[id(c)][0]) / len(up)
    if policy == "freeze":
        r = m.run_freeze(coins, "immediate", rate, I)
    elif policy == "es8_today":
        m.claims_es8(coins, "immediate", rate, None, shared=False)
        m.settle(coins, None, "fifo")
        r = m.payouts(coins, 0, 10_000, None)
    else:
        resolve_share(coins, strategy, rate)
        m.settle(coins, None, "fifo")
        r = m.payouts(coins, s0, smax, RAMP)
    val = sum(c.amount for c in up)
    prepared_val = sum(c.amount for c in coins if c.pop == "A") - val
    return 100 * (r["owner"] - prepared_val) / val, r["attacker"], actual_aware


def summary(vals):
    v = sorted(vals)
    n = len(v)
    return round(statistics.mean(v), 1), round(v[int(0.05 * n)], 1), round(v[int(0.95 * n) - 1], 1)


def main(out_path, seeds=300):
    rows = []
    for rate in (10, 100, 1000):
        for corr in ("none", "large_first", "small_first"):
            for aware in (0.0, 0.25, 0.5, 0.75, 1.0):
                base = dict(rate=rate, corr=corr, aware=aware, seeds=seeds)
                for policy in ("es8_today", "freeze"):
                    res = [run_once(policy, "", None, 0, rate, aware, corr, s) for s in range(seeds)]
                    mu, p5, p95 = summary([u for u, _, _ in res])
                    rows.append(dict(base, policy=policy, strategy="immediate", unprep_mean=mu, unprep_p5=p5, unprep_p95=p95,
                                     attacker_mean=round(statistics.mean(a for _, a, _ in res)), chosen="",
                                     actual_aware=round(statistics.mean(x for _, _, x in res), 3)))
                for policy, smax, s0 in SHARE_POLICIES:
                    res = {st: [run_once(policy, st, smax, s0, rate, aware, corr, s) for s in range(seeds)] for st in STRATEGIES}
                    take = {st: statistics.mean(a for _, a, _ in res[st]) for st in STRATEGIES}
                    chosen = max(STRATEGIES, key=lambda st: take[st])
                    for st in STRATEGIES:
                        mu, p5, p95 = summary([u for u, _, _ in res[st]])
                        rows.append(dict(base, policy=policy, strategy=st, unprep_mean=mu, unprep_p5=p5, unprep_p95=p95,
                                         attacker_mean=round(take[st]), chosen=int(st == chosen),
                                         actual_aware=round(statistics.mean(x for _, _, x in res[st]), 3)))
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"{len(rows)} rows -> {out_path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "model/draft9.csv")
