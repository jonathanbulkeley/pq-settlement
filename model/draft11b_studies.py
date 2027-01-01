#!/usr/bin/env python3
"""Draft 11 checks requested in review (model/DRAFT11.md, section 6).

1. Staged revelation. stage_D_L: an E3 commitment as each key is broken; at day D a single visible
   action, an E5 spend of the first coin broken; every other coin spent at the later of its break and
   day L; any owner's escrow challenged at the later of D and one day after it appears. Every output in
   the large case holds 1,000 BTC, so this tests the timing of a single early disclosure, not a decoy of
   lower value. Under the freeze: the first broken coin spent at D, every other at the later of its break and L,
   before the sunset. Grid: D in 7, 28, 56, 182; L in 91, 182, 365, 730 with L > D (L < sunset for
   the freeze). Means over seeds 0-299, the seeds that chose draft 11's strategies.

2. Held-out evaluation. For every policy and setting, the strategy the attacker chooses on seeds 0-299
   (over draft 9's, draft 11's and the staged strategies, compared at full precision) is re-run on seeds 300-599, with the
   immediate attacker for ES8 without a share and the freeze. Seed-paired 95% intervals are given for
   (a) owners' recovery, ES8 without a share, immediate minus chosen; (b) freeze chosen minus ES8
   chosen. The same seed builds the same population under every policy, so the pairs are matched.

Usage: draft11b_studies.py select <out.csv> <rates>   |   draft11b_studies.py heldout <out.csv>
"""
import csv
import math
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scenario_model as m
import draft9_studies as d9
import draft11_studies as d11

SEL_GRID = [(D, L) for D in (7, 28, 56, 182) for L in (91, 182, 365, 730) if L > D]
SUNSET = (m.SUNSET_YEARS - d9.I) * 365
POLICIES = [("es8_today", 10_000, 0)] + list(d9.SHARE_POLICIES)
SETTINGS = [(r, c, a) for r in (10, 100, 1000) for c in ("none", "large_first", "small_first")
            for a in (0.0, 0.25, 0.5, 0.75, 1.0)]


def revealed_coin(coins, D, rate):
    """The first coin broken (all outputs in the large case hold the same amount)."""
    broken = [c for c in coins if not (c.pop == "A" and c.prepared) and c.rank / rate <= D]
    return min(broken, key=lambda c: (c.amount, c.rank)) if broken else None


def run_select(policy, smax, s0, D, L, rate, aware, corr, seed):
    coins, up, plan = d9.build(aware, corr, seed)
    d9.owner_days(coins, up, plan, D)
    first = revealed_coin(coins, D, rate)
    for c in coins:
        if c.pop == "A" and c.prepared:
            c.winner, c.kind, c.grade_day, c.escrow_day = "owner_prepared", "", 0.0, 0.0
            continue
        t_b = c.rank / rate
        spend = D if c is first else max(t_b, L)
        acts = []
        own_spend = math.inf
        if c.pop == "A" and c.own_day is not None and c.own_day < math.inf:
            acts.append(("owner", "E3", c.own_day))
            own_spend = c.own_day + m.K_DAYS
        if own_spend < math.inf:
            challenge = max(D, own_spend + d9.REACT_DAYS)
        else:
            challenge = max(spend, t_b + m.K_DAYS) + d11.ONE_BLOCK
        acts.append(("attacker", "E3", t_b, max(challenge, t_b + m.K_DAYS)))
        acts.append(("attacker", "E5", spend))
        r = m.resolve(acts)
        if r is None:
            c.winner = "unclaimed"
        else:
            c.winner, c.kind, c.grade_day, c.escrow_day = r
    m.settle(coins, None, "fifo")
    r = m.payouts(coins, 0, 10_000, None) if policy == "es8_today" else m.payouts(coins, s0, smax, d9.RAMP)
    val = sum(c.amount for c in up)
    prepared_val = sum(c.amount for c in coins if c.pop == "A") - val
    return 100 * (r["owner"] - prepared_val) / val, r["attacker"]


def run_select_freeze(D, L, rate, aware, corr, seed):
    coins, up, plan = d9.build(aware, corr, seed)
    d9.owner_days(coins, up, plan, D)
    first = revealed_coin(coins, D, rate)
    owner = attacker = 0.0
    for c in coins:
        if c.pop == "A" and c.prepared:
            owner += c.amount
            continue
        t_b = c.rank / rate
        t_att = D if c is first else max(t_b, L)
        t_own = c.own_day if (c.pop == "A" and c.own_day is not None) else math.inf
        if min(t_att, t_own) < SUNSET:
            if t_own < t_att:
                owner += c.amount
            else:
                attacker += c.amount
        elif c.pop == "A":
            owner += c.amount * m.ZK_FRACTION
    val = sum(c.amount for c in up)
    prepared_val = sum(c.amount for c in coins if c.pop == "A") - val
    return 100 * (owner - prepared_val) / val, attacker


def one(policy, smax, s0, strategy, rate, aware, corr, seed):
    """Owners' recovery and attacker take for any named strategy, seed by seed."""
    if policy == "freeze":
        if strategy == "immediate":
            return d9.run_once("freeze", "", None, 0, rate, aware, corr, seed)[:2]
        if strategy.startswith("silent_"):
            return d11.run_silent_freeze(int(strategy[7:]), rate, aware, corr, seed)
        D, L = (int(x) for x in strategy[6:].split("_"))
        return run_select_freeze(D, L, rate, aware, corr, seed)
    if strategy == "immediate":
        return d9.run_once(policy, "", None, 0, rate, aware, corr, seed)[:2]
    if strategy in d9.STRATEGIES:
        return d9.run_once(policy, strategy, smax, s0, rate, aware, corr, seed)[:2]
    if strategy.startswith("silent_"):
        return d11.run_silent(policy, smax, s0, int(strategy[7:]), rate, aware, corr, seed)
    D, L = (int(x) for x in strategy[6:].split("_"))
    return run_select(policy, smax, s0, D, L, rate, aware, corr, seed)


def main_select(out_path, rates, seeds=300):
    rows = []
    for rate, corr, aware in SETTINGS:
        if rate not in rates:
            continue
        for policy, smax, s0 in POLICIES + [("freeze", None, 0)]:
            for D, L in SEL_GRID:
                if policy == "freeze" and L >= SUNSET:
                    continue
                st = f"stage_{D}_{L}"
                v = [one(policy, smax, s0, st, rate, aware, corr, s) for s in range(seeds)]
                rows.append(dict(rate=rate, corr=corr, aware=aware, seeds=seeds, policy=policy, strategy=st,
                                 unprep_mean=round(statistics.mean(u for u, _ in v), 1),
                                 attacker_mean=round(statistics.mean(a for _, a in v)),
                                 attacker_mean_raw=repr(statistics.mean(a for _, a in v))))
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"{len(rows)} rows -> {out_path}")


def ci(diffs):
    n = len(diffs)
    mu = statistics.mean(diffs)
    half = 1.96 * statistics.stdev(diffs) / math.sqrt(n) if n > 1 else 0.0
    return round(mu, 2), round(mu - half, 2), round(mu + half, 2)


def main_heldout(out_path, select_paths):
    here = os.path.dirname(os.path.abspath(__file__))
    rows = list(csv.DictReader(open(os.path.join(here, "draft11.csv")))) + \
        list(csv.DictReader(open(os.path.join(here, "draft11_freeze.csv"))))
    for p in select_paths:
        rows += list(csv.DictReader(open(p)))
    take = {}
    for r in rows:
        k = (int(r["rate"]), r["corr"], float(r["aware"]), r["policy"])
        take.setdefault(k, {})[r["strategy"]] = float(r["attacker_mean_raw"])
    smax_s0 = {p: (a, b) for p, a, b in POLICIES}
    smax_s0["freeze"] = (None, 0)
    out = []
    seed_rows = []
    for rate, corr, aware in SETTINGS:
        ev = {}
        chosen = {}
        for policy in [p for p, _, _ in POLICIES] + ["freeze"]:
            t = take[(rate, corr, aware, policy)]
            chosen[policy] = max(t, key=lambda s: t[s])
            smax, s0 = smax_s0[policy]
            ev[policy] = [one(policy, smax, s0, chosen[policy], rate, aware, corr, s)[0] for s in range(300, 600)]
        imm = [one("es8_today", 10_000, 0, "immediate", rate, aware, corr, s)[0] for s in range(300, 600)]
        for i, seed in enumerate(range(300, 600)):
            seed_rows.append(dict(rate=rate, corr=corr, aware=aware, seed=seed,
                                  silence_cost=repr(imm[i] - ev["es8_today"][i]),
                                  freeze_gain=repr(ev["freeze"][i] - ev["es8_today"][i]),
                                  share20_gain=repr(ev["no_ceiling_s0_20"][i] - ev["es8_today"][i])))
        row = dict(rate=rate, corr=corr, aware=aware, heldout_seeds="300-599")
        for policy in ev:
            row[f"{policy}_strategy"] = chosen[policy]
            row[f"{policy}_owners"] = round(statistics.mean(ev[policy]), 1)
        row["es8_immediate_owners"] = round(statistics.mean(imm), 1)
        row["silence_cost_mean"], row["silence_cost_lo"], row["silence_cost_hi"] = ci([a - b for a, b in zip(imm, ev["es8_today"])])
        row["freeze_gain_mean"], row["freeze_gain_lo"], row["freeze_gain_hi"] = ci([a - b for a, b in zip(ev["freeze"], ev["es8_today"])])
        row["share20_gain_mean"], row["share20_gain_lo"], row["share20_gain_hi"] = ci(
            [a - b for a, b in zip(ev["no_ceiling_s0_20"], ev["es8_today"])])
        out.append(row)
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader(); w.writerows(out)
    seeds_path = out_path.replace(".csv", "_seeds.csv")
    with open(seeds_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(seed_rows[0].keys()))
        w.writeheader(); w.writerows(seed_rows)
    print(f"{len(out)} rows -> {out_path}; {len(seed_rows)} seed-level rows -> {seeds_path}")


def normal_p(z):
    return math.erfc(abs(z) / math.sqrt(2))


def holm(pvals, alpha=0.05):
    order = sorted(range(len(pvals)), key=lambda i: pvals[i])
    reject = [False] * len(pvals)
    for rank, i in enumerate(order):
        if pvals[i] <= alpha / (len(pvals) - rank):
            reject[i] = True
        else:
            break
    return reject


def main_summary(heldout_csv, out_md):
    """All 45 held-out settings, with per-setting 95% intervals (unadjusted) and Holm-adjusted tests."""
    R = list(csv.DictReader(open(heldout_csv)))
    lines = ["| Rate | Size order | Aware | ES8 immediate | ES8 chosen | Silence cost [95%] | Freeze | Freeze - ES8 [95%] | Share 20% - ES8 [95%] |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    seeds = list(csv.DictReader(open(heldout_csv.replace(".csv", "_seeds.csv"))))
    keys = ("silence_cost", "freeze_gain", "share20_gain")
    by_setting = {}
    for x in seeds:
        by_setting.setdefault((x["rate"], x["corr"], float(x["aware"])), []).append(x)
    tests, pvals = {}, {}
    for key in keys:
        ps = []
        for r in R:
            d = [float(x[key]) for x in by_setting[(r["rate"], r["corr"], float(r["aware"]))]]
            sd = statistics.stdev(d)
            ps.append(1.0 if sd == 0 else normal_p(statistics.mean(d) / (sd / math.sqrt(len(d)))))
        pvals[key] = ps
        tests[key] = holm(ps)
    for i, r in enumerate(R):
        def cell(key):
            star = "*" if tests[key][i] else ""
            return f"{float(r[key + '_mean']):+.2f} [{float(r[key + '_lo']):+.2f}, {float(r[key + '_hi']):+.2f}]{star}"
        lines.append(f"| {r['rate']} | {r['corr']} | {float(r['aware']):.2f} | {r['es8_immediate_owners']}% | "
                     f"{r['es8_today_owners']}% ({r['es8_today_strategy']}) | {cell('silence_cost')} | "
                     f"{r['freeze_owners']}% ({r['freeze_strategy']}) | {cell('freeze_gain')} | {cell('share20_gain')} |")
    counts = {k: sum(v) for k, v in tests.items()}
    overall = {}
    per_seed = {}
    for x in seeds:
        per_seed.setdefault(x["seed"], []).append(x)
    for key in keys:
        avgs = [statistics.mean(float(x[key]) for x in rows_) for rows_ in per_seed.values()]
        mean = statistics.mean(avgs)
        half = 1.96 * statistics.stdev(avgs) / math.sqrt(len(avgs))
        overall[key] = (round(mean, 2), round(mean - half, 2), round(mean + half, 2))
    with open(out_md, "w") as f:
        f.write("# Draft 11.3 held-out results, all 45 settings\n\n")
        f.write("Owners' recovery in percent of the coins of unprepared owners, seeds 300-599. Differences are seed-paired, "
                "in percentage points, with per-setting 95% intervals that are not adjusted for multiple comparisons. "
                "An asterisk marks a difference that remains significant at 5% after a Holm adjustment across the 45 settings, "
                "computed from the unrounded seed-level differences "
                f"(silence cost: {counts['silence_cost']}; freeze minus ES8: {counts['freeze_gain']}; share minus ES8: "
                f"{counts['share20_gain']}).\n\n")
        f.write(f"Mean over the 45 settings, with a 95% interval from the 300 seed-level averages across the settings "
                f"(the seeds are shared between settings, so this keeps their correlation): silence cost "
                f"{overall['silence_cost'][0]:+.2f} [{overall['silence_cost'][1]:+.2f}, {overall['silence_cost'][2]:+.2f}]; "
                f"freeze minus ES8 {overall['freeze_gain'][0]:+.2f} [{overall['freeze_gain'][1]:+.2f}, {overall['freeze_gain'][2]:+.2f}]; "
                f"share minus ES8 {overall['share20_gain'][0]:+.2f} [{overall['share20_gain'][1]:+.2f}, {overall['share20_gain'][2]:+.2f}].\n\n")
        f.write("\n".join(lines) + "\n")
    print(f"summary -> {out_md}; Holm-significant: {counts}; overall: {overall}")


if __name__ == "__main__" and sys.argv[1] == "summary":
    main_summary(sys.argv[2], sys.argv[3])
elif __name__ == "__main__":
    if sys.argv[1] == "select":
        main_select(sys.argv[2], tuple(int(x) for x in sys.argv[3].split(",")))
    else:
        main_heldout(sys.argv[2], sys.argv[3:])
