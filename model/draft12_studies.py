#!/usr/bin/env python3
"""Draft 12: the silent attacker when the trigger comes before the first real break (model/DRAFT12.md).

ES8's working assumption is that a break will be small at first, so a canary should fire the trigger
before any real secp256k1 key can be broken. Draft 11 started the attack on the trigger day. Here the
first real break comes G days after the trigger: key k is broken on day G + k / rate. Owners who act on
the trigger count their response time from the trigger (day 0); owners who wait for a visible theft
count it from the attacker's first visible action, day G + D.

Strategies: silent_D for D in draft 11's grid (D = 0 is the immediate attacker), measured from the first
break. Policies: ES8 without a share (es8_today) and the BIP-361-style freeze (sunset 730 days after the
trigger). Everything else is draft 9's wallet-level grid. D is chosen on seeds 0-299 at full precision
and the choice is evaluated on seeds 300-599, with seed-paired 95% intervals.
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
import draft11b_studies as d11b

GAPS = (0, 90, 365, 540, 720, 730, 750, 900)
RATES = (10, 100)
CORRS = ("none", "large_first", "small_first")
AWARE = (0.0, 0.25, 0.5, 0.75, 1.0)
SUNSET = (m.SUNSET_YEARS - d9.I) * 365


def run_es8(G, D, rate, aware, corr, seed):
    coins, up, plan = d9.build(aware, corr, seed)
    loud = G + D
    d9.owner_days(coins, up, plan, loud)
    for c in coins:
        if c.pop == "A" and c.prepared:
            c.winner, c.kind, c.grade_day, c.escrow_day = "owner_prepared", "", 0.0, 0.0
            continue
        t_b = G + c.rank / rate
        acts = []
        own_spend = math.inf
        if c.pop == "A" and c.own_day is not None and c.own_day < math.inf:
            acts.append(("owner", "E3", c.own_day))
            own_spend = c.own_day + m.K_DAYS
        if own_spend < math.inf:
            challenge = max(loud, own_spend + d9.REACT_DAYS)
        else:
            challenge = max(loud, t_b + m.K_DAYS) + d11.ONE_BLOCK
        acts.append(("attacker", "E3", t_b, max(challenge, t_b + m.K_DAYS)))
        acts.append(("attacker", "E5", max(t_b, loud)))
        r = m.resolve(acts)
        if r is None:
            c.winner = "unclaimed"
        else:
            c.winner, c.kind, c.grade_day, c.escrow_day = r
    m.settle(coins, None, "fifo")
    r = m.payouts(coins, 0, 10_000, None)
    val = sum(c.amount for c in up)
    prepared_val = sum(c.amount for c in coins if c.pop == "A") - val
    return 100 * (r["owner"] - prepared_val) / val, r["attacker"]


def run_freeze(G, D, rate, aware, corr, seed):
    coins, up, plan = d9.build(aware, corr, seed)
    loud = G + D
    d9.owner_days(coins, up, plan, loud)
    owner = attacker = 0.0
    for c in coins:
        if c.pop == "A" and c.prepared:
            owner += c.amount
            continue
        t_att = max(G + c.rank / rate, loud)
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


RUN = {"es8_today": run_es8, "freeze": run_freeze}


def ci(d):
    mu = statistics.mean(d)
    half = 1.96 * statistics.stdev(d) / math.sqrt(len(d))
    return mu, mu - half, mu + half


def d_grid(G):
    """Draft 11's silence grid, plus silences ending at and just around the freeze's sunset (draft 12.2)."""
    b = SUNSET - G
    extra = [b + x for x in (-3, -2, -1, -0.5, -0.1, -0.01, 0, 0.01)] if b > 0 else []
    return tuple(sorted(set(d11.D_GRID) | {round(x, 6) for x in extra if x > 0}))


def one_gap(G, train=range(0, 300), test=range(300, 600)):
    """All 30 settings for one gap: summary rows and seed-level differences."""
    rows, seed_rows = [], []
    for rate in RATES:
        for corr in CORRS:
            for aware in AWARE:
                ev, chosen = {}, {}
                for policy, fn in RUN.items():
                    take = {D: statistics.mean(fn(G, D, rate, aware, corr, s)[1] for s in train) for D in d_grid(G)}
                    chosen[policy] = max(take, key=lambda D: take[D])
                    ev[policy] = [fn(G, chosen[policy], rate, aware, corr, s)[0] for s in test]
                imm = [run_es8(G, 0, rate, aware, corr, s)[0] for s in test]
                sil = [a - b for a, b in zip(imm, ev["es8_today"])]
                fgn = [a - b for a, b in zip(ev["freeze"], ev["es8_today"])]
                for seed, x, y in zip(test, sil, fgn):
                    seed_rows.append(dict(gap_days=G, rate=rate, corr=corr, aware=aware, seed=seed, silence_cost=x, freeze_gain=y))
                sc, fg = ci(sil), ci(fgn)
                rows.append(dict(gap_days=G, rate=rate, corr=corr, aware=aware,
                                 es8_immediate=round(statistics.mean(imm), 1),
                                 es8_D=chosen["es8_today"], es8_owners=round(statistics.mean(ev["es8_today"]), 1),
                                 freeze_D=chosen["freeze"], freeze_owners=round(statistics.mean(ev["freeze"]), 1),
                                 silence_cost=round(sc[0], 2), silence_lo=round(sc[1], 2), silence_hi=round(sc[2], 2),
                                 freeze_gain=round(fg[0], 2), freeze_lo=round(fg[1], 2), freeze_hi=round(fg[2], 2)))
    return rows, seed_rows


def write(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)


def main(out_path, gaps=GAPS, workers=1):
    if workers > 1:
        from multiprocessing import Pool
        with Pool(workers) as pool:
            parts = pool.map(one_gap, gaps)
    else:
        parts = [one_gap(G) for G in gaps]
    rows = [r for p in parts for r in p[0]]
    seeds = [r for p in parts for r in p[1]]
    write(out_path, rows)
    write(out_path.replace(".csv", "_seeds.csv"), seeds)
    print(f"{len(rows)} rows -> {out_path}; {len(seeds)} seed-level rows")


def summary(out_csv):
    """Holm-adjusted counts per gap (30 settings, unrounded seed-level p-values) and seed-level aggregate intervals."""
    seeds = list(csv.DictReader(open(out_csv.replace(".csv", "_seeds.csv"))))
    result = {}
    for G in sorted({int(x["gap_days"]) for x in seeds}):
        S = [x for x in seeds if int(x["gap_days"]) == G]
        by_setting, by_seed = {}, {}
        for x in S:
            by_setting.setdefault((x["rate"], x["corr"], x["aware"]), []).append(x)
            by_seed.setdefault(x["seed"], []).append(x)
        out = {}
        for key in ("silence_cost", "freeze_gain"):
            ps, signs = [], []
            for rows_ in by_setting.values():
                d = [float(x[key]) for x in rows_]
                sd = statistics.stdev(d)
                ps.append(1.0 if sd == 0 else d11b.normal_p(statistics.mean(d) / (sd / math.sqrt(len(d)))))
                signs.append(statistics.mean(d))
            rej = d11b.holm(ps)
            avgs = [statistics.mean(float(x[key]) for x in rows_) for rows_ in by_seed.values()]
            out[key] = dict(holm_pos=sum(r and s > 0 for r, s in zip(rej, signs)),
                            holm_neg=sum(r and s < 0 for r, s in zip(rej, signs)),
                            avg=ci(avgs))
        result[G] = out
    return result


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "model/draft12.csv"
    main(path, GAPS, workers=int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    for G, out in summary(path).items():
        print(G, {k: (v["holm_pos"], v["holm_neg"], tuple(round(x, 2) for x in v["avg"])) for k, v in out.items()})
