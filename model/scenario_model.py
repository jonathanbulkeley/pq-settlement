#!/usr/bin/env python3
"""Scenario model for unprotected coins under ES8 positions and a BIP-361-style freeze.

See model/RESULTS.md for the rules, assumptions, metrics and results. Deterministic: no randomness
except a fixed-seed permutation that interleaves owner populations within equal amounts.
Time is in days from the trigger; heights are days x 144.
"""
import csv
import heapq
import math
import random
import sys
from dataclasses import dataclass, field

BPD = 144                      # blocks per day
W_DAYS = 4032 / BPD            # escrow window W = 4,032 blocks (FEASIBILITY.md), 28 days
HORIZON = 20 * 365             # days simulated after the trigger
K_DAYS = 6 / BPD                # an E3 commitment must be k = 6 blocks deep before the spend
STRATS = ("e3_prompt", "e3_watch", "race", "delayed", "none")
# owner actions: (evidence kind, day). race = E5 spend; e3_prompt and delayed = E3 commitment, spend k later.
# e3_watch: commits at day 7, spends only one day after an attacker's escrow appears, or at day 365 if none does.
OWNER_ACT = {"race": ("E5", 1.0), "e3_prompt": ("E3", 7.0), "e3_watch": ("E3", 7.0), "delayed": ("E3", 365.0), "none": None}
WATCH_REACTION_DAYS = 1.0
STRAT_DAY = {k: (v[1] if v else math.inf) for k, v in OWNER_ACT.items()}
TAU_YEARS = 3.0                # prepared fraction p(I) = 1 - exp(-I / TAU) for owners who can act
SUNSET_YEARS = 5.0             # freeze: legacy spends disabled 5 years after activation (BIP-361: ~3 + ~2)
ZK_FRACTION = 0.25             # freeze: share of unprepared owners who can later recover by seed proof (baseline 25%; 50% kept in results_zk50.csv)


def share_bps(delta_days, s0, smax, ramp_years):
    """f_bps(delta) = min(smax, s0 + floor((smax - s0) * delta / L)), delta and L in blocks."""
    if ramp_years is None:
        return 10_000
    d = max(0, int(round(delta_days * BPD)))
    L = int(ramp_years * 365 * BPD)
    return min(smax, s0 + ((smax - s0) * d) // L)


@dataclass
class Coin:
    amount: float                 # BTC
    pop: str                      # "A" owner can act, "B" no effective owner response
    prepared: bool = False
    strat: str = "none"
    rank: int = 0                 # attacker's break order
    own_day: float = None         # optional per-coin owner action: an E3 commitment on this day (overrides strat)
    att_day: float = None         # optional per-coin attacker E5 spend day (overrides the attacker type's timing)
    winner: str = ""              # "owner", "attacker", "owner_prepared" or "unclaimed"
    kind: str = ""                # holder's evidence at settlement: "E5" (class 0x05) or "E3" (0x03 or 0x13)
    grade_day: float = math.inf    # share grading height: E5 escrow creation, E3 declared bound
    escrow_day: float = math.inf   # creation of the first escrow; s = escrow_day + W, kept by re-escrows
    settle_day: float = math.inf

    @property
    def claim_day(self):
        return self.grade_day


def strategy_list(n, mix):
    """Deterministic allocation of n unprepared owners to behaviours by weight (largest remainder)."""
    if mix is None:
        return [STRATS[i % len(STRATS)] for i in range(n)]
    total = sum(mix.values())
    exact = {k: n * v / total for k, v in mix.items()}
    counts = {k: int(x) for k, x in exact.items()}
    for k in sorted(exact, key=lambda k: exact[k] - counts[k], reverse=True)[: n - sum(counts.values())]:
        counts[k] += 1
    out = [k for k in STRATS for _ in range(counts.get(k, 0))]
    return [out[(i * 7919) % n] for i in range(n)] if n else out   # interleave deterministically


def build_case(name, groups, p_prepared, seed=1, mix=None):
    """groups: list of (count, amount, popA_fraction). mix: optional behaviour weights for unprepared owners."""
    coins = []
    for count, amount, a in groups:
        n_a = round(count * a)
        n_prep = round(n_a * p_prepared)
        strats = strategy_list(n_a - n_prep, mix)
        for i in range(count):
            if i < n_a:
                c = Coin(amount, "A", prepared=i < n_prep)
                if not c.prepared:
                    c.strat = strats[i - n_prep]
            else:
                c = Coin(amount, "B")
            coins.append(c)
    rng = random.Random(seed)
    rng.shuffle(coins)
    # The attacker breaks the largest unmigrated coins first; migrated coins are not targets.
    targets = sorted((c for c in coins if not (c.pop == "A" and c.prepared)), key=lambda c: -c.amount)
    for r, c in enumerate(targets):
        c.rank = r
    return coins


def resolve(actions):
    """ES8 priority for one coin. actions: list of (party, kind, day[, spend_day]), kind "E5" (spend at
    day) or "E3" (commitment anchored at day with the tightest bound, spend at spend_day, default day + k).
    The first spend creates the escrow at e, settling at s = e + W. Before s, an E3 actor whose
    commitment is eligible challenges: against class 0x05, bound <= e - k; against 0x03 or 0x13,
    bound < the escrow's bound. A challenge re-escrows (0x13) with the challenger's bound and the
    same s. E5 evidence cannot challenge. Returns (party, kind, grade_day, escrow_day) or None."""
    acts = [(a[0], a[1], a[2], a[3] if len(a) > 3 else a[2] + (K_DAYS if a[1] == "E3" else 0.0)) for a in actions]
    spends = [(sp, party, kind, day) for party, kind, day, sp in acts]
    if not spends:
        return None
    e, party, kind, bound = min(spends)
    if e >= HORIZON:
        return None
    s = e + W_DAYS
    holder, hkind, hbound = party, kind, (bound if kind == "E3" else None)
    while True:
        best = None
        for p, k, d, sp in acts:
            # the challenge confirms at the actor's actual spend; it must come before s
            if k != "E3" or p == holder or sp >= s or sp < d + K_DAYS:
                continue
            eligible = (d <= e - K_DAYS) if hkind == "E5" else (d < hbound)
            if eligible and (best is None or d < best[1]):
                best = (p, d)
        if best is None:
            break
        holder, hkind, hbound = best[0], "E3", best[1]
    grade = e if hkind == "E5" else hbound
    return holder, hkind, grade, e


def attacker_action(attacker, t_break, ramp_years, shared):
    if t_break == math.inf:
        return None
    if attacker == "e3_early":
        return ("E3", t_break)
    if attacker == "patient" and shared:
        return ("E5", max(t_break, ramp_years * 365))
    return ("E5", t_break)                              # immediate, competing, or no share


def claims_es8(coins, attacker, rate, ramp_years, shared):
    """Decide each coin's holder at settlement under ES8 priority rules."""
    eff_rate = rate * (2 if attacker == "competing" else 1)
    for c in coins:
        if c.pop == "A" and c.prepared:
            c.winner, c.kind, c.grade_day, c.escrow_day = "owner_prepared", "", 0.0, 0.0
            continue
        t_break = c.rank / eff_rate if eff_rate else math.inf
        acts = []
        a = ("E5", max(t_break, c.att_day)) if c.att_day is not None else attacker_action(attacker, t_break, ramp_years, shared)
        if a:
            acts.append(("attacker",) + a)
        o = OWNER_ACT[c.strat] if c.pop == "A" else None
        if c.pop == "A" and c.own_day is not None:
            if c.own_day < math.inf:
                acts.append(("owner", "E3", c.own_day))
        elif o and c.strat == "e3_watch":
            t_att_spend = (a[1] + (K_DAYS if a[0] == "E3" else 0.0)) if a else math.inf
            spend = t_att_spend + WATCH_REACTION_DAYS if t_att_spend < 365.0 else 365.0
            acts.append(("owner", "E3", o[1], max(spend, o[1] + K_DAYS)))
        elif o:
            acts.append(("owner",) + o)
        r = resolve(acts)
        if r is None:
            c.winner = "unclaimed"
            continue
        c.winner, c.kind, c.grade_day, c.escrow_day = r


def settle(coins, cap, queue, stats=None):
    """Daily settlement with a per-block cap C (option 1). Returns (max_block, max_day).
    stats: optional dict; under a cap it receives max_blocks, the most blocks used on any day."""
    escrows = [c for c in coins if c.winner in ("owner", "attacker")]
    by_day = {}
    for idx, c in enumerate(escrows):
        d = math.ceil(c.escrow_day + W_DAYS)
        by_day.setdefault(d, []).append(idx)
    heap, max_block, max_day = [], 0.0, 0.0
    last = max(by_day) if by_day else 0
    day = 0
    while day <= HORIZON and (heap or day <= last):
        for idx in by_day.get(day, ()):
            c = escrows[idx]
            pri = 0 if (queue == "attacker_first" and c.winner == "attacker") else 1
            if queue == "fifo":
                pri = 0
            heapq.heappush(heap, (pri, day, idx))
        settled_today = 0.0
        if cap is None:
            while heap:
                _, _, idx = heapq.heappop(heap)
                escrows[idx].settle_day = day
                settled_today += escrows[idx].amount
            max_block = None                              # no cap: no block packing is modelled
        else:
            blocks_left, fill = BPD, None   # fill: value in the open block, None if none open
            while heap and (blocks_left > 0 or fill is not None):
                _, _, idx = heap[0]
                amt = escrows[idx].amount
                if amt > cap:                                     # oversized: alone in a fresh block
                    if blocks_left == 0:
                        break
                    if fill is not None:
                        max_block = max(max_block, fill); fill = None
                    blocks_left -= 1
                    max_block = max(max_block, amt)
                elif fill is not None and fill + amt <= cap:
                    fill += amt
                else:
                    if fill is not None:
                        max_block = max(max_block, fill); fill = None
                    if blocks_left == 0:
                        break
                    blocks_left -= 1; fill = amt
                heapq.heappop(heap)
                escrows[idx].settle_day = day
                settled_today += amt
            if fill is not None:
                max_block = max(max_block, fill)
            if stats is not None:
                stats["max_blocks"] = max(stats.get("max_blocks", 0), BPD - blocks_left)
        max_day = max(max_day, settled_today)
        day += 1
    return max_block, max_day


def payouts(coins, s0, smax, ramp_years, e3_exempt=False):
    """Amounts paid, burned, unsettled, by party; share graded at the claim day (g)."""
    r = dict(total=0, attacker=0, owner=0, burned=0, unsettled=0, last_day=0, att90_day=None,
             own_q=[], strat_val={s: 0 for s in STRATS}, strat_got={s: 0 for s in STRATS},
             strat_nominal={s: 0 for s in STRATS})
    att_events = []
    for c in coins:
        r["total"] += c.amount
        if c.pop == "A" and not c.prepared:
            r["strat_val"][c.strat] += c.amount
            if c.strat != "none":
                r["strat_nominal"][c.strat] += c.amount * share_bps(STRAT_DAY[c.strat], s0, smax, ramp_years) / 10_000
        if c.winner == "owner_prepared":
            r["owner"] += c.amount
            continue
        if c.winner not in ("owner", "attacker") or c.settle_day > HORIZON:
            r["unsettled"] += c.amount
            continue
        f = 1.0 if (e3_exempt and c.kind == "E3") else share_bps(c.grade_day, s0, smax, ramp_years) / 10_000
        paid = c.amount * f
        r["burned"] += c.amount - paid
        r["last_day"] = max(r["last_day"], c.settle_day)
        if c.winner == "owner":
            r["owner"] += paid
            r["strat_got"][c.strat] += paid
            r["own_q"].append(c.settle_day - c.escrow_day)
        else:
            r["attacker"] += paid
            att_events.append((c.settle_day, paid))
    if att_events and r["attacker"] > 0:
        att_events.sort(); acc = 0
        for d, p in att_events:
            acc += p
            if acc >= 0.9 * r["attacker"]:
                r["att90_day"] = d; break
    return r


def run_freeze(coins, attacker, rate, I_years):
    """BIP-361-style freeze: open legacy spending until the sunset, then frozen; seed-proof recovery."""
    sunset = (SUNSET_YEARS - I_years) * 365          # days after the trigger; may be negative
    eff_rate = rate * (2 if attacker == "competing" else 1)
    r = dict(total=0, attacker=0, owner=0, burned=0, unsettled=0, last_day=0, att90_day=None,
             own_q=[], strat_val={s: 0 for s in STRATS}, strat_got={s: 0 for s in STRATS},
             strat_nominal={s: 0 for s in STRATS})
    att_events = []
    for c in coins:
        r["total"] += c.amount
        if c.pop == "A" and c.prepared:
            r["owner"] += c.amount; continue
        if c.pop == "A":
            r["strat_val"][c.strat] += c.amount
            r["strat_nominal"][c.strat] += c.amount if c.strat != "none" else 0
        t_break = c.rank / eff_rate if eff_rate else math.inf
        # Freeze attackers: immediate and competing spend as each key is broken; e3_early has no
        # commitment to make under a freeze and is the same as immediate; patient waits until one day
        # before the sunset and takes whatever owners have not moved by then.
        if attacker == "patient" and sunset > 1:
            t_att = max(t_break, sunset - 1)
        else:
            t_att = t_break
        # A freeze has no commitments or escrow, and a spend before the sunset is final at once, so a
        # watching owner has nothing to react to in time: its counterpart moves at the day-365 fallback.
        own_day = c.own_day if c.own_day is not None else (365.0 if c.strat == "e3_watch" else STRAT_DAY[c.strat])
        t_own = own_day if c.pop == "A" else math.inf
        if sunset > 0 and min(t_att, t_own) < sunset:
            if t_own < t_att:                               # exact ties go to the attacker, as in resolve()
                r["owner"] += c.amount; r["strat_got"][c.strat] += c.amount
            else:
                r["attacker"] += c.amount; att_events.append((t_att, c.amount))
                r["last_day"] = max(r["last_day"], t_att)
            continue
        if c.pop == "A" and c.strat != "none":
            # After the sunset, a share of unprepared owners recover by seed proof; the rest stay frozen.
            got = c.amount * ZK_FRACTION
            r["owner"] += got; r["strat_got"][c.strat] += got; r["unsettled"] += c.amount - got
        else:
            r["unsettled"] += c.amount
    if att_events:
        att_events.sort(); acc = 0
        for d, p in att_events:
            acc += p
            if acc >= 0.9 * r["attacker"]:
                r["att90_day"] = d; break
    r["max_block"] = None
    return r


CASES = {
    "patoshi": [(20_400, 50.0, 0.0)],
    "large": [(1_000, 1_000.0, 0.8)],
    "both": [(20_400, 50.0, 0.0), (1_000, 1_000.0, 0.8)],
}
POSITIONS = [("es8_today", None), ("no_ceiling", 10_000), ("ceiling_75", 7_500),
             ("ceiling_50", 5_000), ("ceiling_25", 2_500), ("no_ceiling_e3_exempt", 10_000)]


def row(case, pos, C, L, s0, I, att, rate, queue, res, mb, md):
    sv, sg, sn = res["strat_val"], res["strat_got"], res["strat_nominal"]
    pct = lambda a, b: round(100 * a / b, 1) if b else ""
    oq = sorted(res["own_q"])
    return dict(case=case, position=pos, C=C if C is not None else "none", ramp_y=L if L else "",
                s0_bps=s0, trigger_after_y=I, attacker=att, rate_keys_day=rate, queue=queue,
                total_btc=round(res["total"]), attacker_btc=round(res["attacker"]), owner_btc=round(res["owner"]),
                burned_btc=round(res["burned"]), unsettled_btc=round(res["unsettled"]),
                max_block_btc=round(mb) if mb is not None else "", max_day_btc=round(md) if md is not None else "",
                release_horizon_days=round(res["last_day"]), attacker90_days=res["att90_day"] if res["att90_day"] is not None else "",
                owner_median_settle_days=round(oq[len(oq) // 2], 1) if oq else "",
                **{f"rec_{s}_pct": pct(sg[s], sv[s]) for s in STRATS},
                **{f"nominal_{s}_pct": pct(sn[s], sv[s]) for s in STRATS if s != "none"})


def main(out_path):
    rows = []
    for case, groups in CASES.items():
        for I in (1, 3, 5, 10):
            p = 1 - math.exp(-I / TAU_YEARS)
            for att in ("immediate", "e3_early", "patient", "competing"):
                for rate in ((10, 100, 1000) if case == "both" else (100,)):
                    coins = build_case(case, groups, p)
                    res = run_freeze(coins, att, rate, I)
                    rows.append(row(case, "freeze", None, None, 0, I, att, rate, "-", res, None, None))
                    # ES8 today: no share, no cap.
                    coins = build_case(case, groups, p)
                    claims_es8(coins, att, rate, None, shared=False)
                    mb, md = settle(coins, None, "fifo")
                    rows.append(row(case, "es8_today", None, None, 0, I, att, rate, "-", payouts(coins, 0, 10_000, None), mb, md))
                    for L in (1, 2, 5):
                        for C in (None, 10, 50, 100):
                            for queue in (("attacker_first", "fifo") if case == "both" and C == 50 else ("attacker_first",)):
                                coins = build_case(case, groups, p)
                                claims_es8(coins, att, rate, L, shared=True)
                                mb, md = settle(coins, C, queue)
                                for s0 in (0, 2_000):
                                    for pos, smax in POSITIONS[1:]:
                                        if s0 > smax:
                                            continue
                                        rows.append(row(case, pos, C, L, s0, I, att, rate, queue,
                                                        payouts(coins, s0, smax, L, e3_exempt=pos.endswith("e3_exempt")), mb, md))
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"{len(rows)} rows -> {out_path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "model/results.csv")
