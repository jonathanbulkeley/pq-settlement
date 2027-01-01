#!/usr/bin/env python3
"""Hand-checkable tests for scenario_model.py."""
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scenario_model as m


def coins_n(n, amount, winner="attacker", day=0.0):
    out = []
    for _ in range(n):
        c = m.Coin(amount, "B")
        c.winner, c.kind, c.grade_day, c.escrow_day = winner, "E5", day, day
        out.append(c)
    return out


def test_share_schedule():
    assert m.share_bps(365, 0, 10_000, 1) == 10_000
    assert m.share_bps(182.5, 0, 10_000, 1) == 5_000
    assert m.share_bps(10 * 365, 0, 5_000, 1) == 5_000          # never above the ceiling
    assert m.share_bps(0, 2_000, 5_000, 2) == 2_000
    assert m.share_bps(365, 2_000, 5_000, 2) == 3_500
    assert m.share_bps(5, 0, 10_000, None) == 10_000              # no share: full


def test_cap_equal_to_coin_fills_one_per_block():
    cs = coins_n(300, 50.0)
    mb, md = m.settle(cs, 50.0, "fifo")
    days = sorted({c.settle_day for c in cs})
    first = math.ceil(m.W_DAYS)
    assert days == [first, first + 1, first + 2]
    assert sum(1 for c in cs if c.settle_day == first) == 144
    assert mb == 50.0 and md == 144 * 50.0


def test_cap_100_packs_two_per_block():
    cs = coins_n(300, 50.0)
    m.settle(cs, 100.0, "fifo")
    first = math.ceil(m.W_DAYS)
    assert sum(1 for c in cs if c.settle_day == first) == 288


def test_oversized_alone_in_block():
    cs = coins_n(300, 50.0)
    mb, _ = m.settle(cs, 10.0, "fifo")
    first = math.ceil(m.W_DAYS)
    assert sum(1 for c in cs if c.settle_day == first) == 144
    assert mb == 50.0


def test_no_cap_settles_all_at_once():
    cs = coins_n(300, 50.0)
    mb, md = m.settle(cs, None, "fifo")
    assert {c.settle_day for c in cs} == {math.ceil(m.W_DAYS)}
    assert md == 15_000.0


def test_attacker_first_queue_starves_owner():
    cs = coins_n(200, 50.0) + coins_n(1, 50.0, winner="owner")
    m.settle(cs, 50.0, "attacker_first")
    first = math.ceil(m.W_DAYS)
    assert cs[-1].settle_day == first + 1                          # behind 144 + 56 attacker escrows


def test_race_rule():
    c1, c2 = m.Coin(50.0, "A", strat="race"), m.Coin(50.0, "A", strat="race")
    c1.rank, c2.rank = 0, 500                                      # broken at day 0 and day 5 at 100/day
    m.claims_es8([c1, c2], "immediate", 100, 1, shared=True)
    assert c1.winner == "attacker" and c1.claim_day == 0
    assert c2.winner == "owner" and c2.claim_day == 1.0


def test_patient_attacker_waits_for_ramp_and_loses_to_owner():
    b, a = m.Coin(50.0, "B"), m.Coin(50.0, "A", strat="delayed")
    b.rank, a.rank = 0, 1
    m.claims_es8([b, a], "patient", 100, 2, shared=True)
    assert b.winner == "attacker" and b.claim_day == 730
    assert a.winner == "owner" and a.claim_day == 365


def test_payout_burns_the_rest():
    cs = coins_n(1, 100.0, day=365 / 2)
    m.settle(cs, None, "fifo")
    r = m.payouts(cs, 0, 5_000, 1)                                  # halfway up a ramp to 50%: f = 2500
    assert round(r["attacker"]) == 25 and round(r["burned"]) == 75


def test_older_e3_commitment_displaces_e5_escrow():
    # owner commits at day 7 and defers; attacker's E5 spend at day 9 creates the escrow (s = 37);
    # the owner challenges at day 10: 7 <= 9 - k and 10 < s, so the owner wins
    r = m.resolve([("attacker", "E5", 9.0), ("owner", "E3", 7.0, 10.0)])
    assert r == ("owner", "E3", 7.0, 9.0)                        # graded at the bound, escrow from day 9


def test_deferred_challenge_after_settlement_height_fails():
    # the same commitment, but the owner's challenge comes at day 400, long after s = 9 + 28
    r = m.resolve([("attacker", "E5", 9.0), ("owner", "E3", 7.0, 400.0)])
    assert r == ("attacker", "E5", 9.0, 9.0)


def test_watching_owner_challenges_attacker_escrow():
    c = m.Coin(1000.0, "A", strat="e3_watch"); c.rank = 1000      # broken at day 10 at 100 keys a day
    m.claims_es8([c], "immediate", 100, 2, shared=True)
    assert c.winner == "owner" and c.grade_day == 7.0 and c.escrow_day == 10.0


def test_watching_owner_loses_to_earlier_e3_commitment():
    c = m.Coin(1000.0, "A", strat="e3_watch"); c.rank = 300       # broken at day 3
    m.claims_es8([c], "e3_early", 100, 2, shared=True)
    assert c.winner == "attacker" and c.grade_day == 3.0


def test_prompt_spend_after_commitment_means_first_spend_wins():
    r = m.resolve([("attacker", "E5", 9.0), ("owner", "E3", 7.0)])
    assert r == ("owner", "E3", 7.0, 7.0 + m.K_DAYS)


def test_e3_commitment_too_recent_cannot_challenge():
    r = m.resolve([("attacker", "E5", 7.0 + m.K_DAYS / 2), ("owner", "E3", 7.0)])
    assert r[0] == "attacker" and r[1] == "E5"


def test_e5_cannot_challenge_and_first_spend_holds():
    r = m.resolve([("owner", "E5", 1.0), ("attacker", "E5", 0.5)])
    assert r == ("attacker", "E5", 0.5, 0.5)


def test_early_e3_attacker_beats_later_owner_commitment():
    r = m.resolve([("attacker", "E3", 3.0), ("owner", "E3", 7.0)])
    assert r[0] == "attacker" and r[2] == 3.0


def test_challenge_after_settlement_height_is_ignored():
    r = m.resolve([("attacker", "E5", 0.0), ("owner", "E3", -1.0 + 0)])   # owner bound -1 but spends before
    assert r[0] == "owner"                                       # owner spent first at -1 + k
    r = m.resolve([("attacker", "E5", 0.0), ("owner", "E3", m.W_DAYS + 1)])
    assert r[0] == "attacker"


def test_escrow_window_runs_from_escrow_creation_not_grade():
    c = m.Coin(50.0, "A", strat="e3_prompt")
    c.winner, c.kind, c.grade_day, c.escrow_day = "owner", "E3", 7.0, 9.0
    m.settle([c], None, "fifo")
    assert c.settle_day == math.ceil(9.0 + m.W_DAYS)


def test_e3_exempt_pays_e3_holders_in_full():
    c = m.Coin(100.0, "B"); c.winner, c.kind, c.grade_day, c.escrow_day = "attacker", "E3", 0.0, 0.0
    m.settle([c], None, "fifo")
    assert m.payouts([c], 0, 10_000, 2)["attacker"] == 0
    assert m.payouts([c], 0, 10_000, 2, e3_exempt=True)["attacker"] == 100.0


def test_no_cap_reports_no_block_figure():
    mb, md = m.settle(coins_n(10, 50.0), None, "fifo")
    assert mb is None and md == 500.0


def test_watcher_fallback_when_no_attacker_appears():
    c = m.Coin(1000.0, "A", strat="e3_watch"); c.rank = 0
    m.claims_es8([c], "immediate", 0, 2, shared=True)              # no attacker at all
    assert c.winner == "owner" and c.grade_day == 7.0 and c.escrow_day == 365.0


def test_watcher_spends_at_fallback_before_a_late_attacker():
    c = m.Coin(1000.0, "A", strat="e3_watch"); c.rank = 40_000      # broken at day 400
    m.claims_es8([c], "immediate", 100, 2, shared=True)
    assert c.winner == "owner" and c.grade_day == 7.0 and c.escrow_day == 365.0


def test_freeze_exact_tie_goes_to_attacker():
    c = m.Coin(50.0, "A", strat="e3_prompt"); c.rank = 700           # broken at day 7, owner moves at day 7
    r = m.run_freeze([c], "immediate", 100, 1)
    assert r["attacker"] == 50.0 and r["owner"] == 0


def test_freeze_watcher_cannot_react_in_time():
    c = m.Coin(50.0, "A", strat="e3_watch"); c.rank = 1000           # attacker spends at day 10
    r = m.run_freeze([c], "immediate", 100, 1)                     # sunset 4 years after the trigger
    assert r["attacker"] == 50.0 and r["owner"] == 0
    c2 = m.Coin(50.0, "A", strat="e3_watch"); c2.rank = 40_000       # attacker would come at day 400
    r2 = m.run_freeze([c2], "immediate", 100, 1)
    assert r2["owner"] == 50.0                                     # the watcher moved at day 365


def test_freeze_patient_attacker_waits_for_the_sunset():
    # trigger one year after activation: sunset four years after the trigger
    own, lost = m.Coin(50.0, "A", strat="delayed"), m.Coin(50.0, "B")
    own.rank, lost.rank = 0, 1
    r = m.run_freeze([own, lost], "patient", 100, 1)
    assert r["owner"] == 50.0 and r["attacker"] == 50.0          # owner moves at day 365, attacker takes the lost coin
    assert r["att90_day"] == 4 * 365 - 1


def test_freeze_immediate_and_patient_differ():
    own = m.Coin(50.0, "A", strat="delayed"); own.rank = 0         # broken at day 0
    r_imm = m.run_freeze([own], "immediate", 100, 1)
    own2 = m.Coin(50.0, "A", strat="delayed"); own2.rank = 0
    r_pat = m.run_freeze([own2], "patient", 100, 1)
    assert r_imm["attacker"] == 50.0 and r_pat["owner"] == 50.0


def test_freeze_e3_early_is_immediate():
    a1, a2 = m.Coin(50.0, "B"), m.Coin(50.0, "B"); a1.rank = a2.rank = 5
    assert m.run_freeze([a1], "e3_early", 100, 1)["att90_day"] == m.run_freeze([a2], "immediate", 100, 1)["att90_day"]


def test_own_day_override_makes_an_e3_commitment():
    c = m.Coin(1000.0, "A", strat="none"); c.rank = 5000; c.own_day = 20.0   # attacker at day 50
    m.claims_es8([c], "immediate", 100, 2, shared=True)
    assert c.winner == "owner" and c.kind == "E3" and c.grade_day == 20.0


def test_own_day_infinite_means_no_action():
    c = m.Coin(1000.0, "A", strat="e3_prompt"); c.rank = 0; c.own_day = math.inf
    m.claims_es8([c], "immediate", 100, 2, shared=True)
    assert c.winner == "attacker"


def test_response_days_are_exponential_quantiles():
    import owner_response as o
    d = sorted(o.response_days(1000, 30))
    assert abs(sum(d) / len(d) - 30) < 1.0 and d[0] > 0
    assert abs(d[499] - 30 * math.log(2)) < 0.2                       # median of an exponential


def test_reactive_alarm_waits_for_patient_attacker_under_a_share():
    import owner_response as o
    cs = m.build_case("large", [(10, 1000.0, 0.0)], 0.0)
    assert o.first_attacker_spend(cs, "no_ceiling", "patient", 100, 3) == 730
    assert o.first_attacker_spend(cs, "es8_today", "immediate", 100, 3) == 0.0
    assert o.first_attacker_spend(cs, "freeze", "immediate", 100, 10) == math.inf   # after the sunset


def test_att_day_override_sets_attacker_spend():
    c = m.Coin(1000.0, "B"); c.rank = 0; c.att_day = 400.0
    m.claims_es8([c], "patient", 100, 2, shared=True)
    assert c.winner == "attacker" and c.grade_day == 400.0


def test_spread_spending_gives_an_earlier_alarm():
    import draft8_studies as d
    cs = d.case(3)
    ts = d.targets(cs)
    for j, c in enumerate(ts):
        c.att_day = d.SCHEDULES["spread_second_year"](j, len(ts))
    assert d.alarm_day(cs, "no_ceiling", "patient", 100, 3) == 365.0
    cs2 = d.case(3)
    assert d.alarm_day(cs2, "no_ceiling", "patient", 100, 3) == 730.0       # burst: the ramp's end


def test_awareness_split_counts():
    import draft8_studies as d
    cs = d.case(3)
    d.assign_owner_days(cs, "no_ceiling", "patient", 100, 3, 30, 0.25)
    up = d.unprepared(cs)
    early = sum(1 for c in up if c.own_day < 730)                          # scheduled owners act before the alarm
    assert abs(early - round(0.25 * len(up))) <= 1


def test_wallet_sizes_cover_exactly():
    import random, draft9_studies as d
    for seed in range(20):
        sz = d.wallet_sizes(294, random.Random(seed))
        assert sum(sz) == 294 and min(sz) >= 1 and max(sz) <= 100


def test_insured_attacker_beats_owner_who_commits_after_the_break():
    import draft9_studies as d
    c = m.Coin(1000.0, "A", strat="e3_prompt"); c.rank = 300; c.own_day = 7.0   # broken at day 3
    d.resolve_share([c], "insured", 100)
    assert c.winner == "attacker" and c.kind == "E3" and c.grade_day == 3.0


def test_owner_who_commits_before_the_break_beats_insured_attacker():
    import draft9_studies as d
    c = m.Coin(1000.0, "A", strat="e3_prompt"); c.rank = 1000; c.own_day = 7.0  # broken at day 10
    d.resolve_share([c], "insured", 100)
    assert c.winner == "owner" and c.grade_day == 7.0


def test_insured_attacker_takes_unclaimed_coin_at_full_grade():
    import draft9_studies as d
    c = m.Coin(1000.0, "B"); c.rank = 0
    d.resolve_share([c], "insured", 100)
    assert c.winner == "attacker" and c.kind == "E5" and c.grade_day == d.L_DAYS


def test_awareness_never_exceeds_target_and_stays_close():
    import statistics, draft9_studies as d
    for corr in ("none", "large_first", "small_first"):
        for frac in (0.25, 0.5, 0.75):
            got = []
            for seed in range(40):
                coins, up, plan = d.build(frac, corr, seed)
                a = sum(1 for c in up if plan[id(c)][0])
                assert a <= round(frac * len(up))
                got.append(a / len(up))
            assert statistics.mean(got) > frac - 0.06              # wallet granularity: small_first at 75% averages 70%


def test_first_insured_challenge_sets_the_alarm():
    import draft9_studies as d
    coins, up, plan = d.build(1.0, "none", 3)
    alarm = d.visible_alarm(coins, up, plan, "no_ceiling", "insured", 100)
    first_aware = min(plan[id(c)][1] for c in up if c.rank / 100 < plan[id(c)][1])
    assert abs(alarm - (first_aware + m.K_DAYS + d.REACT_DAYS)) < 1e-9 and alarm < d.L_DAYS


def test_late_insured_challenge_delays_the_alarm():
    import draft9_studies as d
    coins, up, plan = d.build(1.0, "none", 3)
    early = d.visible_alarm(coins, up, plan, "no_ceiling", "insured", 100)
    late = d.visible_alarm(coins, up, plan, "no_ceiling", "insured_late", 100)
    assert abs((late - early) - (m.W_DAYS - 1.0 - d.REACT_DAYS)) < 1e-9


def test_no_aware_owners_means_alarm_at_the_ramp_end():
    import draft9_studies as d
    coins, up, plan = d.build(0.0, "none", 3)
    assert d.visible_alarm(coins, up, plan, "no_ceiling", "insured", 100) == d.L_DAYS


def test_draft10_tail_matches_census_bounds():
    import draft10_studies as d
    t = d.tail_sizes()
    assert abs(sum(t) - 190_000) < 1 and min(t) >= 50 and max(t) <= 3_233.01 and len(t) == 1_500


def test_draft10_break_schedule_is_piecewise():
    import draft10_studies as d
    assert d.break_day(100, 10) == 10.0                           # slow phase
    assert d.break_day(14_600, 10) == 1460.0                       # end of four slow years at 10 a day
    assert d.break_day(14_700, 10) == 1461.0                       # then 100 a day
    assert d.break_day(0, 0) == 1460.0                             # no attacks before year five


def test_draft10_build_counts_and_biggest_first():
    import draft10_studies as d
    cs = d.build(0.10)
    assert len(cs) == 34_900
    assert sum(1 for c in cs if c.pop == "A") == 1_300 + 150
    top = min(cs, key=lambda c: c.rank)
    assert top.amount == max(c.amount for c in cs)


def test_draft10_live_owner_beats_slow_attacker_without_share():
    import draft10_studies as d
    c = m.Coin(1000.0, "A"); c.own_day = 30.0; c.rank = 100          # broken at day 100 at 1 a day
    d.resolve_coin(c, "es8_today", "immediate", 1.0)
    assert c.winner == "owner"


def test_draft10_1_tail_count_total_min_max():
    import draft10_1_studies as d
    t = d.tail_sizes()
    assert len(t) == 1_500 and abs(sum(t) - 190_000) < 1e-6
    assert max(t) == 3_233.0 and min(t) >= 50.0 and sorted(t)[-2] < 3_233.0


def test_draft10_1_same_day_settles_in_attack_order():
    import draft10_1_studies as d
    def coins():
        cs = []
        for r in range(200):                      # 200 same-day escrows, more than 144 blocks
            c = m.Coin(1_000.0 - r, "B"); c.rank = r; c.winner = "attacker"; c.escrow_day = 0.0; cs.append(c)
        return list(reversed(cs))                 # list order opposite to break order
    cs = coins(); d.settle_ordered(cs, 50.0, "attack")
    first = min(c.settle_day for c in cs)
    assert all((c.settle_day == first) == (c.rank < 144) for c in cs)
    cs = coins(); d.settle_ordered(cs, 50.0, "smallest_first")
    assert all((c.settle_day == first) == (c.rank >= 56) for c in cs)


def test_draft10_1_cap_holds_144_outputs_a_day():
    import draft10_1_studies as d
    for order in ("attack", "smallest_first"):
        *_, extra = d.run_es8(0.10, 10.0, "ceiling_50", 5_000, 0, "burst", 50.0, order)
        assert extra["max_outputs_per_day"] <= m.BPD
    *_, extra = d.run_es8(0.10, 10.0, "ceiling_50", 5_000, 0, "burst", None)
    assert extra["max_outputs_per_day"] > m.BPD   # without the cap the burst settles in one day


def test_draft10_1_conserves_btc_and_completes_settlement():
    import draft10_1_studies as d
    total = sum(c.amount for c in d.build(0.10))
    for pol, smax, s0, st in (("es8_today", None, 0, "immediate"), ("share_s0_20", 10_000, 2_000, "insured"),
                              ("ceiling_50", 5_000, 0, "burst")):
        for cap in (None, 50.0):
            tot, *_ = d.run_es8(0.10, 10.0, pol, smax, s0, st, cap)
            assert abs(tot["att"] + tot["own"] + tot["burn"] + tot["unsettled"] - total) < 1e-3
            assert tot["unsettled"] == 0
    for pol in ("freeze_sunset_before", "freeze_sunset_after_2y"):
        tot, *_ = d.run_freeze(0.10, 10.0, pol)
        assert abs(tot["att"] + tot["own"] + tot["burn"] + tot["unsettled"] - total) < 1e-3


def test_draft10_2_population_reconciles_to_census_b4():
    import draft10_2_studies as d
    keys = len(d.KEYS) + sum(g["count"] for g in d.REMAINDER)
    outs = sum(k["n"] for k in d.KEYS) + sum(g["n_out"] for g in d.REMAINDER)
    btc = sum(k["btc"] for k in d.KEYS) + sum(g["btc"] for g in d.REMAINDER)
    assert keys == d.B4_KEYS and outs == d.B4_OUTPUTS
    assert abs(btc - d.B4_BTC) < 0.75                 # 74 bins rounded to 0.01 BTC
    assert all(k["btc"] >= d.SIM_MIN_BTC for k in d.KEYS) and all(g["mean"] < d.SIM_MIN_BTC for g in d.REMAINDER)


def test_draft10_2_top_keys_exact_and_broken_first():
    import draft10_2_studies as d
    cs = d.build(0.10)
    top = sorted(cs, key=lambda c: c.rank)[:3]
    assert [round(c.amount, 8) for c in top] == [31000.05993416, 7941.0618001, 5075.001345]
    assert [c.n_out for c in top] == [43, 16, 88]
    assert sum(1 for c in cs if c.cls == "p2pk" and c.n_out == 1 and abs(c.amount - 3233.17) < 1e-6) == 1


def test_draft10_2_patoshi_are_dormant_single_50_p2pk_broken_before_other_50s():
    import draft10_2_studies as d
    cs = d.build(0.20)
    pat = [c for c in cs if c.patoshi]
    assert len(pat) == d.PATOSHI_KEYS and all(c.pop == "B" and c.cls == "p2pk" and c.n_out == 1 and c.amount == 50.0 for c in pat)
    other50 = [c for c in cs if not c.patoshi and c.amount == 50.0]
    assert max(c.rank for c in pat) < min(c.rank for c in other50)


def test_draft10_2_same_day_outputs_settle_in_break_order():
    import draft10_2_studies as d
    def keys():
        cs = []
        for r in range(200):                          # 200 oversized single-output keys, same day
            c = m.Coin(60.0, "B"); c.rank = r; c.n_out = 1; c.winner = "attacker"; c.escrow_day = 0.0
            c.settle_day = math.inf; cs.append(c)
        return list(reversed(cs))
    cs = keys(); d.settle_outputs(cs, 50.0, "attack")
    first = min(c.settle_day for c in cs)
    assert all((c.settle_day == first) == (c.rank < 144) for c in cs)
    cs = keys(); d.settle_outputs(cs, 50.0, "smallest_first")
    assert all((c.settle_day == first) == (c.rank >= 56) for c in cs)


def test_draft10_2_cap_moves_timing_not_amounts_and_runs_complete():
    import draft10_2_studies as d
    total = sum(c.amount for c in d.build(0.10))
    for pol, smax, s0, st in (("es8_today", None, 0, "immediate"), ("ceiling_50", 5_000, 0, "insured")):
        a, *_, ea = d.run_es8(0.10, 10.0, pol, smax, s0, st, None)
        b, *_, eb = d.run_es8(0.10, 10.0, pol, smax, s0, st, 50.0, "attack")
        for k in ("att", "own", "burn", "unsettled"):
            assert abs(a[k] - b[k]) < 1e-6
        assert abs(a["att"] + a["own"] + a["burn"] + a["unsettled"] - total) < 1e-3 and a["unsettled"] == 0
        assert eb["last_settle_day"] >= ea["last_settle_day"]
    tot, *_ = d.run_freeze(0.10, 10.0, "freeze_sunset_after_2y")
    assert abs(tot["att"] + tot["own"] + tot["burn"] + tot["unsettled"] - total) < 1e-3


def test_draft10_2_remainder_reach_is_bounded_and_monotone():
    import draft10_2_studies as d
    kt = sum(g["count"] for g in d.REMAINDER); bt = sum(g["btc"] for g in d.REMAINDER)
    prev = (0, 0.0)
    for y in (5, 10, 20):
        k, b = d.remainder_reach(10.0, y * 365)
        assert prev[0] <= k <= kt and prev[1] <= b <= bt + 1e-6
        prev = (k, b)
    assert d.remainder_reach(0.0, 4 * 365) == (0, 0.0)


def test_draft10_2_largest_key_is_living_and_lost_on_day_zero_when_attacks_start_at_once():
    import draft10_2_studies as d
    r = d.owner_losses(0.05, 1.0)
    assert r[3] == 31000 and r[5] == 100.0             # all other living owners win at 1 key a day
    assert d.owner_losses(0.05, 0.0)[3] == 0           # attacks from year five: the owner has acted


def test_settle_stats_counts_blocks_and_leaves_results_unchanged():
    cs = [m.Coin(60.0, "B") for _ in range(200)] + [m.Coin(10.0, "B") for _ in range(50)]
    for c in cs:
        c.winner, c.escrow_day = "attacker", 0.0
    a = m.settle(cs, 50.0, "fifo")
    first = [c.settle_day for c in cs]
    st = {}
    b = m.settle(cs, 50.0, "fifo", st)
    assert a == b and first == [c.settle_day for c in cs] and st["max_blocks"] == m.BPD


def test_draft10_3_stress_even_reproduces_draft10_2():
    import draft10_2_studies as d2, draft10_3_studies as d3
    for cap, order in ((None, "attack"), (50.0, "attack"), (50.0, "smallest_first")):
        t2, y2, o2, md2, e2 = d2.run_es8(0.10, 10.0, "ceiling_50", 5_000, 0, "insured", cap, order)
        t3, y3, o3, met = d3.run_es8(0.10, 10.0, "ceiling_50", 5_000, 0, "insured", cap, order)
        assert t2 == t3 and y2 == y3 and o2 == o3 and md2 == met["max_daily_btc"]
        assert e2["big_key_max_delay"] == met["big_key_max_delay"] and e2["max_outputs_per_day"] == met["max_outputs_per_day"]


def test_draft10_3_placements():
    import draft10_3_studies as d3
    n = lambda cs: sum(c.pop == "A" for c in cs)
    s, mid = d3.build(0.10, "stress"), d3.build(0.10, "midpoint")
    r1, r1b, r2 = d3.build(0.10, "random", 1), d3.build(0.10, "random", 1), d3.build(0.10, "random", 2)
    assert s[0].pop == "A" and mid[0].pop == "B" and n(s) == n(mid) == n(r1) == n(r2)
    key = lambda cs: [(c.rank, c.own_day) for c in cs if c.pop == "A"]
    assert key(r1) == key(r1b) and key(r1) != key(r2)
    assert not any(c.patoshi and c.pop == "A" for c in r1 + mid)


def test_draft10_3_output_splits_conserve_amount():
    import draft10_3_studies as d3
    for split in d3.SPLITS:
        for amt, n in ((31000.05993416, 43), (50.0, 1), (10.0, 2)):
            v = d3.output_amounts(amt, n, split)
            assert len(v) == n and abs(sum(v) - amt) < 1e-6 and min(v) > 0
    assert abs(d3.output_amounts(100.0, 5, "concentrated")[0] - 90.0) < 1e-9


def test_draft10_3_full_population_respects_144_blocks_both_orders_all_splits():
    import draft10_3_studies as d3
    for split in d3.SPLITS:
        for order in ("attack", "smallest_first"):
            tot, _, _, met = d3.run_es8(0.10, 10.0, "ceiling_50", 5_000, 0, "insured", 50.0, order, split)
            assert met["max_blocks_per_day"] == m.BPD            # binding, and never above
            assert tot["unsettled"] == 0
            if split == "even":
                assert abs(met["max_block_btc"] - 3233.17) < 1e-6  # the largest single-output key, alone in a block


def test_draft10_3_remainder_bound_covers_estimate():
    import draft10_3_studies as d3
    bt = sum(g["btc"] for g in d3.REMAINDER)
    for rate in d3.SLOW_RATES:
        for y in (5, 10, 15, 20):
            k, e, b = d3.remainder_reach(rate, y * 365)
            assert e <= b + 1e-6 and b <= bt + 1e-6


def test_freeze_after_sunset_pays_attacker_nothing():
    cs = [m.Coin(50.0, "B"), m.Coin(50.0, "A", strat="delayed")]
    cs[0].rank, cs[1].rank = 0, 1
    r = m.run_freeze(cs, "immediate", 100, 10)                     # trigger after the sunset
    assert r["attacker"] == 0 and r["owner"] == 50.0 * m.ZK_FRACTION and r["unsettled"] == 100.0 - 50.0 * m.ZK_FRACTION


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"{len(tests)} tests passed")


# ---- draft 11: the silent attacker -----------------------------------------------------------------

import draft11_studies as d11
import draft9_studies as d9


def test_draft11_silent_zero_is_the_immediate_attacker_under_es8_today():
    for aware in (0.0, 0.5, 1.0):
        for seed in range(5):
            imm = d9.run_once("es8_today", "", None, 0, 10, aware, "none", seed)[:2]
            sil = d11.run_silent("es8_today", 10_000, 0, 0, 10, aware, "none", seed)
            assert abs(imm[0] - sil[0]) < 1e-9 and abs(imm[1] - sil[1]) < 1e-6


def test_draft11_silence_beats_immediate_when_no_owner_acts_on_the_trigger():
    for seed in range(5):
        imm = d9.run_once("es8_today", "", None, 0, 10, 0.0, "none", seed)[1]
        sil = d11.run_silent("es8_today", 10_000, 0, 91, 10, 0.0, "none", seed)[1]
        assert sil > imm


def test_draft11_silence_costs_the_attacker_when_every_owner_acts_on_the_trigger():
    for seed in range(5):
        imm = d9.run_once("es8_today", "", None, 0, 10, 1.0, "none", seed)[1]
        sil = d11.run_silent("es8_today", 10_000, 0, 365, 10, 1.0, "none", seed)[1]
        assert sil < imm


def test_draft11_an_owner_who_commits_before_the_break_always_wins():
    """Silence cannot take a coin whose owner committed before its key was broken."""
    coins, up, plan = d9.build(0.0, "none", 3)
    d9.owner_days(coins, up, plan, 56)
    d11.resolve_silent(coins, up, plan, 56, 10)
    for c in up:
        if c.own_day < c.rank / 10:
            assert c.winner == "owner"


import draft11b_studies as d11b


def test_draft11b_reveals_the_first_coin_broken():
    """Every output in the large case holds 1,000 BTC, so the staged strategy's single early disclosure is
    the first coin broken; it tests timing, not a decoy of lower value (review of draft 11.1)."""
    coins, up, plan = d9.build(0.5, "none", 2)
    c = d11b.revealed_coin(coins, 28, 10)
    broken = [x for x in coins if not (x.pop == "A" and x.prepared) and x.rank / 10 <= 28]
    assert len({x.amount for x in broken}) == 1
    assert c is min(broken, key=lambda x: x.rank)


def test_draft11b_holding_back_after_the_alarm_never_helps_under_es8_without_a_share():
    """Once the alarm is given, holding coins back cannot slow any owner; at best it changes nothing."""
    for seed in range(5):
        sil = d11.run_silent("es8_today", 10_000, 0, 28, 10, 0.5, "none", seed)[1]
        sel = d11b.run_select("es8_today", 10_000, 0, 28, 365, 10, 0.5, "none", seed)[1]
        assert sel <= sil


# ---- draft 12: lead time between the trigger and the first real break ------------------------------

import draft12_studies as d12


def test_draft12_no_gap_reproduces_draft11():
    for aware in (0.0, 0.5, 1.0):
        for D in (0, 28):
            a = d12.run_es8(0, D, 10, aware, "none", 1)
            b = d11.run_silent("es8_today", 10_000, 0, D, 10, aware, "none", 1)
            assert abs(a[0] - b[0]) < 1e-9 and abs(a[1] - b[1]) < 1e-6


def test_draft12_owners_who_act_on_the_trigger_are_safe_from_silence_given_a_year_of_lead():
    """With every owner acting on the trigger and a year before the first break, silence takes nothing
    from owners that the immediate attacker would not."""
    for seed in range(3):
        imm = d12.run_es8(365, 0, 10, 1.0, "none", seed)[0]
        sil = d12.run_es8(365, 56, 10, 1.0, "none", seed)[0]
        assert sil >= imm


def test_draft12_freeze_sunset_boundary():
    """A break on or after the sunset day steals nothing under the freeze; a break just before it does."""
    before = d12.run_freeze(729.99, 0, 10, 0.0, "none", 1)
    at = d12.run_freeze(730, 0, 10, 0.0, "none", 1)
    after = d12.run_freeze(730.01, 0, 10, 0.0, "none", 1)
    assert before[1] > 0 and at[1] == 0 and after[1] == 0
    assert before[0] <= at[0] == after[0]          # the first broken coin need not be an unprepared owner's


def test_draft12_grid_includes_silence_ending_at_the_sunset():
    assert 9.99 in d12.d_grid(720) and 10 in d12.d_grid(720) and 7 in d12.d_grid(720)
    assert d12.d_grid(730) == d11.D_GRID
