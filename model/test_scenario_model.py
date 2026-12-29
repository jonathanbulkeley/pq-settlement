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
