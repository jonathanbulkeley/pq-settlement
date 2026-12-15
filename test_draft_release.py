"""DRAFT, HELD tests for a bounded release (V421): Faycal's candidate rule `Pair` from
shrincs-plus-research proposal/background/migration/rate-limit at 70f3021. After T a protected
coin leaves at most its cap ceil(V/N) per aligned period, fee included; the remainder stays under
the old script as a successor at the same position, which keeps the old cap and waits for the
next period.

HELD because of a known conflict, recorded by the last two tests: a release moves the coin to a
new outpoint, so the owner's pre-trigger rescue (which signs the old outpoint) no longer applies.
The rule is off unless Params.N is set.

Trace names (A, F0, Back, Waive, Paper, Key, C0, Pair) refer to that page's counterexamples."""
import random

import pytest
from secp import PrivateKey

from es8 import (CLASS_E3, CLASS_E5, EV_COMMIT, EV_NONE, EV_PAIR, EV_RELEASE, EV_RESCUE, Invalid,
                 Params, Tx, TxIn, TxOut, bundle, e0_standin, e1_payload, e3_payload, e5_payload,
                 p2pk, pair_leaf, pair_payload, sign_e0, sign_p2pk)
import test_es8 as t8
from test_es8 import CAR_A, CAR_AMT, CARS, DEST_A, DEST_B, chain

K1, K2, K3 = (PrivateKey(bytes([b]) * 32) for b in (0x41, 0x42, 0x43))
S1, S2, S3 = (p2pk(k.public_key.format()) for k in (K1, K2, K3))
U1, U2, U3 = ((bytes([0xd0 + j]) * 32, 0) for j in range(3))
W = DEST_B                                   # an outside payee


def put_bundle(tx, cidx, entries):
    tx.vin[cidx].witness = tx.vin[cidx].witness[:1] + [bundle(entries)]
    return tx


PR = Params(T=100, W=20, k=20, N=2, P=2)     # periods [100,101], [102,103], ...
S = p2pk(K1.public_key.format())             # the old script, bare P2PK


def rl_chain(values, n=2, per=2):
    coins = [((bytes([0xe0 + j]) * 32, 0), v, S) for j, v in enumerate(values)]
    ch = chain(coins=coins, p=Params(T=100, W=20, k=20, N=n, P=per))
    return ch, [op for op, _, _ in coins]


def release(ch, ins, outs, fee=0, kinds=None):
    """ins: [(outpoint, amount)] of protected coins at positions 0..; outs: their positions'
    outputs and any others. A carrier (last input) pays `fee` and takes back its change (last
    output). Every protected input gets an EV_RELEASE entry unless `kinds` says otherwise."""
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*op) for op, _ in ins] + [TxIn(*c)],
            [TxOut(v, s) for v, s in outs] + [TxOut(CAR_AMT - fee, e0_standin(CAR_A))])
    coins = [(a, S) for _, a in ins] + [(CAR_AMT, e0_standin(CAR_A))]
    t8.sign_all(tx, coins, {j: K1 for j in range(len(ins))}, CAR_A)
    kinds = kinds or [(EV_RELEASE, b"")] * len(ins)
    return put_bundle(tx, len(ins), [(j, k, p) for j, (k, p) in enumerate(kinds)])


def at(ch, h):
    ch.mine_to(h - 1)


def coin(ch, tx, j):
    return ch.node.utxos[(tx.txid, j)]


def test_release_within_the_cap_keeps_the_old_cap_on_the_successor():
    ch, (u,) = rl_chain([10], n=4)            # q = ceil(10/4) = 3
    at(ch, 100)
    t1 = release(ch, [(u, 10)], [(7, S), (3, W)])
    ch.mine([t1])
    assert coin(ch, t1, 0).cap == 3           # not ceil(7/4) = 2
    at(ch, 102)
    t2 = release(ch, [((t1.txid, 0), 7)], [(4, S), (3, W)])
    ch.mine([t2])
    at(ch, 104)
    t3 = release(ch, [((t2.txid, 0), 4)], [(1, S), (3, W)])
    ch.mine([t3])
    at(ch, 106)
    ch.mine([release(ch, [((t3.txid, 0), 1)], [(1, W)])])   # the last unit, no successor


def test_A_split_children_get_no_fresh_room():
    """A: (2,) return (1,1) | (1,1) pay 2. Only the output at the input's position is a
    successor; the other return is ordinary and was already charged."""
    ch, (u,) = rl_chain([2])
    at(ch, 100)
    t1 = release(ch, [(u, 2)], [(1, S), (1, S)])
    ch.mine([t1])
    assert coin(ch, t1, 0).cap == 1 and coin(ch, t1, 1).cap is None
    with pytest.raises(Invalid, match="successor spent in its own period"):
        ch.mine([release(ch, [((t1.txid, 0), 1)], [(1, W)])])


def test_F0_the_fee_counts_against_the_cap():
    """F0: (2,) pay 1 fee 1. Whatever the input does not return is charged, fee included."""
    ch, (u,) = rl_chain([2])
    at(ch, 100)
    tx = release(ch, [(u, 2)], [(1, W)])                # U's other unit is the fee
    with pytest.raises(Invalid, match="loss exceeds the cap"):
        ch.mine([tx])


def test_Back_a_payment_back_to_the_old_script_elsewhere_is_not_protected_change():
    """Back: in=(U 2, sponsor 1) out=(W 2, S 1). Position 0 holds W, so U has no successor."""
    ch, (u,) = rl_chain([2])
    at(ch, 100)
    with pytest.raises(Invalid, match="loss exceeds the cap"):
        ch.mine([release(ch, [(u, 2)], [(2, W), (1, S)], fee=1)])


def test_Waive_a_sponsor_does_not_excuse_the_charge():
    """Waive: in=(U 2, sponsor 1) out=(W 2) fee 1."""
    ch, (u,) = rl_chain([2])
    at(ch, 100)
    with pytest.raises(Invalid, match="loss exceeds the cap"):
        ch.mine([release(ch, [(u, 2)], [(2, W)], fee=1)])


def test_Paper_each_original_is_checked_on_its_own_loss():
    """Paper: V=(2,3), out=(W 3, S 2): proportional shares hide that the first coin was emptied."""
    ch, (u0, u1) = rl_chain([2, 3])
    at(ch, 100)
    with pytest.raises(Invalid, match="loss exceeds the cap"):
        ch.mine([release(ch, [(u0, 2), (u1, 3)], [(3, W), (2, S)])])


def test_Key_a_shared_ceiling_cannot_empty_the_larger_coin():
    """Key: V=(1,2), spend only the 2: its own cap is 1."""
    ch, (u0, u1) = rl_chain([1, 2])
    at(ch, 100)
    with pytest.raises(Invalid, match="loss exceeds the cap"):
        ch.mine([release(ch, [(u1, 2)], [(2, W)])])


def test_Pair_key_ceiling_is_exceeded_only_by_rounding():
    """Pair's printed key failure: V=(1,1), N=2 releases 2 against ceil(2/2) = 1. It is admitted
    here, as in Pair. The excess is the per-coin rounding, under one unit per coin per period."""
    ch, (u0, u1) = rl_chain([1, 1])
    at(ch, 100)
    ch.mine([release(ch, [(u0, 1), (u1, 1)], [(2, W)])])


def test_Pair_rounding_bound_in_general():
    """sum ceil(V_i/N) - ceil(sum V_i / N) < k for k coins, so a key's excess over its own
    ceiling per period is below one unit (1 sat) per output."""
    rng = random.Random(7)
    for _ in range(20_000):
        k, n = rng.randint(1, 50), rng.randint(1, 1_000)
        vs = [rng.randint(1, 10**8) for _ in range(k)]
        excess = sum(-(-v // n) for v in vs) - (-(-sum(vs) // n))
        assert 0 <= excess < k


def test_C0_a_successor_waits_for_the_next_period_including_after_a_reorg():
    """C0: (2,) pay 1 return (1,) | (1,) fee-only spend. The successor's birth height decides,
    and it survives a reorganization that replaces the following block."""
    ch, (u,) = rl_chain([2])
    at(ch, 100)
    t1 = release(ch, [(u, 2)], [(1, S), (1, W)])
    ch.mine([t1])                                           # height 100, period 0
    ch.mine()                                               # height 101, still period 0
    from es8 import Block
    t2 = release(ch, [((t1.txid, 0), 1)], [])       # fee-only spend of the successor
    with pytest.raises(Invalid, match="successor spent in its own period"):
        ch.reorg(1, [Block([t2])])
    assert ch.h == 100                                      # the bad branch was not applied
    ch.mine()                                               # height 101
    ch.mine([release(ch, [((t1.txid, 0), 1)], [])])  # height 102, period 1: admitted


def test_aligned_periods_allow_two_allowances_in_two_blocks():
    """Not covered by the rule (Faycal's page): a release in a period's last block and another in
    the next block's period both pass. Recorded, not fixed."""
    ch, (u,) = rl_chain([4], n=2)                           # q = 2
    at(ch, 101)                                             # last block of period 0
    t1 = release(ch, [(u, 4)], [(2, S), (2, W)])
    ch.mine([t1])
    ch.mine([release(ch, [((t1.txid, 0), 2)], [(2, W)])])   # height 102, period 1


def test_a_release_must_release_something():
    ch, (u,) = rl_chain([2])
    at(ch, 100)
    with pytest.raises(Invalid, match="nothing released"):
        ch.mine([release(ch, [(u, 2)], [(2, S)])])


def test_a_sponsor_may_pay_the_whole_fee():
    ch, (u,) = rl_chain([2])
    at(ch, 100)
    ch.mine([release(ch, [(u, 2)], [(1, S), (1, W)], fee=300)])


def test_protected_coin_refuses_e5_and_e3_when_the_rule_is_on():
    ch, (u,) = rl_chain([2])
    at(ch, 100)
    d5 = [(EV_NONE, e5_payload(0, W))]
    with pytest.raises(Invalid, match="only a rescue or a bounded release"):
        ch.mine([release(ch, [(u, 2)], [(2, W)], kinds=d5)])


def test_release_is_not_available_before_the_trigger():
    ch, (u,) = rl_chain([2])
    at(ch, 50)
    with pytest.raises(Invalid, match="not allowed before the trigger"):
        ch.mine([release(ch, [(u, 2)], [(1, S), (1, W)])])


def test_an_ordinary_post_trigger_coin_is_not_protected():
    ch, (u,) = rl_chain([2])
    at(ch, 100)
    t1 = release(ch, [(u, 2)], [(1, S), (1, S)])           # output 1: ordinary, at the old script
    ch.mine([t1])
    with pytest.raises(Invalid, match="not a protected coin"):
        ch.mine([release(ch, [((t1.txid, 1), 1)], [(1, W)])])


def test_rule_off_by_default_leaves_es8_unchanged():
    assert Params().N is None



def test_finding_a_release_orphans_the_owners_rescue():
    """FINDING (interaction, recorded not fixed): with the rule on, E5 escrow gives way to an
    immediate bounded release. A thief who releases even part of the coin at T moves it to a
    new outpoint, and the owner's pre-trigger rescue, which signs U's outpoint, can no longer be
    used. Without the rule, the thief's E5 escrow is challengeable by that same rescue."""
    ch = chain(coins=((U1, 2, S1),), p=Params(T=100, W=20, k=20, N=2, P=2))
    ch.mine_to(10)
    tpl = Tx([TxIn(*U1)], [TxOut(2, DEST_A)])
    sign_p2pk(tpl, 0, K1, S1, hash_type=0x83)
    a = ch.anchor([pair_leaf(tpl, 0, (2, S1))])[0]
    ch.mine_to(99)
    c = CARS.next(CAR_A)                                    # the thief's release, block 100
    th = Tx([TxIn(*U1), TxIn(*c)], [TxOut(1, S1), TxOut(1, W), TxOut(CAR_AMT, e0_standin(CAR_A))])
    t8.sign_all(th, [(2, S1), (CAR_AMT, e0_standin(CAR_A))], {0: K1}, CAR_A)
    ch.mine([put_bundle(th, 1, [(0, EV_RELEASE, b"")])])
    c = CARS.next(CAR_A)
    own = Tx([TxIn(*U1, script_sig=tpl.vin[0].script_sig), TxIn(*c)],
             [TxOut(2, DEST_A), TxOut(CAR_AMT, e0_standin(CAR_A))])
    sign_e0(own, 1, CAR_A, [(2, S1), (CAR_AMT, e0_standin(CAR_A))])
    put_bundle(own, 1, [(0, EV_PAIR, pair_payload(a))])
    with pytest.raises(Invalid, match="missing or spent input"):
        ch.mine([own])


def test_control_the_same_rescue_settles_when_no_release_came_first():
    ch = chain(coins=((U1, 2, S1),), p=Params(T=100, W=20, k=20, N=2, P=2))
    ch.mine_to(10)
    tpl = Tx([TxIn(*U1)], [TxOut(2, DEST_A)])
    sign_p2pk(tpl, 0, K1, S1, hash_type=0x83)
    a = ch.anchor([pair_leaf(tpl, 0, (2, S1))])[0]
    ch.mine_to(99)
    c = CARS.next(CAR_A)
    own = Tx([TxIn(*U1, script_sig=tpl.vin[0].script_sig), TxIn(*c)],
             [TxOut(2, DEST_A), TxOut(CAR_AMT, e0_standin(CAR_A))])
    sign_e0(own, 1, CAR_A, [(2, S1), (CAR_AMT, e0_standin(CAR_A))])
    ch.mine([put_bundle(own, 1, [(0, EV_PAIR, pair_payload(a))])])
    assert any(c.spk == DEST_A and c.amount == 2 for c in ch.node.utxos.values())


def test_a_successor_position_cannot_also_be_named_as_an_escrow_output():
    """Without this guard the transaction still fails, but as an escrow mismatch; the reason
    says what is wrong: one output cannot be both a release's successor and another coin's escrow."""
    ch, (u1, u2) = rl_chain([2, 2])
    at(ch, 100)
    t1 = release(ch, [(u1, 2)], [(1, S), (1, S)])          # output 1: an ordinary post-trigger coin
    ch.mine([t1])
    t2 = release(ch, [(u2, 2), ((t1.txid, 1), 1)], [(1, S)],
                 kinds=[(EV_RELEASE, b""), (EV_NONE, e5_payload(0, W))])
    with pytest.raises(Invalid, match="successor position names an escrow output"):
        ch.mine([t2])


def test_protected_coin_refuses_an_anchored_e3_spend():
    """The E3 half of the guard, on its own: a protected original's properly anchored, k-deep E3
    spend is refused while the rule is on. Without the rule the same spend creates an escrow."""
    ch = chain(p=Params(T=100, W=20, k=20, N=2, P=2))
    ch.mine_to(t8.P.T - 1)
    tx, d, a = t8.commit_e3(ch)
    t8.deep(ch, a)
    with pytest.raises(Invalid, match="only a rescue or a bounded release"):
        ch.mine([t8.e3_spend(tx, d, a)])


def test_the_same_e3_spend_is_accepted_with_the_rule_off():
    ch = chain(p=Params(T=100, W=20, k=20))
    ch.mine_to(t8.P.T - 1)
    tx, d, a = t8.commit_e3(ch)
    t8.deep(ch, a)
    ch.mine([t8.e3_spend(tx, d, a)])


@pytest.mark.parametrize("kw", [dict(N=0), dict(N=-1), dict(N=2, P=0), dict(N=2, P=-5), dict(N=1.5),
                                dict(N=True), dict(N=2, P=True)])
def test_rule_parameters_must_be_positive_integers(kw):
    with pytest.raises(ValueError):
        Params(T=100, W=20, k=20, **kw)


def test_a_coin_can_empty_in_fewer_than_n_periods_when_the_cap_rounds_up():
    """N sets the cap ceil(V/N); it is not a minimum number of periods. V = 4, N = 3: cap 2, so
    the coin is emptied in two periods."""
    ch, (u,) = rl_chain([4], n=3)
    at(ch, 100)
    t1 = release(ch, [(u, 4)], [(2, S), (2, W)])
    ch.mine([t1])
    assert coin(ch, t1, 0).cap == 2
    at(ch, 102)
    ch.mine([release(ch, [((t1.txid, 0), 2)], [(2, W)])])
    assert (t1.txid, 0) not in ch.node.utxos
