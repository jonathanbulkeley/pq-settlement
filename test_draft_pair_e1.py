"""DRAFT tests for per-pair E1 (working copy, not committed; branch A of the v1 review).

An anchored commitment binds one input, as signed SIGHASH_SINGLE|ANYONECANPAY, to the output at
the same position. It spends U directly after the trigger (bundle kind 0x04) or challenges any
escrow of U within its window (escrow evidence kind 0x12), with E1's semantics. P2PK and P2PKH
only in this revision."""
import pytest
from secp import PrivateKey

from es8 import (CLASS_E5, EV_CHALLENGE_PAIR, EV_NONE, EV_PAIR, EV_RESCUE, Invalid, Params, Tx,
                 TxIn, TxOut, bundle, e0_standin, e1_payload, e5_payload, escrow_ev, p2pk, p2pkh,
                 pair_challenge_payload, pair_leaf, pair_payload, sign_e0, sign_p2pk, sign_p2pkh)
import es8
import test_es8 as t8
from test_es8 import CAR_A, CAR_AMT, CAR_B, CARS, DEST_A, DEST_B, chain

K1, K2, K3 = (PrivateKey(bytes([b]) * 32) for b in (0x41, 0x42, 0x43))
S1, S2, S3 = (p2pk(k.public_key.format()) for k in (K1, K2, K3))
U1, U2, U3 = ((bytes([0xd0 + j]) * 32, 0) for j in range(3))
PT = Params(T=100, W=20, k=20)
V = 50_000
KEYS, SPKS, US = (K1, K2, K3), (S1, S2, S3), (U1, U2, U3)


def put_bundle(tx, cidx, entries):
    tx.vin[cidx].witness = tx.vin[cidx].witness[:1] + [bundle(entries)]
    return tx


def pair_chain(spks=SPKS):
    return chain(coins=tuple((US[j], V, spks[j]) for j in range(3)), p=PT)


def pair_template(dests=(DEST_A, DEST_A, DEST_A), values=(V - 1_000,) * 3, spks=SPKS):
    """Three owners each sign their own pair (input i -> output i) with SINGLE|ANYONECANPAY."""
    tx = Tx([TxIn(*u) for u in US], [TxOut(values[j], dests[j]) for j in range(3)])
    for j in range(3):
        sign_p2pk(tx, j, KEYS[j], spks[j], hash_type=0x83)
    return tx


def anchored_pairs(ch, tpl, spks=SPKS):
    return ch.anchor([pair_leaf(tpl, j, (V, spks[j])) for j in range(3)])


def batch(tpl, keep, spks=SPKS, key=CAR_A):
    """Post-trigger batch: the kept pairs at their signed positions, a carrier and its change
    filling each position below the last kept pair that was dropped, then the bundle carrier."""
    ins, outs, coins = [], [], []
    for j in range(max(keep) + 1):
        if j in keep:
            ins.append(TxIn(tpl.vin[j].txid, tpl.vin[j].vout, tpl.vin[j].script_sig))
            outs.append(tpl.vout[j])
            coins.append((V, spks[j]))
        else:
            c = CARS.next(key)
            ins.append(TxIn(*c))
            outs.append(TxOut(CAR_AMT, e0_standin(key)))
            coins.append((CAR_AMT, e0_standin(key)))
    c = CARS.next(key)
    ins.append(TxIn(*c))
    outs.append(TxOut(CAR_AMT - 300, e0_standin(key)))
    coins.append((CAR_AMT, e0_standin(key)))
    tx = Tx(ins, outs)
    for j, (_, s) in enumerate(coins):
        if s == e0_standin(key):
            sign_e0(tx, j, key, coins)
    cidx = min(j for j, (_, s) in enumerate(coins) if s == e0_standin(key))
    return tx, coins, cidx


def pairs_bundle(tx, cidx, proofs, keep):
    return put_bundle(tx, cidx, [(j, EV_PAIR, pair_payload(proofs[j])) for j in keep])


def early_spend(j):
    t = Tx([TxIn(*US[j])], [TxOut(V - 500, DEST_B)])
    sign_p2pk(t, 0, KEYS[j], SPKS[j])
    return t


def pair_setup(early=()):
    ch = pair_chain()
    ch.mine_to(10)
    tpl = pair_template()
    proofs = anchored_pairs(ch, tpl)
    for j in early:
        ch.mine([early_spend(j)])
    ch.mine_to(PT.T - 1)
    return ch, tpl, proofs


def paid(ch, dest=DEST_A, value=V - 1_000):
    return sum(1 for c in ch.node.utxos.values() if c.spk == dest and c.amount == value)


# ================================================================== direct spend of U

def test_batch_survives_one_owners_early_spend_missing_middle_pair():
    ch, tpl, proofs = pair_setup(early=(1,))
    tx, coins, cidx = batch(tpl, keep=(0, 2))
    ch.mine([pairs_bundle(tx, cidx, proofs, (0, 2))])
    assert paid(ch) == 2


def test_two_owners_spent_early_the_third_settles_alone_at_its_position():
    ch, tpl, proofs = pair_setup(early=(0, 2))
    tx, coins, cidx = batch(tpl, keep=(1,))
    assert cidx == 0                                         # the filler at position 0 carries the bundle
    ch.mine([pairs_bundle(tx, cidx, proofs, (1,))])
    assert paid(ch) == 1


def test_whole_tx_commitment_of_the_same_batch_cannot_survive_the_early_spend():
    """The current E1 binds the whole transaction (Faycal's fixed SIGHASH_ALL batch, 0 coins)."""
    ch = pair_chain()
    ch.mine_to(10)
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*U1), TxIn(*c), TxIn(*U2), TxIn(*U3)],
            [TxOut(V - 1_000, DEST_A), TxOut(CAR_AMT - 300, e0_standin(CAR_A)),
             TxOut(V - 1_000, DEST_A), TxOut(V - 1_000, DEST_A)])
    coins = [(V, S1), (CAR_AMT, e0_standin(CAR_A)), (V, S2), (V, S3)]
    t8.sign_all(tx, coins, {0: K1, 2: K2, 3: K3}, CAR_A)
    a = ch.anchor([t8.leaf(tx)])[0]
    ch.mine([early_spend(1)])
    ch.mine_to(PT.T - 1)
    full = put_bundle(tx.copy(), 1, [(j, EV_RESCUE, e1_payload(a, (1,))) for j in (0, 2, 3)])
    with pytest.raises(Invalid, match="missing or spent input"):
        ch.mine([full])


def test_the_same_pair_cannot_be_spent_by_two_batches():
    ch, tpl, proofs = pair_setup()
    tx1, _, c1 = batch(tpl, keep=(0,))
    ch.mine([pairs_bundle(tx1, c1, proofs, (0,))])
    tx2, _, c2 = batch(tpl, keep=(0, 2))
    with pytest.raises(Invalid, match="missing or spent input"):
        ch.mine([pairs_bundle(tx2, c2, proofs, (0, 2))])


def test_pair_moved_to_another_position_is_invalid():
    ch, tpl, proofs = pair_setup()
    tx, coins, cidx = batch(tpl, keep=(0, 2))
    tx.vin[1], tx.vin[2] = tx.vin[2], tx.vin[1]
    tx.vout[1], tx.vout[2] = tx.vout[2], tx.vout[1]
    coins[1], coins[2] = coins[2], coins[1]
    for j in (2, 3):
        sign_e0(tx, j, CAR_A, coins)
    put_bundle(tx, 2, [(0, EV_PAIR, pair_payload(proofs[0])), (1, EV_PAIR, pair_payload(proofs[2]))])
    with pytest.raises(Invalid, match="p2pk: bad signature"):
        ch.mine([tx])


def test_pair_with_a_changed_output_is_invalid():
    ch, tpl, proofs = pair_setup()
    tx, coins, cidx = batch(tpl, keep=(0, 2))
    tx.vout[2] = TxOut(V - 1_000, DEST_B)
    for j in (1, 3):
        sign_e0(tx, j, CAR_A, coins)
    with pytest.raises(Invalid, match="p2pk: bad signature"):
        ch.mine([pairs_bundle(tx, cidx, proofs, (0, 2))])


def test_pair_anchored_after_the_trigger_is_not_e1():
    ch = pair_chain()
    ch.mine_to(PT.T + 1)
    tpl = pair_template()
    proofs = anchored_pairs(ch, tpl)
    tx, coins, cidx = batch(tpl, keep=(0,))
    with pytest.raises(Invalid, match="anchored after the trigger"):
        ch.mine([pairs_bundle(tx, cidx, proofs, (0,))])


def test_pair_leaf_binds_the_signature_so_a_thief_cannot_pre_anchor_a_pair():
    ch = pair_chain()
    ch.mine_to(10)
    tx = Tx([TxIn(*U1)], [TxOut(V - 1_000, DEST_B)])
    a = ch.anchor([pair_leaf(tx, 0, (V, S1))])[0]          # unsigned, anchored before T
    ch.mine_to(PT.T - 1)
    c = CARS.next(CAR_A)
    post = Tx([TxIn(*U1), TxIn(*c)], [TxOut(V - 1_000, DEST_B), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
    sign_p2pk(post, 0, K1, S1, hash_type=0x83)              # signed only after the break
    sign_e0(post, 1, CAR_A, [(V, S1), (CAR_AMT, e0_standin(CAR_A))])
    put_bundle(post, 1, [(0, EV_PAIR, pair_payload(a))])
    with pytest.raises(Invalid, match="anchor: output does not carry the commitment"):
        ch.mine([post])


def test_reorg_removing_the_pairs_anchor_invalidates_the_batch():
    ch = pair_chain()
    ch.mine_to(10)
    tpl = pair_template()
    proofs = anchored_pairs(ch, tpl)                        # anchored at height 11
    ch.reorg(1, [es8.Block()])                              # replace the anchor block with an empty one
    ch.mine_to(PT.T - 1)
    tx, coins, cidx = batch(tpl, keep=(0,))
    with pytest.raises(Invalid, match="anchor"):
        ch.mine([pairs_bundle(tx, cidx, proofs, (0,))])


def test_pair_on_a_p2pkh_coin():
    spks = tuple(p2pkh(k.public_key.format()) for k in KEYS)
    ch = pair_chain(spks)
    ch.mine_to(10)
    tpl = Tx([TxIn(*u) for u in US], [TxOut(V - 1_000, DEST_A) for _ in range(3)])
    for j in range(3):
        sign_p2pkh(tpl, j, KEYS[j], hash_type=0x83)
    proofs = anchored_pairs(ch, tpl, spks)
    ch.mine_to(PT.T - 1)
    tx, coins, cidx = batch(tpl, keep=(2,), spks=spks)
    ch.mine([pairs_bundle(tx, cidx, proofs, (2,))])
    assert paid(ch) == 1


def test_pair_on_a_segwit_coin_is_refused():
    ch = chain()                                            # U is P2WPKH in test_es8
    ch.mine_to(10)
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*t8.U), TxIn(*c)], [TxOut(t8.AMT - 1_000, DEST_A), TxOut(CAR_AMT, e0_standin(CAR_A))])
    coins = [(t8.AMT, t8.SPK), (CAR_AMT, e0_standin(CAR_A))]
    t8.sign_all(tx, coins, {0: t8.ALICE}, CAR_A)
    a = ch.anchor([pair_leaf(tx, 0, coins[0])])[0]
    ch.mine_to(PT.T - 1)
    with pytest.raises(Invalid, match="P2PK or P2PKH inputs only"):
        ch.mine([put_bundle(tx, 1, [(0, EV_PAIR, pair_payload(a))])])


# ================================================================== challenge of an escrow of U

def thief_e5(ch, j=0):
    tx, d = t8.escrowing(US[j], CLASS_E5, DEST_B, car_key=CAR_B, u_spk=SPKS[j], u_key=KEYS[j], amt=V)
    t = t8.with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])
    ch.mine([t])
    return t, d


def pair_challenge(esc_tx, d, tpl, j, a):
    w = escrow_ev(EV_CHALLENGE_PAIR, pair_challenge_payload(d, tpl, j, a))
    return Tx([TxIn(esc_tx.txid, 0, witness=[w])], [tpl.vout[j]])


def test_pair_challenge_reclaims_an_e5_escrow():
    ch, tpl, proofs = pair_setup()
    ch.mine()                                               # height 100 = T
    t, d = thief_e5(ch, 2)
    fee = ch.node.validate(pair_challenge(t, d, tpl, 2, proofs[2]), ch.h + 1)
    assert fee == 1_000
    ch.mine([pair_challenge(t, d, tpl, 2, proofs[2])])
    assert paid(ch) == 1 and not any(c.spk == DEST_B for c in ch.node.utxos.values())


def test_pair_challenge_after_the_window_is_invalid():
    ch, tpl, proofs = pair_setup()
    ch.mine()
    t, d = thief_e5(ch, 0)
    ch.mine_to(t8.settle_height(ch, t, d) - 1)
    with pytest.raises(Invalid, match="challenge after the window"):
        ch.mine([pair_challenge(t, d, tpl, 0, proofs[0])])


def test_pair_challenge_reclaims_an_e3_escrow():
    ch, tpl, proofs = pair_setup()
    tx_b, d_b, a_b = t8.commit_e3(ch, u=U1, dest=DEST_B, car_key=CAR_B, u_spk=S1, u_key=K1, amt=V)
    t8.deep(ch, a_b)
    sb = t8.e3_spend(tx_b, d_b, a_b)
    ch.mine([sb])
    ch.mine([pair_challenge(sb, d_b, tpl, 0, proofs[0])])
    assert paid(ch) == 1


def test_pair_challenge_reclaims_a_re_escrow():
    """Thief's E3 escrow, then the thief's own older E3 challenge: a 0x13 re-escrow. The pair,
    anchored before T, defeats it like any E1."""
    ch, tpl, proofs = pair_setup()
    tx_b1, d_b1, a_b1 = t8.commit_e3(ch, u=U1, dest=DEST_B, car_key=CAR_B, u_spk=S1, u_key=K1, amt=V)
    tx_b2, d_b2, a_b2 = t8.commit_e3(ch, u=U1, dest=DEST_B, car_key=CAR_B, u_spk=S1, u_key=K1, amt=V)
    t8.deep(ch, a_b2)
    sb = t8.e3_spend(tx_b2, d_b2, a_b2)
    ch.mine([sb])
    out1, rd1 = t8.reesc(ch, sb, d_b2, d_b1)
    c1 = t8.challenge(sb, d_b2, tx_b1, d_b1, a_b1, [out1], CAR_B)
    ch.mine([c1])
    assert rd1.cls == 0x13
    ch.mine([pair_challenge(c1, rd1, tpl, 0, proofs[0])])
    assert paid(ch) == 1


def test_pair_challenge_with_a_bad_signature_is_invalid():
    """Someone anchors before T a pair for the coin with a signature that does not verify (no
    key yet), then challenges the thief's escrow with it."""
    ch = pair_chain()
    ch.mine_to(10)
    junk = Tx([TxIn(*US[0])], [TxOut(V - 1_000, DEST_B)])
    sign_p2pk(junk, 0, K1, S1, hash_type=0x83)
    junk.vout[0] = TxOut(V - 1_000, DEST_A)                 # signature no longer matches the output
    a = ch.anchor([pair_leaf(junk, 0, (V, S1))])[0]
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    with pytest.raises(Invalid, match="p2pk: bad signature"):
        ch.mine([pair_challenge(t, d, junk, 0, a)])


def test_pair_challenge_anchored_after_the_trigger_is_invalid():
    ch = pair_chain()
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    tpl = pair_template()
    proofs = anchored_pairs(ch, tpl)
    with pytest.raises(Invalid, match="pair challenge anchored at or after the trigger"):
        ch.mine([pair_challenge(t, d, tpl, 0, proofs[0])])


def test_pair_challenge_on_a_segwit_escrow_is_refused():
    ch = chain()
    ch.mine_to(10)
    tx = Tx([TxIn(*t8.U)], [TxOut(t8.AMT - 1_000, DEST_A)])
    a = ch.anchor([pair_leaf(tx, 0, (t8.AMT, t8.SPK))])[0]
    ch.mine_to(PT.T - 1)
    t, d = t8.e5_theft(ch)
    ch.mine([t])
    with pytest.raises(Invalid, match="P2PK or P2PKH inputs only"):
        ch.mine([pair_challenge(t, d, tx, 0, a)])


def test_pair_challenge_output_may_not_exceed_the_escrow():
    ch = pair_chain()
    ch.mine_to(10)
    tpl = pair_template(values=(V + 5, V, V))
    proofs = anchored_pairs(ch, tpl)
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    with pytest.raises(Invalid, match="committed outputs exceed the escrowed value"):
        ch.mine([pair_challenge(t, d, tpl, 0, proofs[0])])


def test_pair_challenge_output_may_not_be_escrow_form():
    ch = pair_chain()
    ch.mine_to(10)
    esc_spk = es8.ESCROW_PREFIX + b"\x00" * 32
    tpl = pair_template(dests=(esc_spk, DEST_A, DEST_A))
    proofs = anchored_pairs(ch, tpl)
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    with pytest.raises(Invalid, match="no escrow outputs"):
        ch.mine([pair_challenge(t, d, tpl, 0, proofs[0])])


def test_pair_challenge_for_another_coin_does_not_verify():
    """Owner 2's pair presented against the escrow of owner 1's coin."""
    ch, tpl, proofs = pair_setup()
    ch.mine()
    t, d = thief_e5(ch, 0)
    with pytest.raises(Invalid, match="p2pk: bad signature"):
        ch.mine([pair_challenge(t, d, tpl, 1, proofs[1])])


def test_reason_ids_for_the_pair_rules():
    for m in ("pair rescue: no output at the input's position", "pair rescue: P2PK or P2PKH inputs only",
              "pair challenge anchored at or after the trigger"):
        assert es8.reason_id(Invalid(m)).startswith("PAIR.")


def test_a_post_trigger_pair_with_someone_elses_anchor_cannot_challenge():
    """The thief, holding the broken key after T, signs a pair for owner 1's coin to itself and
    offers owner 2's pre-trigger anchor proof as if it were its own."""
    ch, tpl, proofs = pair_setup()
    ch.mine()
    t, d = thief_e5(ch, 0)
    forged = Tx([TxIn(*U1)], [TxOut(V - 1_000, DEST_B)])
    sign_p2pk(forged, 0, K1, S1, hash_type=0x83)
    with pytest.raises(Invalid, match="anchor: output does not carry the commitment"):
        ch.mine([pair_challenge(t, d, forged, 0, proofs[1])])


def test_a_post_trigger_pair_with_someone_elses_anchor_cannot_spend_u():
    ch, tpl, proofs = pair_setup()
    c = CARS.next(CAR_B)
    forged = Tx([TxIn(*U1), TxIn(*c)], [TxOut(V - 1_000, DEST_B), TxOut(CAR_AMT - 300, e0_standin(CAR_B))])
    sign_p2pk(forged, 0, K1, S1, hash_type=0x83)
    sign_e0(forged, 1, CAR_B, [(V, S1), (CAR_AMT, e0_standin(CAR_B))])
    with pytest.raises(Invalid, match="anchor: output does not carry the commitment"):
        ch.mine([put_bundle(forged, 1, [(0, EV_PAIR, pair_payload(proofs[1]))])])


# ================================================================== v2.1: bounds, hash type, compatibility

import random

import time

from es8 import (MAX_PAIR_INDEX, compact, legacy_sighash, pair_leaf_fields,
                 single_acp_sighash, u32, u64, varbytes)
from secp import ecdsa_sign


def raw_challenge(d, idx, ver, lt, seq, ss, wit, ov, ospk, a):
    """The 0x12 payload serialized from ES8 §19, independently of es8.pair_challenge_payload."""
    p = (varbytes(d.ser()) + u32(idx) + u32(ver) + u32(lt) + u32(seq) + varbytes(ss)
         + compact(len(wit)) + b"".join(varbytes(w) for w in wit) + u64(ov) + varbytes(ospk) + a.ser())
    return p


def signed_pair_at(idx, key=K1, spk=S1, u=U1, ov=V - 1_000, ospk=DEST_A, ver=2, lt=0, seq=0xfffffffd,
                   hash_type=0x83):
    """U's signature for a pair at any position, made from the hash's own fields."""
    if hash_type == 0x83:
        h = single_acp_sighash(ver, u[0], u[1], spk, seq, idx, ov, ospk, lt)
    else:                                              # ALL over a transaction with the pair at idx
        tx = Tx([TxIn(bytes([7]) * 32, j) for j in range(idx)] + [TxIn(u[0], u[1], b"", seq)],
                [TxOut(0, b"\x6a") for _ in range(idx)] + [TxOut(ov, ospk)], ver, lt)
        h = legacy_sighash(tx, idx, spk, hash_type)
    sig = ecdsa_sign(key, h) + bytes([hash_type])
    return bytes([len(sig)]) + sig


def challenge_with(ch, t, d, idx, ss, a, ov=V - 1_000, ospk=DEST_A, wit=(), seq=0xfffffffd):
    w = escrow_ev(EV_CHALLENGE_PAIR, raw_challenge(d, idx, 2, 0, seq, ss, list(wit), ov, ospk, a))
    return Tx([TxIn(t.txid, 0, witness=[w])], [TxOut(ov, ospk)])


def anchored_at(ch, idx, ss, ov=V - 1_000, ospk=DEST_A, wit=(), seq=0xfffffffd, u=U1, spk=S1):
    return ch.anchor([pair_leaf_fields(idx, u[0], u[1], seq, V, spk, ss, list(wit), ov, ospk)])[0]


def test_single_acp_sighash_equals_the_general_one():
    rng = random.Random(11)
    for _ in range(300):
        n_in, n_out = rng.randint(1, 6), rng.randint(1, 6)
        idx = rng.randrange(min(n_in, n_out))
        tx = Tx([TxIn(rng.randbytes(32), rng.randrange(5), b"", rng.randrange(2**32)) for _ in range(n_in)],
                [TxOut(rng.randrange(10**8), rng.randbytes(rng.randint(0, 40))) for _ in range(n_out)],
                rng.randrange(2**31), rng.randrange(2**32))
        spk = rng.choice((S1, p2pkh(K1.public_key.format())))
        i, o = tx.vin[idx], tx.vout[idx]
        assert legacy_sighash(tx, idx, spk, 0x83) == single_acp_sighash(
            tx.version, i.txid, i.vout, spk, i.sequence, idx, o.value, o.spk, tx.locktime)


def test_an_ordinary_p2pk_spend_signed_0x83_is_now_accepted():
    """Compatibility change (v2.1 statement): the P2PK and P2PKH checks accept 0x83 for every spend,
    as Bitcoin's existing rules do, not only for pairs. The previous prototype rejected this."""
    ch = pair_chain()
    ch.mine_to(10)
    t = Tx([TxIn(*U1)], [TxOut(V - 500, DEST_B)])
    sign_p2pk(t, 0, K1, S1, hash_type=0x83)
    es8.legacy_consensus_accepts(t, [(V, S1)])          # the pre-fork check agrees
    ch.mine([t])


def test_pair_challenge_of_a_p2pkh_coin():
    spks = tuple(p2pkh(k.public_key.format()) for k in KEYS)
    ch = pair_chain(spks)
    ch.mine_to(10)
    tpl = Tx([TxIn(*u) for u in US], [TxOut(V - 1_000, DEST_A) for _ in range(3)])
    for j in range(3):
        sign_p2pkh(tpl, j, KEYS[j], hash_type=0x83)
    proofs = anchored_pairs(ch, tpl, spks)
    ch.mine_to(PT.T)
    tx, d = t8.escrowing(U2, CLASS_E5, DEST_B, car_key=CAR_B, u_spk=spks[1], u_key=K2, amt=V)
    t = t8.with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])
    ch.mine([t])
    ch.mine([pair_challenge(t, d, tpl, 1, proofs[1])])
    assert paid(ch) == 1


def test_pair_challenge_at_position_zero():
    ch, tpl, proofs = pair_setup()
    ch.mine()
    t, d = thief_e5(ch, 0)
    ch.mine([pair_challenge(t, d, tpl, 0, proofs[0])])
    assert paid(ch) == 1


def test_pair_challenge_at_the_ceiling():
    ch = pair_chain()
    ch.mine_to(10)
    ss = signed_pair_at(MAX_PAIR_INDEX)
    a = anchored_at(ch, MAX_PAIR_INDEX, ss)
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    ch.mine([challenge_with(ch, t, d, MAX_PAIR_INDEX, ss, a)])
    assert MAX_PAIR_INDEX == 19_998 and paid(ch) == 1


def test_pair_challenge_one_past_the_ceiling_is_invalid():
    ch = pair_chain()
    ch.mine_to(10)
    ss = signed_pair_at(MAX_PAIR_INDEX + 1)               # a valid signature and anchor for that position
    a = anchored_at(ch, MAX_PAIR_INDEX + 1, ss)
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    with pytest.raises(Invalid, match="position beyond any possible transaction"):
        ch.mine([challenge_with(ch, t, d, MAX_PAIR_INDEX + 1, ss, a)])


def test_pair_challenge_at_position_0xffffffff_is_refused_at_once():
    ch, tpl, proofs = pair_setup()
    ch.mine()
    t, d = thief_e5(ch, 0)
    c = challenge_with(ch, t, d, 0xFFFFFFFF, tpl.vin[0].script_sig, proofs[0])
    t0 = time.perf_counter()
    with pytest.raises(Invalid, match="position beyond any possible transaction"):
        ch.node.validate(c, ch.h + 1)
    assert time.perf_counter() - t0 < 0.5


@pytest.mark.parametrize("idx", [0, 2])
def test_an_all_signed_pair_cannot_challenge(idx):
    ch = pair_chain()
    ch.mine_to(10)
    ss = signed_pair_at(idx, hash_type=0x01)
    a = anchored_at(ch, idx, ss)
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    with pytest.raises(Invalid, match="must be SINGLE.ANYONECANPAY"):
        ch.mine([challenge_with(ch, t, d, idx, ss, a)])


def test_a_pair_challenge_with_a_witness_is_invalid():
    ch = pair_chain()
    ch.mine_to(10)
    ss = signed_pair_at(0)
    a = anchored_at(ch, 0, ss, wit=(b"\x01",))           # the junk witness is in the anchored leaf
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    with pytest.raises(Invalid, match="has no witness"):
        ch.mine([challenge_with(ch, t, d, 0, ss, a, wit=(b"\x01",))])


def test_pair_challenge_at_the_last_height_of_the_window():
    ch, tpl, proofs = pair_setup()
    ch.mine()
    t, d = thief_e5(ch, 0)
    ch.mine_to(t8.settle_height(ch, t, d) - 2)
    ch.mine([pair_challenge(t, d, tpl, 0, proofs[0])])     # mined at s - 1
    assert paid(ch) == 1


def test_a_p2pkh_pair_signed_with_another_key_cannot_challenge():
    """Anyone can anchor, before T, a pair for someone else's P2PKH coin signed with their own key
    and carrying their own public key. The key must hash to the coin's script."""
    spk1 = p2pkh(K1.public_key.format())
    ch = chain(coins=((U1, V, spk1),), p=PT)
    ch.mine_to(10)
    h = single_acp_sighash(2, U1[0], U1[1], spk1, 0xfffffffd, 0, V - 1_000, DEST_B, 0)
    sig = ecdsa_sign(K3, h) + b"\x83"
    pub3 = K3.public_key.format()
    ss = bytes([len(sig)]) + sig + bytes([len(pub3)]) + pub3
    a = anchored_at(ch, 0, ss, ospk=DEST_B, spk=spk1)
    ch.mine_to(PT.T)
    tx, d = t8.escrowing(U1, CLASS_E5, DEST_B, car_key=CAR_B, u_spk=spk1, u_key=K1, amt=V)
    t = t8.with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])
    ch.mine([t])
    with pytest.raises(Invalid, match="p2pkh: wrong key"):
        ch.mine([challenge_with(ch, t, d, 0, ss, a, ospk=DEST_B)])


# ================================================================== v2.2: malformed signatures stay Invalid

P2PKH1 = p2pkh(K1.public_key.format())
PUB1 = K1.public_key.format()
MALFORMED = {   # scriptSig -> expected reason, for P2PK and for P2PKH
    "p2pk": [(b"", "truncated"), (b"\x00", "p2pk: wrong sighash type"), (b"\x01\x83", "p2pk: bad signature")],
    "p2pkh": [(b"", "truncated"), (b"\x00" + bytes([len(PUB1)]) + PUB1, "p2pkh: wrong key or sighash type"),
              (b"\x01\x83" + bytes([len(PUB1)]) + PUB1, "p2pkh: bad signature")],
}
CASES = [(kind, ss, why) for kind, lst in MALFORMED.items() for ss, why in lst]


def spk_of(kind):
    return S1 if kind == "p2pk" else P2PKH1


@pytest.mark.parametrize("kind,ss,why", CASES)
def test_malformed_signature_in_an_ordinary_spend_is_invalid(kind, ss, why):
    """The 8.5 behaviour, restored: v2 and v2.1 raised IndexError on an empty signature push."""
    ch = chain(coins=((U1, V, spk_of(kind)),), p=PT)
    ch.mine_to(10)
    tx = Tx([TxIn(*U1, script_sig=ss)], [TxOut(V - 500, DEST_B)])
    with pytest.raises(Invalid, match=why):
        ch.node.validate(tx, ch.h + 1)


@pytest.mark.parametrize("kind,ss,why", CASES)
def test_malformed_signature_in_a_direct_pair_is_invalid(kind, ss, why):
    ch = chain(coins=((U1, V, spk_of(kind)),), p=PT)
    ch.mine_to(10)
    a = ch.anchor([b"\x11" * 32])[0]
    ch.mine_to(PT.T - 1)
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*U1, script_sig=ss), TxIn(*c)], [TxOut(V - 1_000, DEST_A), TxOut(CAR_AMT, e0_standin(CAR_A))])
    sign_e0(tx, 1, CAR_A, [(V, spk_of(kind)), (CAR_AMT, e0_standin(CAR_A))])
    put_bundle(tx, 1, [(0, EV_PAIR, pair_payload(a))])
    with pytest.raises(Invalid, match=why):
        ch.node.validate(tx, ch.h + 1)


@pytest.mark.parametrize("kind,ss,why", CASES)
def test_malformed_signature_in_a_pair_challenge_is_invalid(kind, ss, why):
    why = "must be SINGLE.ANYONECANPAY" if "wrong" in why else why     # the challenge checks 0x83 itself
    spk = spk_of(kind)
    ch = chain(coins=((U1, V, spk),), p=PT)
    ch.mine_to(10)
    a = ch.anchor([b"\x11" * 32])[0]
    ch.mine_to(PT.T)
    tx, d = t8.escrowing(U1, CLASS_E5, DEST_B, car_key=CAR_B, u_spk=spk, u_key=K1, amt=V)
    t = t8.with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])
    ch.mine([t])
    with pytest.raises(Invalid, match=why):
        ch.node.validate(challenge_with(ch, t, d, 0, ss, a), ch.h + 1)


def test_pair_vectors_replay_from_json_alone():
    import json
    import pathlib
    import replay_vectors
    v = json.loads((pathlib.Path(__file__).parent / "es8_vectors_pair_draft.json").read_text())
    bad = [(sc["name"], b) for sc in v["scenarios"] for b in replay_vectors.replay(sc)]
    assert not bad, bad
    assert v["max_pair_index"] == MAX_PAIR_INDEX


@pytest.mark.parametrize("prefix", [b"\x4c", b"\x4d", b"\xac"])
def test_a_pair_challenge_scriptsig_must_be_direct_pushes(prefix):
    """v2.2.1: the evidence's scriptSig is parsed, not executed, and must be direct pushes. The same
    signature behind OP_PUSHDATA1 (or any non-push byte) is refused, even when anchored as such."""
    ch = pair_chain()
    ch.mine_to(10)
    good = signed_pair_at(0)
    sig = good[1:]
    ss = prefix + bytes([len(sig)]) + sig
    a = anchored_at(ch, 0, ss)
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    with pytest.raises(Invalid, match="must be direct pushes"):
        ch.mine([challenge_with(ch, t, d, 0, ss, a)])


# ================================================================== v2.3: one evidence form in both uses

def pushdata(prefix, data):
    n = len(data)
    size = {b"\x4c": n.to_bytes(1, "little"), b"\x4d": n.to_bytes(2, "little"),
            b"\x4e": n.to_bytes(4, "little")}[prefix]
    return prefix + size + data


@pytest.mark.parametrize("prefix", [b"\x4c", b"\x4d", b"\x4e"])
def test_an_ordinary_p2pk_spend_with_a_pushdata_signature_is_accepted(prefix):
    """Bitcoin's consensus rules accept OP_PUSHDATA1, 2 and 4 in a legacy scriptSig; the prototype
    now reads them, for ordinary spends and in the pre-fork check."""
    ch = pair_chain()
    t = early_spend(0)
    t.vin[0].script_sig = pushdata(prefix, t.vin[0].script_sig[1:])
    ch.mine([t])
    assert any(c.spk == DEST_B for c in ch.node.utxos.values())


@pytest.mark.parametrize("prefix", [b"\x4c", b"\x4d"])
def test_a_direct_pair_scriptsig_must_be_direct_pushes(prefix):
    """v2.3: a pair anchored with a non-minimal push is a valid ordinary spend, but it could never
    challenge, so it is refused as a direct pair too: valid evidence in both places or in neither."""
    ch = pair_chain()
    ch.mine_to(10)
    tpl = pair_template()
    tpl.vin[0].script_sig = pushdata(prefix, tpl.vin[0].script_sig[1:])
    proofs = anchored_pairs(ch, tpl)
    ch.mine_to(PT.T - 1)
    tx, coins, cidx = batch(tpl, keep=(0,))
    with pytest.raises(Invalid, match="must be direct pushes"):
        ch.mine([pairs_bundle(tx, cidx, proofs, (0,))])
    es8.legacy_consensus_accepts(tx, [(V, S1)] + coins[1:])   # the same input passes the old rules


def test_an_all_signed_direct_pair_is_refused():
    """v2.3: a pair signed SIGHASH_ALL (covering its carrier too) was accepted as a direct pair but
    could never challenge, since a challenge rebuilds only the 0x83 hash. It is now refused in both."""
    ch = pair_chain()
    ch.mine_to(10)
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*US[0]), TxIn(*c)], [TxOut(V - 1_000, DEST_A), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
    coins = [(V, S1), (CAR_AMT, e0_standin(CAR_A))]
    sign_p2pk(tx, 0, K1, S1, hash_type=0x01)
    sign_e0(tx, 1, CAR_A, coins)
    a = ch.anchor([pair_leaf(tx, 0, (V, S1))])[0]
    ch.mine_to(PT.T - 1)
    with pytest.raises(Invalid, match="must be SINGLE.ANYONECANPAY"):
        ch.mine([put_bundle(tx, 1, [(0, EV_PAIR, pair_payload(a))])])


# ================================================================== v2.3: key encodings

PUB65 = tuple(k.public_key.format(compressed=False) for k in KEYS)
PUB33 = tuple(k.public_key.format() for k in KEYS)
# owner 1: P2PK with a 65-byte key; owner 2: P2PKH of a 65-byte key; owner 3: P2PKH of a 33-byte key
ENC_SPKS = (p2pk(PUB65[0]), p2pkh(PUB65[1]), p2pkh(PUB33[2]))
ENC_PUBS = (None, PUB65[1], PUB33[2])


def push1(b):
    return bytes([len(b)]) + b


def enc_template():
    tpl = Tx([TxIn(*u) for u in US], [TxOut(V - 1_000, DEST_A) for _ in range(3)])
    for j in range(3):
        sig = es8.ecdsa_sign(KEYS[j], es8.legacy_sighash(tpl, j, ENC_SPKS[j], 0x83)) + b"\x83"
        tpl.vin[j].script_sig = push1(sig) + (push1(ENC_PUBS[j]) if ENC_PUBS[j] else b"")
    return tpl


def test_pairs_with_compressed_and_uncompressed_keys_spend_directly():
    ch = pair_chain(ENC_SPKS)
    ch.mine_to(10)
    tpl = enc_template()
    proofs = anchored_pairs(ch, tpl, ENC_SPKS)
    ch.mine_to(PT.T - 1)
    tx, _, c = batch(tpl, keep=(0, 1, 2), spks=ENC_SPKS)
    ch.mine([pairs_bundle(tx, c, proofs, (0, 1, 2))])
    assert paid(ch) == 3


@pytest.mark.parametrize("j", [0, 1, 2])
def test_pairs_with_each_key_encoding_challenge(j):
    ch = pair_chain(ENC_SPKS)
    ch.mine_to(10)
    tpl = enc_template()
    proofs = anchored_pairs(ch, tpl, ENC_SPKS)
    ch.mine_to(PT.T)
    etx, d = t8.escrowing(US[j], CLASS_E5, DEST_B, car_key=CAR_B, u_spk=ENC_SPKS[j], u_key=KEYS[j], amt=V)
    if ENC_PUBS[j] and len(ENC_PUBS[j]) == 65:          # the escrowing spend signs with this encoding
        sig = es8.ecdsa_sign(KEYS[j], es8.legacy_sighash(etx, 0, ENC_SPKS[j], 1)) + b"\x01"
        etx.vin[0].script_sig = push1(sig) + push1(ENC_PUBS[j])
        es8.sign_e0(etx, 1, CAR_B, [(V, ENC_SPKS[j]), (CAR_AMT, e0_standin(CAR_B))])
    t = t8.with_bundle(etx, [(0, EV_NONE, e5_payload(0, DEST_B))])
    ch.mine([t])
    ch.mine([pair_challenge(t, d, tpl, j, proofs[j])])
    assert paid(ch) == 1


@pytest.mark.parametrize("j", [1, 2])
def test_a_p2pkh_pair_carrying_the_other_encoding_of_its_key_is_refused(j):
    """The key hash fixes the encoding: the right key in the other encoding does not match it."""
    ch = pair_chain(ENC_SPKS)
    ch.mine_to(10)
    other = PUB33[j] if len(ENC_PUBS[j]) == 65 else PUB65[j]
    h = es8.single_acp_sighash(2, US[j][0], US[j][1], ENC_SPKS[j], 0xfffffffd, 0, V - 1_000, DEST_A, 0)
    ss = push1(es8.ecdsa_sign(KEYS[j], h) + b"\x83") + push1(other)
    a = anchored_at(ch, 0, ss, u=US[j], spk=ENC_SPKS[j])
    ch.mine_to(PT.T)
    etx, d = t8.escrowing(US[j], CLASS_E5, DEST_B, car_key=CAR_B, u_spk=ENC_SPKS[j], u_key=KEYS[j], amt=V)
    if len(ENC_PUBS[j]) == 65:
        sig = es8.ecdsa_sign(KEYS[j], es8.legacy_sighash(etx, 0, ENC_SPKS[j], 1)) + b"\x01"
        etx.vin[0].script_sig = push1(sig) + push1(ENC_PUBS[j])
        es8.sign_e0(etx, 1, CAR_B, [(V, ENC_SPKS[j]), (CAR_AMT, e0_standin(CAR_B))])
    t = t8.with_bundle(etx, [(0, EV_NONE, e5_payload(0, DEST_B))])
    ch.mine([t])
    with pytest.raises(Invalid, match="p2pkh: wrong key"):
        ch.mine([challenge_with(ch, t, d, 0, ss, a)])


# ================================================================== v2.4: a direct pair funds its own output only

def resign_carriers(tx, coins, key=CAR_A):
    for j, (_, s) in enumerate(coins):
        if s == e0_standin(key):
            sign_e0(tx, j, key, coins)


def test_a_direct_pairs_surplus_is_fee():
    """U (50,000) pays its signed 49,000; the 1,000 it does not sign for goes to fee, as in a
    challenge. With the carrier's 300, the fee is 1,300."""
    ch, tpl, proofs = pair_setup()
    tx, coins, cidx = batch(tpl, keep=(0,))
    assert ch.node.validate(pairs_bundle(tx, cidx, proofs, (0,)), ch.h + 1) == 1_300


def test_a_direct_pairs_surplus_cannot_fund_another_output():
    """v2.4: before, the assembler could move U's unsigned 1,000 into its own carrier change."""
    ch, tpl, proofs = pair_setup()
    tx, coins, cidx = batch(tpl, keep=(0,))
    tx.vout[-1].value += 500
    resign_carriers(tx, coins)
    with pytest.raises(Invalid, match="outputs exceed value from non-escrowed inputs"):
        ch.mine([pairs_bundle(tx, cidx, proofs, (0,))])


def test_a_direct_pair_signing_more_than_u_is_refused():
    """v2.4: a pair whose signed output exceeds U's amount cannot challenge, so it cannot spend either."""
    ch = pair_chain()
    ch.mine_to(10)
    tpl = pair_template(values=(V + 5, V - 1_000, V - 1_000))
    proofs = anchored_pairs(ch, tpl)
    ch.mine_to(PT.T - 1)
    tx, coins, cidx = batch(tpl, keep=(0,))
    with pytest.raises(Invalid, match="signed output exceeds U's amount"):
        ch.mine([pairs_bundle(tx, cidx, proofs, (0,))])


def test_a_direct_pair_to_an_escrow_form_output_is_refused():
    esc = b"\x53\x20" + b"\x00" * 32
    ch = pair_chain()
    ch.mine_to(10)
    tpl = pair_template(dests=(esc, DEST_A, DEST_A))
    proofs = anchored_pairs(ch, tpl)
    ch.mine_to(PT.T - 1)
    tx, coins, cidx = batch(tpl, keep=(0,))
    with pytest.raises(Invalid, match="E1 evidence: no escrow outputs"):
        ch.mine([pairs_bundle(tx, cidx, proofs, (0,))])


# ================================================================== v2.5: after Faycal's notes (Delving 3637/27)

def test_an_assemblers_whole_transaction_leaf_around_an_owners_pair_is_refused():
    """Faycal's attack: the assembler holds owner 1's 0x83 pair before T and anchors a whole-
    transaction leaf of its own (the owner's out_i as fake carrier change, and U's amount to
    itself). Before revision 8.5.2 the challenge paid the assembler 50,000. U must now be signed
    SIGHASH_ALL in whole-transaction evidence, and the fake carrier's signature fails too."""
    from es8 import EV_CHALLENGE, challenge_payload, commit_leaf
    owner_pq = e0_standin(PrivateKey(b"\x44" * 32))
    attacker = b"\x00\x14" + b"\xaa" * 20
    ch = pair_chain()
    ch.mine_to(10)
    tpl = pair_template(dests=(owner_pq, DEST_A, DEST_A))
    c = Tx([TxIn(*US[0], script_sig=tpl.vin[0].script_sig), TxIn(b"\x99" * 32, 0, witness=[b"\x00" * 64])],
           [tpl.vout[0], TxOut(V, attacker)])
    other = [(V, owner_pq)]
    a = ch.anchor([commit_leaf(c, [(V, S1)] + other, (0,))])[0]
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    steal = Tx([TxIn(t.txid, 0, witness=[escrow_ev(EV_CHALLENGE, challenge_payload(d, c, None, other, a, (0,)))])],
               [TxOut(V, attacker)])
    with pytest.raises(Invalid, match="U must be signed SIGHASH_ALL"):
        ch.mine([steal])


@pytest.mark.parametrize("hash_type", [0x83, 0x01])
def test_the_assemblers_leaf_with_a_genuine_carrier_breaks_only_the_sighash_rule(hash_type):
    """v2.5.1: the same attack with the carrier genuinely signed over its declared prevout. Signed
    0x83 (the owner's pair), only EV.U_SIGHASH refuses it; the vector is single-violation. Signed
    ALL over the same transaction, the challenge is valid: the owner signed every output."""
    from es8 import EV_CHALLENGE, challenge_payload, commit_leaf
    pq = PrivateKey(b"\x44" * 32)
    owner_pq = e0_standin(pq)
    attacker = b"\x00\x14" + b"\xaa" * 20
    ch = pair_chain()
    ch.mine_to(10)
    tpl = pair_template(dests=(owner_pq, DEST_A, DEST_A))
    c = Tx([TxIn(*US[0], script_sig=tpl.vin[0].script_sig), TxIn(b"\x99" * 32, 0, witness=[b""])],
           [tpl.vout[0], TxOut(V, attacker)])
    if hash_type == 0x01:
        sign_p2pk(c, 0, K1, S1)
    other = [(V, owner_pq)]
    sign_e0(c, 1, pq, [(V, S1)] + other)
    a = ch.anchor([commit_leaf(c, [(V, S1)] + other, (0,))])[0]
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    steal = Tx([TxIn(t.txid, 0, witness=[escrow_ev(EV_CHALLENGE, challenge_payload(d, c, None, other, a, (0,)))])],
               [TxOut(V, attacker)])
    if hash_type == 0x83:
        with pytest.raises(Invalid, match="U must be signed SIGHASH_ALL"):
            ch.mine([steal])
    else:
        ch.mine([steal])


def to_high_s(der: bytes) -> bytes:
    r, s = es8.der_rs(der)
    s = es8.SECP_N - s

    def enc(v):
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        return b"\x02" + bytes([len(b) + (b[0] >= 0x80)]) + (b"\x00" if b[0] >= 0x80 else b"") + b
    body = enc(r) + enc(s)
    return b"\x30" + bytes([len(body)]) + body


def high_s_scriptsig(ss: bytes) -> bytes:
    sig = ss[1:1 + ss[0]]
    hi = to_high_s(sig[:-1]) + sig[-1:]
    return bytes([len(hi)]) + hi + ss[1 + ss[0]:]


def test_an_ordinary_p2pk_spend_with_a_high_s_signature_is_accepted():
    """v2.5: Bitcoin's consensus accepts a high S in a legacy input; the prototype now does too."""
    ch = pair_chain()
    t = early_spend(0)
    t.vin[0].script_sig = high_s_scriptsig(t.vin[0].script_sig)
    assert es8.der_rs(t.vin[0].script_sig[1:-1])[1] > es8.SECP_N // 2
    ch.mine([t])


def high_s_sig(sig: bytes) -> bytes:
    return to_high_s(sig[:-1]) + sig[-1:]


def test_an_ordinary_p2pkh_spend_with_a_high_s_signature_is_accepted():
    """v2.5: both legacy verifiers normalise S (P2PK above; P2PKH here, with a 33-byte key)."""
    ch = pair_chain(ENC_SPKS)
    t = Tx([TxIn(*US[2])], [TxOut(V - 500, DEST_B)])
    sig = high_s_sig(es8.ecdsa_sign(K3, es8.legacy_sighash(t, 0, ENC_SPKS[2], 1)) + b"\x01")
    assert es8.der_rs(sig[:-1])[1] > es8.SECP_N // 2
    t.vin[0].script_sig = push1(sig) + push1(PUB33[2])
    ch.mine([t])


def test_an_ordinary_p2wpkh_spend_with_a_high_s_signature_is_accepted():
    """v2.5.1: consensus accepts a high S in segwit v0 too (BIP146 LOW_S is policy), so the
    P2WPKH verifier normalises S as the legacy ones do."""
    ch = t8.chain()
    tx = t8.ordinary_spend()
    tx.vin[0].witness[0] = high_s_sig(tx.vin[0].witness[0])
    assert es8.der_rs(tx.vin[0].witness[0][:-1])[1] > es8.SECP_N // 2
    ch.mine([tx])


def test_an_ordinary_p2wsh_multisig_spend_with_high_s_signatures_is_accepted():
    """v2.5.1: the P2WSH interpreter's CHECKSIG, used by CHECKMULTISIG, normalises S."""
    ch = t8.chain(coins=((t8.U, t8.AMT, t8.WSH),))
    tx = Tx([TxIn(*t8.U)], [TxOut(t8.AMT - 500, DEST_B)])
    sigs = [high_s_sig(es8.sign_p2wsh_sig(tx, 0, k, t8.MS, t8.AMT)) for k in (t8.K1, t8.K2)]
    assert all(es8.der_rs(x[:-1])[1] > es8.SECP_N // 2 for x in sigs)
    tx.vin[0].witness = [b""] + sigs + [t8.MS]
    ch.mine([tx])


def test_a_direct_pair_with_a_high_s_signature_is_refused():
    """v2.5: low S is part of the evidence form, in both uses, so implementations whose verifiers
    differ on high S cannot split on a pair."""
    ch = pair_chain()
    ch.mine_to(10)
    tpl = pair_template()
    tpl.vin[0].script_sig = high_s_scriptsig(tpl.vin[0].script_sig)
    proofs = anchored_pairs(ch, tpl)
    ch.mine_to(PT.T - 1)
    tx, coins, cidx = batch(tpl, keep=(0,))
    with pytest.raises(Invalid, match="must have low S"):
        ch.mine([pairs_bundle(tx, cidx, proofs, (0,))])


def test_a_pair_challenge_with_a_high_s_signature_is_refused():
    ch = pair_chain()
    ch.mine_to(10)
    ss = high_s_scriptsig(signed_pair_at(0))
    a = anchored_at(ch, 0, ss)
    ch.mine_to(PT.T)
    t, d = thief_e5(ch, 0)
    with pytest.raises(Invalid, match="must have low S"):
        ch.mine([challenge_with(ch, t, d, 0, ss, a)])


def test_a_direct_pair_and_a_challenge_cannot_share_an_output():
    """v2.4 forbids it (a direct pair's output is removed before matching); this pins it. Owner 1
    spends directly and owner 3's pair challenges a thief's escrow; both sign (49,000, DEST_A). One
    such output is refused, two are valid."""
    ch, tpl, proofs = pair_setup()
    ch.mine()
    t, d = thief_e5(ch, 2)
    w = pair_challenge(t, d, tpl, 2, proofs[2]).vin[0].witness

    def build(extra):
        tx, coins, cidx = batch(tpl, keep=(0,))
        tx.vin.append(TxIn(t.txid, 0, witness=list(w)))
        tx.vout.extend(extra)
        coins = coins + [(V, d.spk())]
        resign_carriers(tx, coins)
        return pairs_bundle(tx, cidx, proofs, (0,))
    with pytest.raises(Invalid, match="output fixed by evidence is missing"):
        ch.node.validate(build([]), ch.h + 1)
    ch.mine([build([TxOut(V - 1_000, DEST_A)])])
    assert paid(ch) == 2


def test_the_block_budget_for_pair_challenges():
    """v2.5: a block's 0x12 challenges may hash at most pair_blank_budget blank outputs in all
    (80,000 by default; 5 here). Two challenges at position 3 need 6: refused in one block,
    valid in two."""
    from dataclasses import replace
    ch = chain(coins=tuple((US[j], V, SPKS[j]) for j in range(3)), p=replace(PT, pair_blank_budget=5))
    ch.mine_to(10)
    ss1 = signed_pair_at(3)
    ss2 = signed_pair_at(3, key=K2, spk=S2, u=U2)
    a1, a2 = anchored_at(ch, 3, ss1), anchored_at(ch, 3, ss2, u=U2, spk=S2)
    ch.mine_to(PT.T)
    t1, d1 = thief_e5(ch, 0)
    t2, d2 = thief_e5(ch, 1)
    c1, c2 = challenge_with(ch, t1, d1, 3, ss1, a1), challenge_with(ch, t2, d2, 3, ss2, a2)
    with pytest.raises(Invalid, match="blank-output budget"):
        ch.mine([c1, c2])
    ch.mine([c1])
    ch.mine([c2])
    assert paid(ch) == 2
