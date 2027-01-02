"""Tests for the ES8 revision 8 prototype (es8.py): evidence in a carrier input, so every block
remains valid under the rules of nodes without the fork."""
import json
import pathlib
from dataclasses import replace

import pytest
from secp import PrivateKey

from es8 import (CLASS_E3, CLASS_E5, CLASS_R, EV_CHALLENGE, EV_COMMIT, EV_NONE, EV_RESCUE, EV_SETTLE,
                 EV_TAG, AnchorProof, Block, Chain, Descriptor, Invalid, Params, SoftForkViolation,
                 Tx, TxIn, TxOut, bip143_sighash, bip341_sighash, bundle, challenge_payload,
                 commit_leaf, e0_standin, e1_payload, e3_payload, e5_payload, escrow_ev,
                 legacy_consensus_accepts, legacy_sighash, p2pk, p2pkh, p2tr, p2wpkh, p2wsh, parse_tx,
                 sign_e0, sign_p2pk, sign_p2pkh, sign_p2tr, sign_p2wpkh, sign_p2wsh_sig, taproot_tweak,
                 varbytes, u32, is_e0, check_change)
import es8

HERE = pathlib.Path(__file__).parent
P = Params(T=100, W=20, k=20)
ALICE = PrivateKey(bytes.fromhex("11" * 32))      # U's key; a thief who broke it holds it too
CAR_A = PrivateKey(bytes.fromhex("aa" * 32))      # owner's post-quantum (stand-in) carrier key
CAR_B = PrivateKey(bytes.fromhex("bb" * 32))      # thief's carrier key
DEST_A = p2wpkh(PrivateKey(bytes.fromhex("22" * 32)).public_key.format())
DEST_B = p2wpkh(PrivateKey(bytes.fromhex("33" * 32)).public_key.format())
SPK = p2wpkh(ALICE.public_key.format())
AMT, CAR_AMT = 100_000, 10_000
U = (b"\x01" * 32, 0)
U2 = (b"\x02" * 32, 0)


def car_op(key, i):
    return (bytes([key.to_int() % 256]) * 31 + bytes([i]), 0)


class Carriers:
    def __init__(self):
        self.used = {}

    def next(self, key):
        i = self.used.get(key.to_int(), 0)
        self.used[key.to_int()] = i + 1
        return car_op(key, i)


CARS = Carriers()


REG, CUR = {}, [None]


def chain(coins=((U, AMT, SPK),), p=P, carriers=16):
    CARS.used = {}                       # carrier coins are numbered per chain
    fund = list(coins)
    for k in (CAR_A, CAR_B):
        fund += [(car_op(k, i), CAR_AMT, e0_standin(k)) for i in range(carriers)]
    REG.clear()
    REG.update({op: (amt, spk) for op, amt, spk in fund})
    CUR[0] = Chain(p, fund)
    return CUR[0]


def prevs(tx):
    """The prevouts an honest wallet declares: the coins the transaction actually spends."""
    out = []
    for i in tx.vin:
        op = (i.txid, i.vout)
        if op in REG:
            out.append(REG[op])
        else:
            c = CUR[0].node.utxos[op]
            out.append((c.amount, c.spk))
    return out


def dchange(tx):
    """An honest wallet's change list: the outputs it pays back to its own carriers."""
    spks = {s for _, s in prevs(tx) if is_e0(s)}
    return tuple(k for k, o in enumerate(tx.vout) if o.spk in spks)


def leaf(tx, change=None):
    return commit_leaf(tx, prevs(tx), dchange(tx) if change is None else tuple(change))




def sign_all(tx, coins, u_keys, car_key):
    """coins: [(amount, spk)] for each input; u_keys: {index: key} for EC inputs."""
    for j, key in u_keys.items():
        spk = coins[j][1]
        if spk[:2] == b"\x00\x14":
            sign_p2wpkh(tx, j, key, coins[j][0])
        elif spk[:1] == b"\x76":
            sign_p2pkh(tx, j, key)
        elif spk[-1:] == b"\xac" and len(spk) in (35, 67):
            sign_p2pk(tx, j, key, spk)
        elif spk[:2] == b"\x51\x20":
            sign_p2tr(tx, j, key, coins)
    for j, (a, s) in enumerate(coins):
        if s == e0_standin(car_key):
            sign_e0(tx, j, car_key, coins)


def escrowing(u, cls, dest, bound=0, car_key=CAR_B, u_spk=SPK, u_key=ALICE, amt=AMT, fee=500):
    """A spend of U creating an escrow, with a carrier input paying the fee. Unsigned bundle."""
    d = Descriptor(u[0], u[1], amt, u_spk, cls, dest, bound)
    c = CARS.next(car_key)
    tx = Tx([TxIn(*u), TxIn(*c)], [TxOut(amt, d.spk()), TxOut(CAR_AMT - fee, e0_standin(car_key))])
    sign_all(tx, [(amt, u_spk), (CAR_AMT, e0_standin(car_key))], {0: u_key}, car_key)
    return tx, d


def escrowing_short(bound, esc_value, dest=DEST_A, car_key=CAR_A):
    """Revision 8.5 test: a committed E3 spend of U whose escrow output holds less than U's amount."""
    d = Descriptor(U[0], U[1], AMT, SPK, CLASS_E3, dest, bound)
    c = CARS.next(car_key)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(esc_value, d.spk()), TxOut(CAR_AMT - 500, e0_standin(car_key))])
    sign_all(tx, [(AMT, SPK), (CAR_AMT, e0_standin(car_key))], {0: ALICE}, car_key)
    return tx, d


def with_bundle(tx, entries):
    t = tx.copy()
    t.vin[1].witness = t.vin[1].witness[:1] + [bundle(entries)]
    return t


def e5_theft(ch, u=U, dest=DEST_B, **kw):
    tx, d = escrowing(u, CLASS_E5, dest, **kw)
    return with_bundle(tx, [(0, EV_NONE, e5_payload(0, dest))]), d


def commit_e3(ch, u=U, dest=DEST_A, car_key=CAR_A, margin=0, bound=None, **kw):
    bound = ch.h + 1 + margin if bound is None else bound
    tx, d = escrowing(u, CLASS_E3, dest, bound, car_key=car_key, **kw)
    a = ch.anchor([leaf(tx)])[0]
    return tx, d, a


def e3_spend(tx, d, a):
    return with_bundle(tx, [(0, EV_COMMIT, e3_payload(0, d.dest_spk, d.commit_h, a, dchange(tx)))])


def challenge(esc_tx, d, committed, cdesc, a, outs, car_key, extra_ins=(), extra_coins=()):
    other = [(CAR_AMT, e0_standin(car_key))]
    w = escrow_ev(EV_CHALLENGE, challenge_payload(d, committed, cdesc, other, a, dchange(committed)))
    return Tx([TxIn(esc_tx.txid, 0, witness=[w])] + list(extra_ins), outs)


def settle(esc_tx, d):
    return Tx([TxIn(esc_tx.txid, 0, witness=[escrow_ev(EV_SETTLE, varbytes(d.ser()))])],
              [TxOut(d.amount, d.dest_spk)])


def deep(ch, a):
    ch.mine_to(a.height + P.k - 1)


def settle_height(ch, esc_tx, d, i=0):
    """Revision 8.5: an escrow's settlement height (e + W, or inherited by a re-escrow)."""
    return d.settle_h if d.cls == CLASS_R else ch.node.utxos[(esc_tx.txid, i)].height + P.W


def reesc(ch, esc_tx, d, cd, i=0):
    """Revision 8.5: the output an E3 challenge of escrow (esc_tx, d) with committed descriptor
    cd must pay, and its descriptor."""
    rd = Descriptor(d.txid, d.vout, d.amount, d.prev_spk, CLASS_R, cd.dest_spk, cd.commit_h,
                    settle_height(ch, esc_tx, d, i))
    return TxOut(d.amount, rd.spk()), rd


def settle_at_height(ch, esc_tx, d, i=0):
    """Mine to the escrow's settlement height and settle it."""
    ch.mine_to(settle_height(ch, esc_tx, d, i) - 1)
    st = Tx([TxIn(esc_tx.txid, i, witness=[escrow_ev(EV_SETTLE, varbytes(d.ser()))])],
            [TxOut(d.amount, d.dest_spk)])
    ch.mine([st])
    return st


# ================================================================== standard primitives

def test_bip143_native_p2wpkh_official_vector():
    raw = bytes.fromhex(
        "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeff"
        "ffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02"
        "202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976"
        "a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000")
    h = bip143_sighash(parse_tx(raw), 1, bytes.fromhex("1d0f172a0ecb48aee1be1f2687d2963ae33f71a1"),
                       600000000)
    assert h.hex() == "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"


def test_bip341_official_wallet_vectors_key_path():
    v = json.loads((HERE / "vectors" / "bip341_wallet_test_vectors.json").read_text())
    kp = v["keyPathSpending"][0]
    tx = parse_tx(bytes.fromhex(kp["given"]["rawUnsignedTx"]))
    pre = [(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in kp["given"]["utxosSpent"]]
    for case in kp["inputSpending"]:
        g = case["given"]
        assert bip341_sighash(tx, g["txinIndex"], pre, g["hashType"]).hex() == case["intermediary"]["sigHash"]
    assert len(kp["inputSpending"]) == 7


def test_legacy_sighash_matches_core_sighash_json():
    """Every vector in Bitcoin Core's src/test/data/sighash.json (all hash types)."""
    v = json.loads((HERE / "vectors" / "core_sighash.json").read_text())
    n = 0
    for row in v:
        if len(row) != 5:
            continue
        raw, script, idx, ht, want = row
        got = legacy_sighash(parse_tx(bytes.fromhex(raw)), idx, bytes.fromhex(script), ht & 0xffffffff)
        assert got[::-1].hex() == want, row
        n += 1
    assert n >= 500


# ================================================================== soft-fork compatibility

def test_revision5_layout_would_split_the_chain():
    """Evidence appended to a P2WPKH witness is rejected by pre-fork rules (BIP141: exactly
    two witness items); that is why revision 6 moves it to a carrier input."""
    tx, d = escrowing(U, CLASS_E5, DEST_B)
    tx.vin[0].witness = tx.vin[0].witness + [EV_TAG + b"\x01\x00" + e5_payload(0, DEST_B)]
    with pytest.raises(Invalid, match="p2wpkh: witness must be"):
        legacy_consensus_accepts(tx, [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))])


def test_carrier_layout_passes_pre_fork_rules():
    t, _ = e5_theft(None)
    legacy_consensus_accepts(t, [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))])


def test_pre_fork_check_rejects_a_duplicate_input():
    """The pre-fork check includes Core's CheckTransaction rule against spending one outpoint twice
    (1 January 2027; the Go implementation applied it and the prototype did not)."""
    c = car_op(CAR_A, 0)
    tx = Tx([TxIn(*c), TxIn(*c)], [TxOut(CAR_AMT - 500, DEST_A)])
    coins = [(CAR_AMT, e0_standin(CAR_A))] * 2
    sign_e0(tx, 0, CAR_A, coins)
    sign_e0(tx, 1, CAR_A, coins)
    with pytest.raises(Invalid, match="duplicate input"):
        legacy_consensus_accepts(tx, coins)


# every block applied in this file is also checked against pre-fork rules (Node.check_legacy);
# a violation raises SoftForkViolation, which no test expects.


# ================================================================== E5, settlement, carrier rules

def test_e5_theft_escrows_and_settles_after_w():
    ch = chain()
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch)
    ch.mine([t])
    e = ch.h
    ch.mine_to(e + P.W - 2)
    with pytest.raises(Invalid, match="before W"):
        ch.mine([settle(t, d)])
    ch.mine()
    ch.mine([settle(t, d)])
    assert any(c.spk == DEST_B for c in ch.node.utxos.values())


def test_post_trigger_ec_input_without_bundle_is_invalid():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, _ = escrowing(U, CLASS_E5, DEST_B)
    with pytest.raises(Invalid, match="without evidence bundle"):
        ch.mine([tx])


def test_bundle_must_cover_exactly_the_ec_inputs():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, _ = escrowing(U, CLASS_E5, DEST_B)
    with pytest.raises(Invalid, match="one entry per elliptic-curve input"):
        ch.mine([with_bundle(tx, [(1, EV_NONE, e5_payload(0, DEST_B))])])     # names the carrier
    with pytest.raises(Invalid, match="one entry per elliptic-curve input"):
        ch.mine([with_bundle(tx, [])])


def test_bundle_entries_must_be_strictly_ordered():
    ch = chain(coins=((U, AMT, SPK), (U2, AMT, SPK)))
    ch.mine_to(P.T - 1)
    d1 = Descriptor(U[0], 0, AMT, SPK, CLASS_E5, DEST_B, 0)
    d2 = Descriptor(U2[0], 0, AMT, SPK, CLASS_E5, DEST_B, 0)
    c = CARS.next(CAR_B)
    tx = Tx([TxIn(*U), TxIn(*U2), TxIn(*c)],
            [TxOut(AMT, d1.spk()), TxOut(AMT, d2.spk()), TxOut(CAR_AMT - 500, e0_standin(CAR_B))])
    coins = [(AMT, SPK), (AMT, SPK), (CAR_AMT, e0_standin(CAR_B))]
    sign_all(tx, coins, {0: ALICE, 1: ALICE}, CAR_B)
    good = [(0, EV_NONE, e5_payload(0, DEST_B)), (1, EV_NONE, e5_payload(1, DEST_B))]
    bad = tx.copy()
    bad.vin[2].witness = bad.vin[2].witness[:1] + [bundle(good[::-1])]
    with pytest.raises(Invalid, match="strictly increasing"):
        ch.mine([bad])
    ok = tx.copy()
    ok.vin[2].witness = ok.vin[2].witness[:1] + [bundle(good)]
    ch.mine([ok])
    assert sum(1 for c in ch.node.utxos.values() if c.spk[:2] == b"\x53\x20") == 2


def test_two_bundles_are_invalid():
    ch = chain()
    ch.mine_to(P.T - 1)
    t, _ = e5_theft(ch)
    c2 = CARS.next(CAR_B)
    t2 = Tx(t.vin + [TxIn(*c2)], t.vout + [TxOut(CAR_AMT, e0_standin(CAR_B))])
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B)), (CAR_AMT, e0_standin(CAR_B))]
    sign_all(t2, coins, {0: ALICE}, CAR_B)
    b = bundle([(0, EV_NONE, e5_payload(0, DEST_B))])
    t2.vin[1].witness.append(b)
    t2.vin[2].witness.append(b)
    with pytest.raises(Invalid, match="lowest-index carrier"):
        ch.mine([t2])


def test_bundle_before_the_trigger_is_invalid():
    ch = chain()
    t, _ = e5_theft(ch)
    with pytest.raises(Invalid, match="not allowed before the trigger"):
        ch.mine([t])


def test_carrier_signature_is_checked():
    ch = chain()
    ch.mine_to(P.T - 1)
    t, _ = e5_theft(ch)
    s = bytearray(t.vin[1].witness[0])
    s[5] ^= 1
    t.vin[1].witness[0] = bytes(s)
    with pytest.raises(Invalid, match="carrier: bad signature"):
        ch.mine([t])


def test_fee_cannot_come_from_an_escrowed_input():
    ch = chain()
    ch.mine_to(P.T - 1)
    d = Descriptor(U[0], 0, AMT, SPK, CLASS_E5, DEST_B, 0)
    c = CARS.next(CAR_B)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(AMT - 500, d.spk()), TxOut(CAR_AMT, e0_standin(CAR_B))])
    sign_all(tx, [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))], {0: ALICE}, CAR_B)
    with pytest.raises(Invalid, match="ES3"):
        ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


@pytest.mark.parametrize("mutate,match", [
    (lambda b: b"XSEV" + b[4:], "tag"),
    (lambda b: b[:4] + b"\x03" + b[5:], "version"),
    (lambda b: b[:7] + b"\x7f" + b[8:], "unknown kind"),
    (lambda b: b + b"\x00", "trailing"),
    (lambda b: b[:-1], "truncated"),
])
def test_malformed_bundle_is_invalid(mutate, match):
    ch = chain()
    ch.mine_to(P.T - 1)
    t, _ = e5_theft(ch)
    t.vin[1].witness[1] = mutate(t.vin[1].witness[1])
    with pytest.raises(Invalid, match=match):
        ch.mine([t])


# ================================================================== E3, declared bound, U and E

def e3_race(ch=None):
    ch = ch or chain()
    ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch, dest=DEST_A, car_key=CAR_A)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    deep(ch, a_b)
    sb = e3_spend(tx_b, d_b, a_b)
    ch.mine([sb])
    return ch, tx_a, d_a, a_a, sb, d_b


def test_older_bound_reclaims_a_newer_e3_escrow_u_versus_e():
    ch, tx_a, d_a, a_a, sb, d_b = e3_race()
    assert (tx_a.vin[0].txid, tx_a.vin[0].vout) == U == (d_b.txid, d_b.vout)
    out, rd = reesc(ch, sb, d_b, d_a)
    c = challenge(sb, d_b, tx_a, d_a, a_a, [out], CAR_A)
    ch.mine([c])
    settle_at_height(ch, c, rd)
    assert any(c.spk == DEST_A and c.amount == AMT for c in ch.node.utxos.values())


def test_newer_e3_cannot_challenge_an_older_one():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch, dest=DEST_A, car_key=CAR_A)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    deep(ch, a_b)
    sa = e3_spend(tx_a, d_a, a_a)
    ch.mine([sa])
    with pytest.raises(Invalid, match="strictly older"):
        ch.mine([challenge(sa, d_a, tx_b, d_b, a_b, [TxOut(AMT, DEST_B)], CAR_B)])


def test_committed_tx_spending_e_instead_of_u_is_rejected():
    ch, tx_a, d_a, a_a, sb, d_b = e3_race()
    c = CARS.next(CAR_A)
    wrong = Tx([TxIn(sb.txid, 0), TxIn(*c)], [TxOut(AMT, DEST_A)])
    a = ch.anchor([leaf(wrong)])[0]
    with pytest.raises(Invalid, match="original outpoint U"):
        ch.mine([challenge(sb, d_b, wrong, None, a, [TxOut(AMT, DEST_A)], CAR_A)])


def test_commitment_for_another_coin_cannot_challenge_this_escrow():
    ch = chain(coins=((U, AMT, SPK), (U2, AMT, SPK)))
    ch.mine_to(P.T - 1)
    tx_w, d_w, a_w = commit_e3(ch, u=U2, dest=DEST_A, car_key=CAR_A)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    deep(ch, a_b)
    sb = e3_spend(tx_b, d_b, a_b)
    ch.mine([sb])
    with pytest.raises(Invalid, match="original outpoint U"):
        ch.mine([challenge(sb, d_b, tx_w, d_w, a_w, [TxOut(AMT, DEST_A)], CAR_A)])


def test_declared_bound_priority_is_not_chronological():
    ch = chain()
    ch.mine_to(104)
    tx_a, d_a = escrowing(U, CLASS_E3, DEST_A, 110, car_key=CAR_A)
    tx_b, d_b = escrowing(U, CLASS_E3, DEST_B, 108, car_key=CAR_B)
    ch.mine_to(107)
    a_b = ch.anchor([leaf(tx_b)])[0]                  # 108
    a_a = ch.anchor([leaf(tx_a)])[0]                  # 109
    assert (a_b.height, a_a.height) == (108, 109)
    deep(ch, a_a)
    sa = e3_spend(tx_a, d_a, a_a)
    ch.mine([sa])
    out, rd = reesc(ch, sa, d_a, d_b)
    c = challenge(sa, d_a, tx_b, d_b, a_b, [out], CAR_B)
    ch.mine([c])
    settle_at_height(ch, c, rd)
    assert any(c.spk == DEST_B for c in ch.node.utxos.values())


def test_anchor_above_declared_bound_is_invalid():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, d = escrowing(U, CLASS_E3, DEST_A, ch.h + 1, car_key=CAR_A)
    ch.mine()
    a = ch.anchor([leaf(tx)])[0]
    deep(ch, a)
    with pytest.raises(Invalid, match="above the declared bound"):
        ch.mine([e3_spend(tx, d, a)])


def test_changed_signature_breaks_the_commitment():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, d, a = commit_e3(ch)
    deep(ch, a)
    other = tx.copy()
    sign_p2wpkh(other, 0, ALICE, AMT, nonce=b"\x42" * 32)
    assert other.vin[0].witness[0] != tx.vin[0].witness[0]
    with pytest.raises(Invalid, match="anchor"):
        ch.mine([e3_spend(other, d, a)])
    ch.mine([e3_spend(tx, d, a)])


def test_e3_spend_before_k_deep_is_invalid():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, d, a = commit_e3(ch)
    with pytest.raises(Invalid, match="younger than k"):
        ch.mine([e3_spend(tx, d, a)])


# ================================================================== batched anchors

def test_one_op_return_anchors_many_commitments():
    coins = tuple(((bytes([0x30 + i]) * 32, 0), AMT, SPK) for i in range(5))
    ch = chain(coins=coins, carriers=6)
    ch.mine_to(P.T - 1)
    bound = ch.h + 1
    txs = [escrowing(op, CLASS_E3, DEST_A, bound, car_key=CAR_A) for op, _, _ in coins]
    proofs = ch.anchor([leaf(t) for t, _ in txs])
    assert len({p.commit_tx for p in proofs}) == 1 and all(len(p.inner) == 3 for p in proofs)
    deep(ch, proofs[0])
    ch.mine([e3_spend(t, d, a) for (t, d), a in zip(txs, proofs)])
    assert sum(1 for c in ch.node.utxos.values() if c.spk[:2] == b"\x53\x20") == 5


def test_batched_proof_with_wrong_inner_position_fails():
    coins = tuple(((bytes([0x30 + i]) * 32, 0), AMT, SPK) for i in range(2))
    ch = chain(coins=coins)
    ch.mine_to(P.T - 1)
    bound = ch.h + 1
    txs = [escrowing(op, CLASS_E3, DEST_A, bound, car_key=CAR_A) for op, _, _ in coins]
    proofs = ch.anchor([leaf(t) for t, _ in txs])
    deep(ch, proofs[0])
    swapped = replace(proofs[0], inner_position=1)
    with pytest.raises(Invalid, match="anchor"):
        ch.mine([e3_spend(txs[0][0], txs[0][1], swapped)])


# ================================================================== E1 rescue, with a fee, and its walkthrough

def rescue(ch, dest_amt=60_000, change=39_000, u=U):
    """Pre-trigger rescue: U pays the owner's destination and change; the carrier pays its
    own change. U's 100,000 leaves a 1,000 fee from U."""
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*u), TxIn(*c)],
            [TxOut(dest_amt, DEST_A), TxOut(change, SPK), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
    sign_all(tx, [(AMT, SPK), (CAR_AMT, e0_standin(CAR_A))], {0: ALICE}, CAR_A)
    a = ch.anchor([leaf(tx)])[0]
    return tx, a


def test_rescue_settles_immediately_after_the_trigger():
    ch = chain()
    ch.mine_to(10)
    tx, a = rescue(ch)
    ch.mine_to(P.T - 1)
    ch.mine([with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, dchange(tx)))])])
    assert any(c.spk == DEST_A and c.amount == 60_000 for c in ch.node.utxos.values())


def test_rescue_challenge_reproduces_u_funded_outputs_and_drops_carrier_change():
    ch = chain()
    ch.mine_to(10)
    tx, a = rescue(ch)
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch)
    ch.mine([t])
    outs = [TxOut(60_000, DEST_A), TxOut(39_000, SPK)]        # carrier change not reproduced
    fee = ch.node.validate(challenge(t, d, tx, None, a, outs, CAR_A), ch.h + 1)
    assert fee == 1_000
    ch.mine([challenge(t, d, tx, None, a, outs, CAR_A)])


def test_rescue_challenge_missing_an_output_is_invalid():
    ch = chain()
    ch.mine_to(10)
    tx, a = rescue(ch)
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch)
    ch.mine([t])
    with pytest.raises(Invalid, match="fixed by evidence"):
        ch.mine([challenge(t, d, tx, None, a, [TxOut(60_000, DEST_A)], CAR_A)])


# ================================================================== several escrows and a sponsor

def two_thefts():
    ch = chain(coins=((U, AMT, SPK), (U2, AMT, SPK)))
    ch.mine_to(10)
    r1, a1 = rescue(ch, u=U)                                 # rescue for U
    ch.mine_to(P.T - 1)
    tx2, d2, a2 = commit_e3(ch, u=U2, dest=DEST_A, car_key=CAR_A)   # E3 for U2
    deep(ch, a2)
    t1, e1 = e5_theft(ch, u=U)
    t2, e2 = e5_theft(ch, u=U2)
    ch.mine([t1, t2])                                        # escrows k blocks after U2's bound
    return ch, (r1, a1, t1, e1), (tx2, d2, a2, t2, e2)


def double_challenge(ch, x, y, outs, break_second=False):
    r1, a1, t1, e1 = x
    tx2, d2, a2, t2, e2 = y
    w1 = escrow_ev(EV_CHALLENGE, challenge_payload(e1, r1, None, [(CAR_AMT, e0_standin(CAR_A))], a1, dchange(r1)))
    d2c = replace(d2, dest_spk=DEST_B) if break_second else d2
    w2 = escrow_ev(EV_CHALLENGE, challenge_payload(e2, tx2, d2c, [(CAR_AMT, e0_standin(CAR_A))], a2, dchange(tx2)))
    sp = CARS.next(CAR_A)
    tx = Tx([TxIn(t1.txid, 0, witness=[w1]), TxIn(t2.txid, 0, witness=[w2]), TxIn(*sp)], outs)
    sign_e0(tx, 2, CAR_A, [(AMT, e1.spk()), (AMT, e2.spk()), (CAR_AMT, e0_standin(CAR_A))])
    return tx


def with_reescrow(ch, y, outs):
    """Revision 8.5: the second escrow's E3 challenge pays a re-escrow, not U's amount to DEST_A."""
    tx2, d2, a2, t2, e2 = y
    r = reesc(ch, t2, e2, d2)[0]
    return [r if (o.value, o.spk) == (AMT, DEST_A) else o for o in outs]


def test_two_escrows_and_a_sponsor_every_satoshi_once():
    ch, x, y = two_thefts()
    outs = with_reescrow(ch, y, [TxOut(60_000, DEST_A), TxOut(39_000, SPK), TxOut(AMT, DEST_A),
                                 TxOut(CAR_AMT - 2_000, e0_standin(CAR_A))])
    tx = double_challenge(ch, x, y, outs)
    assert ch.node.validate(tx, ch.h + 1) == 1_000 + 2_000   # E1 surplus + sponsor
    ch.mine([tx])


def test_one_invalid_evidence_package_invalidates_the_whole_transaction():
    ch, x, y = two_thefts()
    outs = [TxOut(60_000, DEST_A), TxOut(39_000, SPK), TxOut(AMT, DEST_A),
            TxOut(CAR_AMT - 2_000, e0_standin(CAR_A))]
    with pytest.raises(Invalid):
        ch.mine([double_challenge(ch, x, y, outs, break_second=True)])


@pytest.mark.parametrize("outs,match", [
    # an output counted for both escrows: only one 100,000-to-DEST_A output for two needs
    ([TxOut(60_000, DEST_A), TxOut(39_000, SPK), TxOut(CAR_AMT - 2_000, e0_standin(CAR_A))],
     "fixed by evidence"),
    # the sponsor's change takes the E1 surplus
    ([TxOut(60_000, DEST_A), TxOut(39_000, SPK), TxOut(AMT, DEST_A),
      TxOut(CAR_AMT + 1_000, e0_standin(CAR_A))], "ES4"),
    # value moved between committed outputs, sponsor covering the gap
    ([TxOut(59_000, DEST_A), TxOut(40_000, SPK), TxOut(AMT, DEST_A),
      TxOut(CAR_AMT - 2_000, e0_standin(CAR_A))], "fixed by evidence"),
])
def test_every_other_allocation_is_rejected(outs, match):
    ch, x, y = two_thefts()
    with pytest.raises(Invalid, match=match):
        ch.mine([double_challenge(ch, x, y, with_reescrow(ch, y, outs))])


# ================================================================== script families spending U

def test_legacy_p2pkh_u_with_untouched_scriptsig():
    pk = p2pkh(ALICE.public_key.format())
    ch = chain(coins=((U, AMT, pk),))
    ch.mine_to(P.T - 1)
    tx, d = escrowing(U, CLASS_E5, DEST_B, u_spk=pk)
    assert tx.vin[0].witness == [] and tx.vin[0].script_sig
    ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


def test_legacy_p2pkh_e3_commitment_and_challenge():
    pk = p2pkh(ALICE.public_key.format())
    ch = chain(coins=((U, AMT, pk),))
    ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch, dest=DEST_A, car_key=CAR_A, u_spk=pk)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B, u_spk=pk)
    deep(ch, a_b)
    sb = e3_spend(tx_b, d_b, a_b)
    ch.mine([sb])
    ch.mine([challenge(sb, d_b, tx_a, d_a, a_a, [reesc(ch, sb, d_b, d_a)[0]], CAR_A)])


TR_TWEAKED, TR_KEY = taproot_tweak(ALICE)
TR_SPK = p2tr(TR_KEY)


def test_taproot_u_with_annex_untouched():
    ch = chain(coins=((U, AMT, TR_SPK),))
    ch.mine_to(P.T - 1)
    d = Descriptor(U[0], 0, AMT, TR_SPK, CLASS_E5, DEST_B, 0)
    c = CARS.next(CAR_B)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(AMT, d.spk()), TxOut(CAR_AMT - 500, e0_standin(CAR_B))])
    coins = [(AMT, TR_SPK), (CAR_AMT, e0_standin(CAR_B))]
    sign_p2tr(tx, 0, TR_TWEAKED, coins, 0, annex=b"\x50annex")
    sign_e0(tx, 1, CAR_B, coins)
    ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


def test_taproot_u_other_hash_type():
    ch = chain(coins=((U, AMT, TR_SPK),))
    ch.mine_to(P.T - 1)
    d = Descriptor(U[0], 0, AMT, TR_SPK, CLASS_E5, DEST_B, 0)
    c = CARS.next(CAR_B)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(AMT, d.spk()), TxOut(CAR_AMT - 500, e0_standin(CAR_B))])
    coins = [(AMT, TR_SPK), (CAR_AMT, e0_standin(CAR_B))]
    sign_p2tr(tx, 0, TR_TWEAKED, coins, 0x81)
    sign_e0(tx, 1, CAR_B, coins)
    ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


K1, K2 = PrivateKey(bytes.fromhex("44" * 32)), PrivateKey(bytes.fromhex("55" * 32))
MS = (b"\x74\x53\x88" + b"\x52" + b"\x21" + K1.public_key.format() + b"\x21"
      + K2.public_key.format() + b"\x52\xae")
WSH = p2wsh(MS)


def test_p2wsh_multisig_u_counts_its_own_stack():
    ch = chain(coins=((U, AMT, WSH),))
    ch.mine_to(P.T - 1)
    d = Descriptor(U[0], 0, AMT, WSH, CLASS_E5, DEST_B, 0)
    c = CARS.next(CAR_B)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(AMT, d.spk()), TxOut(CAR_AMT - 500, e0_standin(CAR_B))])
    tx.vin[0].witness = [b""] + [sign_p2wsh_sig(tx, 0, k, MS, AMT) for k in (K1, K2)] + [MS]
    sign_e0(tx, 1, CAR_B, [(AMT, WSH), (CAR_AMT, e0_standin(CAR_B))])
    ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


# ================================================================== descriptor invariants

def settled_case():
    ch = chain()
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch)
    ch.mine([t])
    ch.mine_to(ch.h + P.W - 1)
    return ch, t, d


def test_settlement_descriptor_naming_another_u_fails():
    ch, t, d = settled_case()
    with pytest.raises(Invalid, match="descriptor does not match"):
        ch.mine([settle(t, replace(d, txid=b"\x09" * 32))])


def test_settlement_descriptor_amount_mismatch_fails():
    ch, t, d = settled_case()
    with pytest.raises(Invalid, match="descriptor does not match"):
        ch.mine([settle(t, replace(d, amount=AMT - 1))])


@pytest.mark.parametrize("field", ["prev_spk", "dest_spk"])
def test_non_canonical_size_in_a_descriptor_field_is_invalid(field):
    ch, t, d = settled_case()
    ser, val = d.ser(), getattr(d, field)
    s = ser.index(bytes([len(val)]) + val)
    bad = ser[:s] + b"\xfd" + len(val).to_bytes(2, "little") + ser[s + 1:]
    w = escrow_ev(EV_SETTLE, varbytes(bad))
    with pytest.raises(Invalid, match="non-canonical"):
        ch.mine([Tx([TxIn(t.txid, 0, witness=[w])], [TxOut(AMT, DEST_B)])])


# ================================================================== reorgs on serialized transactions

def test_reorg_removing_the_commitment_anchor():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, d, a = commit_e3(ch)
    deep(ch, a)
    n = len(ch.blocks)
    rebuilt = [Block() if i == a.height else ch.blocks[i] for i in range(a.height, n)]
    ch.reorg(n - a.height, rebuilt)
    with pytest.raises(Invalid, match="anchor"):
        ch.mine([e3_spend(tx, d, a)])


def test_reorg_moving_an_anchor_above_its_bound():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, d, a = commit_e3(ch)                        # bound = a.height
    ch.reorg(1, [Block(), ch.blocks[a.height]])     # same commitment one block later
    moved = replace(a, height=a.height + 1)
    deep(ch, moved)
    with pytest.raises(Invalid, match="above the declared bound"):
        ch.mine([e3_spend(tx, d, moved)])


def test_reorg_moving_the_canary_changes_t():
    pc = Params(T=None, W=20, k=20, d=1)
    ch = chain(p=pc)
    ch.mine_to(109)
    t, _ = e5_theft(ch)
    with pytest.raises(Invalid, match="not allowed before the trigger"):
        ch.mine([t])                                # no canary: a bundle is not allowed
    ch.reorg(10, [Block() for _ in range(5)] + [Block(canary=True)] + [Block() for _ in range(4)])
    ch.mine([t])                                    # canary at 105, T = 106: escrowed
    assert any(c.spk[:2] == b"\x53\x20" for c in ch.node.utxos.values())


CANARY = Params(T=None, W=20, k=20, d=1)


def ordinary_spend(dest=DEST_B):
    """U spent with no bundle and no escrow, as before the trigger."""
    tx = Tx([TxIn(*U)], [TxOut(AMT - 500, dest)])
    sign_p2wpkh(tx, 0, ALICE, AMT)
    return tx


def ordinary_spend_u2(dest=DEST_B):
    """U2 spent with no bundle and no escrow."""
    tx = Tx([TxIn(*U2)], [TxOut(AMT - 500, dest)])
    sign_p2wpkh(tx, 0, ALICE, AMT)
    return tx


def test_canary_block_is_before_the_trigger():
    """Revision 8.6 §7: with a canary-derived trigger, d >= 1, so T = H + d is above the canary
    header's height H. An ordinary elliptic-curve spend in the canary block itself is valid without
    a carrier or an escrow, which is what lets a plain sweep of a bounty fire the canary. In H + 1
    the post-trigger rules apply."""
    ch = chain(coins=((U, AMT, SPK), (U2, AMT, SPK)), p=CANARY)
    ch.mine_to(104)
    ch.mine([ordinary_spend_u2()], canary=True)              # 105: the canary block, ordinary spend
    assert ch.node.trigger() == 106
    assert any(c.spk == DEST_B for c in ch.node.utxos.values())
    with pytest.raises(Invalid, match="without evidence bundle"):
        ch.node.validate(ordinary_spend(), ch.h + 1)         # 106: post-trigger, no evidence
    t, _ = e5_theft(ch)
    ch.mine([t])                                             # 106: the escrowing form is valid
    assert any(c.spk[:2] == b"\x53\x20" for c in ch.node.utxos.values())


@pytest.mark.parametrize("d", [0, -1])
def test_canary_trigger_rejects_d_below_one(d):
    with pytest.raises(ValueError, match="d >= 1"):
        Params(T=None, W=20, k=20, d=d)


def test_fixed_trigger_ignores_d_and_the_canary():
    """When T is a fixed height, d is unused and a canary header has no effect."""
    for d in (0, 1, 7):
        ch = chain(p=Params(T=100, W=20, k=20, d=d))
        ch.mine_to(49)
        ch.mine(canary=True)                                 # 50
        assert ch.node.trigger() == 100
        ch.mine([ordinary_spend()])                          # 51: before T, ordinary


@pytest.mark.parametrize("after", ["removed", "moved_later"])
def test_canary_reorg_invalidates_a_bundled_spend_made_after_the_old_t(after):
    """The canary at 105 sets T = 106 and an escrowing spend confirms at 106. A reorg that drops
    the canary, or moves it to 107, makes the same block invalid; the ordinary form is valid there."""
    ch = chain(p=CANARY)
    ch.mine_to(104)
    ch.mine(canary=True)                                     # 105
    t, _ = e5_theft(ch)
    ch.mine([t])                                             # 106
    theft_block = ch.blocks[106]
    new = [Block(), theft_block] + ([Block(canary=True)] if after == "moved_later" else [])
    with pytest.raises(Invalid, match="not allowed before the trigger"):
        ch.reorg(2, new)
    assert ch.h == 105                                       # the replay stopped at the theft block
    ch.mine([ordinary_spend()])                              # 106 on the new chain: no trigger yet
    assert any(c.spk == DEST_B for c in ch.node.utxos.values())


def test_canary_replaced_at_the_same_height_keeps_t():
    """A different block carrying the canary at the same height leaves T unchanged."""
    ch = chain(p=CANARY)
    ch.mine_to(104)
    ch.mine(canary=True)                                     # 105
    t, _ = e5_theft(ch)
    ch.mine([t])                                             # 106
    other = Block(commit_txs=[es8.commitment_tx(b"\x07" * 32, 7)], canary=True)
    assert other.root != ch.blocks[105].root
    ch.reorg(2, [other, ch.blocks[106]])
    assert any(c.spk[:2] == b"\x53\x20" for c in ch.node.utxos.values())


def test_canary_moved_earlier_invalidates_an_ordinary_spend():
    """An ordinary spend at 104 is valid with the canary at 105. Moving the canary to 102 (T = 103)
    makes it a post-trigger spend without evidence; the bundled form is valid there."""
    ch = chain(p=CANARY)
    ch.mine_to(103)
    ch.mine([ordinary_spend()])                              # 104
    ch.mine(canary=True)                                     # 105
    with pytest.raises(Invalid, match="without evidence bundle"):
        ch.reorg(4, [Block(canary=True), Block(), ch.blocks[104]])
    assert ch.h == 103
    t, _ = e5_theft(ch)
    ch.mine([t])                                             # 104 on the new chain: escrowed
    assert any(c.spk[:2] == b"\x53\x20" for c in ch.node.utxos.values())


def test_canary_reorg_turns_an_e3_commitment_into_invalid_e1_evidence_and_the_rescue_still_wins():
    """Canary at 100, so T = 101. Alice's E3 commitment, anchored at 101, can challenge a theft at
    104. A reorg that moves the canary to 102 (T = 103) leaves her anchor below T, so the same
    evidence is read as E1, and
    E1 evidence may not contain an escrow output (§8). It does not become a rescue. Her separate
    rescue, anchored at 11, is E1 on both chains and still reclaims the coin."""
    pc = Params(T=None, W=20, k=2, d=1)
    ch = chain(p=pc)
    ch.mine_to(10)
    tx_r, a_r = rescue(ch)                                   # 11
    ch.mine_to(99)
    ch.mine(canary=True)                                     # 100: T = 101
    tx_a, d_a, a_a = commit_e3(ch)                           # anchored at 101, bound 101
    ch.mine_to(103)
    t, d = e5_theft(ch)
    ch.mine([t])                                             # 104, bound 101 <= 104 - k
    out, _ = reesc(ch, t, d, d_a)
    ch.node.validate(challenge(t, d, tx_a, d_a, a_a, [out], CAR_A), ch.h + 1)   # E3: valid
    ch.reorg(5, [Block(), ch.blocks[101], Block(canary=True), Block(), ch.blocks[104]])
    assert ch.h == 104 and ch.node.trigger() == 103
    out, _ = reesc(ch, t, d, d_a)
    with pytest.raises(Invalid, match="E1 evidence: no escrow outputs"):
        ch.mine([challenge(t, d, tx_a, d_a, a_a, [out], CAR_A)])
    rescue_outs = [TxOut(60_000, DEST_A), TxOut(39_000, SPK)]
    ch.mine([challenge(t, d, tx_r, None, a_r, rescue_outs, CAR_A)])
    assert any(c.spk == DEST_A and c.amount == 60_000 for c in ch.node.utxos.values())


def test_canary_reorg_rebuilds_an_escrow_and_its_pending_challenge_at_the_new_height():
    """Canary at 105; a theft escrows U at 106, so s = 126. A reorg re-mines the theft at 107, so
    the escrow is rebuilt with s = 127. The owner's rescue challenge, presented at 126, is too late
    on the first chain and valid on the active one."""
    ch = chain(p=CANARY)
    ch.mine_to(10)
    tx_r, a_r = rescue(ch)                                   # 11
    ch.mine_to(104)
    ch.mine(canary=True)                                     # 105
    t, d = e5_theft(ch)
    ch.mine([t])                                             # 106
    outs = [TxOut(60_000, DEST_A), TxOut(39_000, SPK)]
    ch.mine_to(125)
    with pytest.raises(Invalid, match="challenge after the window"):
        ch.node.validate(challenge(t, d, tx_r, None, a_r, outs, CAR_A), 126)
    theft_block = ch.blocks[106]
    ch.reorg(ch.h - 105, [Block(), theft_block] + [Block() for _ in range(18)])
    assert ch.h == 125 and ch.node.utxos[(t.txid, 0)].height == 107
    ch.mine([challenge(t, d, tx_r, None, a_r, outs, CAR_A)])  # 126 < 127
    assert any(c.spk == DEST_A and c.amount == 60_000 for c in ch.node.utxos.values())


def test_reorg_removing_e_creation_block():
    ch, tx_a, d_a, a_a, sb, d_b = e3_race()
    ch.reorg(1, [Block()])                          # Bob's spend reorged out: E does not exist
    with pytest.raises(Invalid, match="missing or spent"):
        ch.mine([challenge(sb, d_b, tx_a, d_a, a_a, [TxOut(AMT, DEST_A)], CAR_A)])


def test_reorg_changing_which_commitment_has_the_stronger_bound():
    """Bob's bound 100 beats Alice's 101 on the first chain; a reorg re-mines Bob's commitment
    above his bound, so on the active chain only Alice's evidence is eligible."""
    ch = chain()
    ch.mine_to(P.T - 1)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)        # 100, bound 100
    tx_a, d_a, a_a = commit_e3(ch, dest=DEST_A, car_key=CAR_A)        # 101, bound 101
    ch.reorg(2, [Block(), ch.blocks[a_a.height], ch.blocks[a_b.height]])
    a_b2 = replace(a_b, height=a_b.height + 2)       # Bob's commitment now at 102 > bound 100
    deep(ch, a_b2)
    with pytest.raises(Invalid, match="above the declared bound"):
        ch.mine([e3_spend(tx_b, d_b, a_b2)])
    ch.mine([e3_spend(tx_a, d_a, a_a)])              # Alice's stays at 101 = her bound


# ================================================================== checks found unguarded by mutation

def flip(b, i=10):
    x = bytearray(b)
    x[i] ^= 1
    return bytes(x)


def test_bad_p2wpkh_signature_on_u_is_invalid():
    ch = chain()
    ch.mine_to(P.T - 1)
    t, _ = e5_theft(ch)
    t.vin[0].witness[0] = flip(t.vin[0].witness[0])
    with pytest.raises(Invalid, match="p2wpkh"):
        ch.mine([t])


def test_bad_p2pkh_signature_on_u_is_invalid():
    pk = p2pkh(ALICE.public_key.format())
    ch = chain(coins=((U, AMT, pk),))
    ch.mine_to(P.T - 1)
    tx, _ = escrowing(U, CLASS_E5, DEST_B, u_spk=pk)
    tx.vin[0].script_sig = flip(tx.vin[0].script_sig, 12)
    with pytest.raises(Invalid, match="p2pkh"):
        ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


def test_bad_taproot_signature_on_u_is_invalid():
    ch = chain(coins=((U, AMT, TR_SPK),))
    ch.mine_to(P.T - 1)
    d = Descriptor(U[0], 0, AMT, TR_SPK, CLASS_E5, DEST_B, 0)
    c = CARS.next(CAR_B)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(AMT, d.spk()), TxOut(CAR_AMT - 500, e0_standin(CAR_B))])
    coins = [(AMT, TR_SPK), (CAR_AMT, e0_standin(CAR_B))]
    sign_p2tr(tx, 0, TR_TWEAKED, coins)
    sign_e0(tx, 1, CAR_B, coins)
    tx.vin[0].witness[0] = flip(tx.vin[0].witness[0], 3)
    with pytest.raises(Invalid, match="taproot"):
        ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


def test_wrong_p2wsh_witness_script_is_invalid():
    ch = chain(coins=((U, AMT, WSH),))
    ch.mine_to(P.T - 1)
    d = Descriptor(U[0], 0, AMT, WSH, CLASS_E5, DEST_B, 0)
    c = CARS.next(CAR_B)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(AMT, d.spk()), TxOut(CAR_AMT - 500, e0_standin(CAR_B))])
    tx.vin[0].witness = [b"\x51"]                          # script OP_1: would pass, wrong hash
    sign_e0(tx, 1, CAR_B, [(AMT, WSH), (CAR_AMT, e0_standin(CAR_B))])
    with pytest.raises(Invalid, match="p2wsh"):
        ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


def test_trailing_bytes_inside_an_entry_payload_are_invalid():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, _ = escrowing(U, CLASS_E5, DEST_B)
    with pytest.raises(Invalid, match="trailing"):
        ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B) + b"\x00")])])


def test_rescue_anchored_after_the_trigger_is_not_e1():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, a = rescue(ch)                                       # anchored at T
    with pytest.raises(Invalid, match="rescue anchored after the trigger"):
        ch.mine([with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, dchange(tx)))])])


def test_e3_challenge_of_an_e5_escrow_needs_a_bound_k_before_it():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch)
    t, d = e5_theft(ch)
    ch.mine([t])                                             # theft right after her commitment
    with pytest.raises(Invalid, match="k blocks older"):
        ch.mine([challenge(t, d, tx_a, d_a, a_a, [TxOut(AMT, DEST_A)], CAR_A)])


def test_challenge_with_committed_tx_anchored_above_its_bound_fails():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx_a, d_a = escrowing(U, CLASS_E3, DEST_A, ch.h + 1, car_key=CAR_A)
    ch.mine()                                                # misses its bound
    a_a = ch.anchor([leaf(tx_a)])[0]
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B, bound=ch.h + 5)
    deep(ch, a_b)
    sb = e3_spend(tx_b, d_b, a_b)
    ch.mine([sb])
    with pytest.raises(Invalid, match="above its declared bound"):
        ch.mine([challenge(sb, d_b, tx_a, d_a, a_a, [TxOut(AMT, DEST_A)], CAR_A)])


def test_committed_tx_with_a_second_ec_input_is_invalid_evidence():
    ch = chain(coins=((U, AMT, SPK), (U2, AMT, SPK)))
    ch.mine_to(10)
    two = Tx([TxIn(*U), TxIn(*U2)], [TxOut(2 * AMT - 1000, DEST_A)])
    sign_p2wpkh(two, 0, ALICE, AMT)
    sign_p2wpkh(two, 1, ALICE, AMT)
    a = ch.anchor([leaf(two)])[0]
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch)
    ch.mine([t])
    w = escrow_ev(EV_CHALLENGE, challenge_payload(d, two, None, [(AMT, SPK)], a, dchange(two)))
    with pytest.raises(Invalid, match="only elliptic-curve input must be U"):
        ch.mine([Tx([TxIn(t.txid, 0, witness=[w])], [TxOut(2 * AMT - 1000, DEST_A)])])


def test_committed_tx_with_a_bad_u_signature_is_invalid_evidence():
    ch = chain()
    ch.mine_to(10)
    c = CARS.next(CAR_A)
    bad = Tx([TxIn(*U), TxIn(*c)], [TxOut(99_000, DEST_A), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
    sign_all(bad, [(AMT, SPK), (CAR_AMT, e0_standin(CAR_A))], {0: ALICE}, CAR_A)
    bad.vin[0].witness[0] = flip(bad.vin[0].witness[0])
    a = ch.anchor([leaf(bad)])[0]                     # the corrupted tx is what was anchored
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch)
    ch.mine([t])
    with pytest.raises(Invalid, match="p2wpkh"):
        ch.mine([challenge(t, d, bad, None, a, [TxOut(99_000, DEST_A)], CAR_A)])


def test_extra_escrow_output_not_named_by_any_input_is_invalid():
    ch = chain()
    ch.mine_to(P.T - 1)
    fake = Descriptor(b"\x07" * 32, 0, 5_000, SPK, CLASS_E5, DEST_B, 0)
    d = Descriptor(U[0], 0, AMT, SPK, CLASS_E5, DEST_B, 0)
    c = CARS.next(CAR_B)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(AMT, d.spk()), TxOut(5_000, fake.spk()),
                                   TxOut(CAR_AMT - 5_500, e0_standin(CAR_B))])
    sign_all(tx, [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))], {0: ALICE}, CAR_B)
    with pytest.raises(Invalid, match="without an escrowed input"):
        ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


def test_two_inputs_cannot_name_the_same_escrow_output():
    ch = chain(coins=((U, AMT, SPK), (U2, AMT, SPK)))
    ch.mine_to(P.T - 1)
    d1 = Descriptor(U[0], 0, AMT, SPK, CLASS_E5, DEST_B, 0)
    c = CARS.next(CAR_B)
    tx = Tx([TxIn(*U), TxIn(*U2), TxIn(*c)], [TxOut(AMT, d1.spk()), TxOut(CAR_AMT - 500, e0_standin(CAR_B))])
    coins = [(AMT, SPK), (AMT, SPK), (CAR_AMT, e0_standin(CAR_B))]
    sign_all(tx, coins, {0: ALICE, 1: ALICE}, CAR_B)
    tx.vin[2].witness.append(bundle([(0, EV_NONE, e5_payload(0, DEST_B)),
                                     (1, EV_NONE, e5_payload(0, DEST_B))]))
    with pytest.raises(Invalid, match="same escrow output"):
        ch.mine([tx])


def test_challenge_after_the_window_is_invalid():
    ch, tx_a, d_a, a_a, sb, d_b = e3_race()
    ch.mine_to(ch.h + P.W - 1)
    with pytest.raises(Invalid, match="after the window"):
        ch.mine([challenge(sb, d_b, tx_a, d_a, a_a, [TxOut(AMT, DEST_A)], CAR_A)])



# ================================================================== revision 7

from es8 import agg_branch, agg_climb, agg_root  # noqa: E402


def test_bundle_on_a_higher_index_carrier_is_invalid():
    ch = chain()
    ch.mine_to(P.T - 1)
    t, _ = e5_theft(ch)
    c0 = CARS.next(CAR_B)
    t2 = Tx([t.vin[0], TxIn(*c0), t.vin[1]], t.vout + [TxOut(CAR_AMT, e0_standin(CAR_B))])
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B)), (CAR_AMT, e0_standin(CAR_B))]
    t2.vin = [TxIn(i.txid, i.vout) for i in t2.vin]
    sign_all(t2, coins, {0: ALICE}, CAR_B)
    t2.vin[2].witness.append(bundle([(0, EV_NONE, e5_payload(0, DEST_B))]))   # not the lowest
    with pytest.raises(Invalid, match="lowest-index carrier"):
        ch.mine([t2])
    ok = t2.copy()
    ok.vin[2].witness = ok.vin[2].witness[:1]
    ok.vin[1].witness.append(bundle([(0, EV_NONE, e5_payload(0, DEST_B))]))
    ch.mine([ok])


def rescue_two_carriers(ch, dest=DEST_A, change=None):
    """Rescue with two carrier inputs and two carrier-change outputs."""
    c1, c2 = CARS.next(CAR_A), CARS.next(CAR_A)
    tx = Tx([TxIn(*U), TxIn(*c1), TxIn(*c2)],
            [TxOut(99_000, dest), TxOut(CAR_AMT - 100, e0_standin(CAR_A)),
             TxOut(CAR_AMT - 200, e0_standin(CAR_A))])
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_A)), (CAR_AMT, e0_standin(CAR_A))]
    sign_all(tx, coins, {0: ALICE}, CAR_A)
    return tx, ch.anchor([leaf(tx, change)])[0], (c1, c2)


def test_historical_carriers_need_not_exist_and_a_different_sponsor_pays():
    """The committed rescue had two carriers and two change outputs. One of its carriers is
    spent elsewhere before the challenge; the challenge spends only E, plus a new sponsor."""
    ch = chain()
    ch.mine_to(10)
    r, a, (c1, c2) = rescue_two_carriers(ch)
    spend_c1 = Tx([TxIn(*c1)], [TxOut(CAR_AMT - 50, e0_standin(CAR_A))])
    sign_e0(spend_c1, 0, CAR_A, [(CAR_AMT, e0_standin(CAR_A))])
    ch.mine([spend_c1])                                     # historical carrier now spent
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch)
    ch.mine([t])
    other = [(CAR_AMT, e0_standin(CAR_A)), (CAR_AMT, e0_standin(CAR_A))]
    w = escrow_ev(EV_CHALLENGE, challenge_payload(d, r, None, other, a, dchange(r)))
    sp = CARS.next(CAR_B)                                   # a different sponsor
    tx = Tx([TxIn(t.txid, 0, witness=[w]), TxIn(*sp)],
            [TxOut(99_000, DEST_A), TxOut(CAR_AMT - 1_500, e0_standin(CAR_B))])
    sign_e0(tx, 1, CAR_B, [(AMT, d.spk()), (CAR_AMT, e0_standin(CAR_B))])
    assert ch.node.validate(tx, ch.h + 1) == 1_000 + 1_500
    ch.mine([tx])


PQ_DEST = e0_standin(PrivateKey(bytes.fromhex("cc" * 32)))   # the owner's new post-quantum address


def pq_rescue(ch, change=(2,)):
    """Pre-trigger rescue paying 60,000 to the owner's post-quantum address, 39,000 change to
    U's script, and carrier change at output 2."""
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*U), TxIn(*c)],
            [TxOut(60_000, PQ_DEST), TxOut(39_000, SPK), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
    sign_all(tx, [(AMT, SPK), (CAR_AMT, e0_standin(CAR_A))], {0: ALICE}, CAR_A)
    return tx, ch.anchor([leaf(tx, change)])[0]


def stolen_after(ch):
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch)
    ch.mine([t])
    return t, d


def present(t, d, committed, other, a, change, outs, cdesc=None):
    w = escrow_ev(EV_CHALLENGE, challenge_payload(d, committed, cdesc, other, a, change))
    return Tx([TxIn(t.txid, 0, witness=[w])], outs)


def test_forged_carrier_prevout_cannot_turn_a_destination_into_fee():
    """Revision 7 attack: a presenter (the thief, or a miner rewriting the owner's challenge)
    supplied a false carrier prevout whose script equals the owner's post-quantum destination,
    so the destination was dropped as 'carrier change' and 51,300 went to fee. The leaf now
    binds the prevouts, so the forged evidence does not reach the anchored leaf."""
    ch = chain()
    ch.mine_to(10)
    r, a = pq_rescue(ch)
    t, d = stolen_after(ch)
    forged = present(t, d, r, [(10 ** 8, PQ_DEST)], a, (0,),
                     [TxOut(39_000, SPK), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
    with pytest.raises(Invalid, match="anchor"):
        ch.node.validate(forged, ch.h + 1)
    honest = present(t, d, r, [(CAR_AMT, e0_standin(CAR_A))], a, (2,),
                     [TxOut(60_000, PQ_DEST), TxOut(39_000, SPK)])
    assert ch.node.validate(honest, ch.h + 1) == 1_000
    ch.mine([honest])


def test_forged_carrier_amount_is_also_bound_by_the_leaf():
    ch = chain()
    ch.mine_to(10)
    r, a = pq_rescue(ch)
    t, d = stolen_after(ch)
    bad = present(t, d, r, [(CAR_AMT + 1, e0_standin(CAR_A))], a, (2,),
                  [TxOut(60_000, PQ_DEST), TxOut(39_000, SPK)])
    with pytest.raises(Invalid, match="anchor"):
        ch.node.validate(bad, ch.h + 1)


def test_reviewer_collision_destination_on_carrier_script_is_reproduced():
    """The reviewer's case: 5,000 to a destination equal to the carrier's script and 5,000 real
    change to the same script. The owner lists only the change; the 5,000 payment is funded by
    U and must be reproduced. A presenter cannot relabel it as change."""
    ch = chain()
    ch.mine_to(10)
    c = CARS.next(CAR_A)
    car = e0_standin(CAR_A)
    r = Tx([TxIn(*U), TxIn(*c)], [TxOut(5_000, car), TxOut(94_000, SPK), TxOut(5_000, car)])
    sign_all(r, [(AMT, SPK), (CAR_AMT, car)], {0: ALICE}, CAR_A)
    a = ch.anchor([leaf(r, (2,))])[0]
    t, d = stolen_after(ch)
    other = [(CAR_AMT, car)]
    relabel = present(t, d, r, other, a, (0, 2), [TxOut(94_000, SPK)])
    with pytest.raises(Invalid, match="anchor"):
        ch.node.validate(relabel, ch.h + 1)
    omitted = present(t, d, r, other, a, (2,), [TxOut(94_000, SPK)])
    with pytest.raises(Invalid, match="output fixed by evidence is missing"):
        ch.node.validate(omitted, ch.h + 1)
    ok = present(t, d, r, other, a, (2,), [TxOut(5_000, car), TxOut(94_000, SPK)])
    assert ch.node.validate(ok, ch.h + 1) == 1_000
    ch.mine([ok])


def test_owner_who_lists_a_destination_as_change_loses_only_his_own_value():
    """The change list is the owner's statement. If his wallet lists a real destination as
    change, the challenge drops it and that value becomes fee: an owner mistake, not an
    attack, and no one else can make it."""
    ch = chain()
    ch.mine_to(10)
    r, a, _ = rescue_two_carriers(ch, dest=e0_standin(CAR_A), change=(1, 2))
    t, d = stolen_after(ch)
    other = [(CAR_AMT, e0_standin(CAR_A)), (CAR_AMT, e0_standin(CAR_A))]
    tx = present(t, d, r, other, a, (1, 2), [TxOut(99_000, e0_standin(CAR_A))])
    assert ch.node.validate(tx, ch.h + 1) == 1_000
    capped = rescue_two_carriers(ch, dest=e0_standin(CAR_A), change=(0, 1, 2))
    tx2 = present(t, d, capped[0], other, capped[1], (0, 1, 2), [])
    with pytest.raises(Invalid, match="carrier change exceeds"):
        ch.node.validate(tx2, ch.h + 1)


@pytest.mark.parametrize("change,msg", [
    ((2, 2), "strictly increasing"), ((2, 1), "strictly increasing"), ((3,), "in range"),
    ((1,), "must pay a carrier"), ((0,), "must pay a carrier")])
def test_change_list_grammar(change, msg):
    ch = chain()
    ch.mine_to(10)
    r, a = pq_rescue(ch)
    t, d = stolen_after(ch)
    tx = present(t, d, r, [(CAR_AMT, e0_standin(CAR_A))], a, change,
                 [TxOut(60_000, PQ_DEST), TxOut(39_000, SPK)])
    with pytest.raises(Invalid, match=msg):
        ch.node.validate(tx, ch.h + 1)


def test_direct_rescue_with_a_different_change_list_misses_the_anchor():
    ch = chain()
    ch.mine_to(10)
    r, a = pq_rescue(ch)
    ch.mine_to(P.T - 1)
    with pytest.raises(Invalid, match="anchor"):
        ch.node.validate(with_bundle(r, [(0, EV_RESCUE, e1_payload(a, ()))]), ch.h + 1)
    ch.mine([with_bundle(r, [(0, EV_RESCUE, e1_payload(a, (2,)))])])
    assert any(c.spk == PQ_DEST and c.amount == 60_000 for c in ch.node.utxos.values())


def test_invalid_lowest_carrier_fails_the_transaction_with_no_fallback():
    """The bundle sits on the lowest-index carrier. If that carrier's signature is bad the
    whole transaction is invalid; nodes do not look for evidence on the next carrier."""
    ch = chain()
    ch.mine_to(P.T)
    tx, d = escrowing(U, CLASS_E5, DEST_B)
    c2 = CARS.next(CAR_B)
    tx.vin.append(TxIn(*c2))
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B)), (CAR_AMT, e0_standin(CAR_B))]
    tx.vout[1] = TxOut(2 * CAR_AMT - 500, e0_standin(CAR_B))
    sign_all(tx, coins, {0: ALICE}, CAR_B)
    good = with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])
    ch.node.validate(good, ch.h + 1)
    bad = good.copy()
    sig = bytearray(bad.vin[1].witness[0])
    sig[5] ^= 1
    bad.vin[1].witness = [bytes(sig), bad.vin[1].witness[1]]
    with pytest.raises(Invalid, match="carrier: bad signature"):
        ch.node.validate(bad, ch.h + 1)
    moved = tx.copy()                                   # bundle moved to the valid second carrier
    moved.vin[2].witness = moved.vin[2].witness[:1] + [bundle([(0, EV_NONE, e5_payload(0, DEST_B))])]
    with pytest.raises(Invalid, match="lowest-index carrier"):
        ch.node.validate(moved, ch.h + 1)


def test_reviewer_bound_example_anchored_first_but_loses():
    """Alice anchors at 101 with a loose bound 120; Bob anchors at 105 with bound 106.
    Bob's lower bound wins although Alice anchored first."""
    ch = chain()
    ch.mine_to(100)
    tx_a, d_a = escrowing(U, CLASS_E3, DEST_A, 120, car_key=CAR_A)
    a_a = ch.anchor([leaf(tx_a)])[0]
    ch.mine_to(104)
    tx_b, d_b = escrowing(U, CLASS_E3, DEST_B, 106, car_key=CAR_B)
    a_b = ch.anchor([leaf(tx_b)])[0]
    assert (a_a.height, a_b.height) == (101, 105)
    deep(ch, a_b)
    sa = e3_spend(tx_a, d_a, a_a)
    ch.mine([sa])
    out, rd = reesc(ch, sa, d_a, d_b)
    c = challenge(sa, d_a, tx_b, d_b, a_b, [out], CAR_B)
    ch.mine([c])
    settle_at_height(ch, c, rd)
    assert any(c.spk == DEST_B for c in ch.node.utxos.values())


@pytest.mark.parametrize("n", [1, 2, 3, 5, 7])
def test_batching_trees_every_leaf_climbs_to_the_root(n):
    leaves = [bytes([i]) * 32 for i in range(n)]
    root = agg_root(leaves)
    for k in range(n):
        assert agg_climb(leaves[k], agg_branch(leaves, k) if n > 1 else (), k) == root


def test_batching_position_out_of_range_is_invalid():
    leaves = [bytes([i]) * 32 for i in range(3)]
    with pytest.raises(Invalid, match="inner position"):
        agg_climb(leaves[0], agg_branch(leaves, 0), 4)


def test_batch_with_a_duplicated_leaf_proves_both_positions():
    from es8 import agg_branch, agg_climb, agg_root, tagged
    x, y = tagged("ES/vector-leaf", b"x"), tagged("ES/vector-leaf", b"y")
    leaves = [x, y, x]
    root = agg_root(leaves)
    for pos in (0, 2):
        assert agg_climb(x, agg_branch(leaves, pos), pos) == root
    ch = chain()
    ch.mine_to(10)
    r, _ = pq_rescue(ch)
    lf = leaf(r, (2,))
    proofs = ch.anchor([lf, tagged("ES/vector-leaf", b"other"), lf])
    ch.mine_to(P.T - 1)
    for a in (proofs[0], proofs[2]):
        ch.node.validate(with_bundle(r, [(0, EV_RESCUE, e1_payload(a, (2,)))]), ch.h + 1)


def test_path_with_unused_position_bits_is_invalid():
    from es8 import agg_branch, agg_climb, agg_root, tagged
    leaves = [tagged("ES/vector-leaf", bytes([i])) for i in range(2)]
    br = agg_branch(leaves, 0)
    assert agg_climb(leaves[0], br, 0) == agg_root(leaves)
    for pos in (2, 4, 6):            # the same climb if the high bits were ignored
        with pytest.raises(Invalid, match="inner position out of range"):
            agg_climb(leaves[0], br, pos)


def test_a_bad_change_list_is_invalid_directly_as_well_as_in_a_challenge():
    """A leaf is valid evidence in both places or in neither: a change list naming an output
    that does not pay a carrier fails a direct E1 or E3 spend even though it was anchored."""
    ch = chain(coins=((U, AMT, SPK), (U2, AMT, SPK)))
    ch.mine_to(10)
    r, a = pq_rescue(ch, change=(1,))                        # output 1 pays U's script
    ch.mine_to(P.T)
    tx, d = escrowing(U2, CLASS_E3, DEST_A, ch.h + 1, car_key=CAR_A)
    a3 = ch.anchor([leaf(tx, (0,))])[0]                      # output 0 is the escrow output
    with pytest.raises(Invalid, match="must pay a carrier"):
        ch.node.validate(with_bundle(r, [(0, EV_RESCUE, e1_payload(a, (1,)))]), ch.h + 1)
    ch.mine_to(a3.height + P.k)
    with pytest.raises(Invalid, match="must pay a carrier"):
        ch.node.validate(with_bundle(tx, [(0, EV_COMMIT, e3_payload(0, DEST_A, d.commit_h, a3, (0,)))]),
                         ch.h + 1)


# ================================================================== revision 8.1: clarifications

def test_honest_empty_change_list_makes_carrier_change_u_funded():
    """With an empty change list every output is funded by U, including the one paying the
    carrier's script; it must be reproduced. If the outputs then exceed U, the evidence fails."""
    ch = chain()
    ch.mine_to(10)
    c = CARS.next(CAR_A)
    car = e0_standin(CAR_A)
    r = Tx([TxIn(*U), TxIn(*c)], [TxOut(50_000, PQ_DEST), TxOut(39_000, SPK), TxOut(9_700, car)])
    sign_all(r, [(AMT, SPK), (CAR_AMT, car)], {0: ALICE}, CAR_A)
    a = ch.anchor([leaf(r, ())])[0]
    r2, a2 = pq_rescue(ch, change=())                        # 60,000 + 39,000 + 9,700 > 100,000
    t, d = stolen_after(ch)
    other = [(CAR_AMT, car)]
    missing = present(t, d, r, other, a, (), [TxOut(50_000, PQ_DEST), TxOut(39_000, SPK)])
    with pytest.raises(Invalid, match="output fixed by evidence is missing"):
        ch.node.validate(missing, ch.h + 1)
    ok = present(t, d, r, other, a, (), [TxOut(50_000, PQ_DEST), TxOut(39_000, SPK), TxOut(9_700, car)])
    assert ch.node.validate(ok, ch.h + 1) == 1_300
    over = present(t, d, r2, other, a2, (), [TxOut(60_000, PQ_DEST), TxOut(39_000, SPK),
                                              TxOut(CAR_AMT - 300, car)])
    with pytest.raises(Invalid, match="committed outputs exceed the escrowed value"):
        ch.node.validate(over, ch.h + 1)


def test_taproot_u_challenge_with_forged_prevout_fails_twice():
    """For a Taproot U, BIP341 already commits U's signature to every prevout; the leaf binds
    them as well. A forged carrier prevout fails, and an honest one passes."""
    ch = chain(coins=((U, AMT, TR_SPK),))
    ch.mine_to(10)
    c = CARS.next(CAR_A)
    car = e0_standin(CAR_A)
    r = Tx([TxIn(*U), TxIn(*c)], [TxOut(60_000, PQ_DEST), TxOut(39_000, TR_SPK), TxOut(CAR_AMT - 300, car)])
    coins = [(AMT, TR_SPK), (CAR_AMT, car)]
    sign_p2tr(r, 0, TR_TWEAKED, coins, 0)
    sign_e0(r, 1, CAR_A, coins)
    a = ch.anchor([leaf(r, (2,))])[0]
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch, u_spk=TR_SPK, u_key=TR_TWEAKED)
    ch.mine([t])
    forged = present(t, d, r, [(10 ** 8, PQ_DEST)], a, (0,),
                     [TxOut(39_000, TR_SPK), TxOut(CAR_AMT - 300, car)])
    with pytest.raises(Invalid):
        ch.node.validate(forged, ch.h + 1)
    honest = present(t, d, r, [(CAR_AMT, car)], a, (2,), [TxOut(60_000, PQ_DEST), TxOut(39_000, TR_SPK)])
    assert ch.node.validate(honest, ch.h + 1) == 1_000


def two_identical_rescues():
    ch = chain(coins=((U, AMT, SPK), (U2, AMT, SPK)))
    ch.mine_to(10)
    r1, a1 = rescue(ch, u=U)
    r2, a2 = rescue(ch, u=U2)
    ch.mine_to(P.T - 1)
    t1, e1 = e5_theft(ch, u=U)
    t2, e2 = e5_theft(ch, u=U2)
    ch.mine([t1, t2])
    return ch, (r1, a1, t1, e1), (r2, a2, t2, e2)


@pytest.mark.parametrize("copies,ok", [(2, True), (1, False)])
def test_byte_identical_outputs_from_two_escrows_each_need_their_own(copies, ok):
    """Matching is by exact (value, scriptPubKey), each output used once. Two escrows whose
    evidence fixes identical outputs need two of each; one copy cannot serve both."""
    ch, x, y = two_identical_rescues()
    ws = [escrow_ev(EV_CHALLENGE, challenge_payload(e, r, None, [(CAR_AMT, e0_standin(CAR_A))], a, dchange(r)))
          for r, a, _, e in (x, y)]
    outs = [TxOut(60_000, DEST_A), TxOut(39_000, SPK)] * copies
    tx = Tx([TxIn(x[2].txid, 0, witness=[ws[0]]), TxIn(y[2].txid, 0, witness=[ws[1]])], outs)
    if ok:
        assert ch.node.validate(tx, ch.h + 1) == 2_000
        swapped = Tx(tx.vin, [outs[1], outs[3], outs[0], outs[2]])   # order does not matter
        assert ch.node.validate(swapped, ch.h + 1) == 2_000
    else:
        with pytest.raises(Invalid, match="output fixed by evidence is missing"):
            ch.node.validate(tx, ch.h + 1)


def raw_challenge_item(d, r, prevout_bytes, change_bytes, a):
    from es8 import ESCROW_EV_VERSION
    return (EV_TAG + bytes([ESCROW_EV_VERSION, EV_CHALLENGE]) + varbytes(d.ser()) + varbytes(r.ser())
            + varbytes(b"") + prevout_bytes + change_bytes + a.ser())


MALFORMED = {
    "non-canonical count in prevout list": (b"\xfd\x01\x00", "non-canonical"),
    "missing prevout": (b"\x00", "prevouts must be given"),
    "extra prevout": (b"\x02", "prevouts must be given"),
    "trailing bytes after the anchor": (b"", "trailing"),
}


@pytest.mark.parametrize("name", list(MALFORMED))
def test_malformed_challenge_encodings_are_rejected(name):
    from es8 import u64
    ch = chain()
    ch.mine_to(10)
    r, a = pq_rescue(ch)
    t, d = stolen_after(ch)
    one = u64(CAR_AMT) + varbytes(e0_standin(CAR_A))
    head, msg = MALFORMED[name]
    if name == "non-canonical count in prevout list":
        po = head + one
    elif name == "missing prevout":
        po = head
    elif name == "extra prevout":
        po = head + one + one
    else:
        po = b"\x01" + one
    item = raw_challenge_item(d, r, po, b"\x01\x02", a) + (b"\x00" if name.startswith("trailing") else b"")
    tx = Tx([TxIn(t.txid, 0, witness=[item])], [TxOut(60_000, PQ_DEST), TxOut(39_000, SPK)])
    with pytest.raises(Invalid, match=msg):
        ch.node.validate(tx, ch.h + 1)
    if name.startswith("trailing"):        # the same bytes without the trailing byte are valid
        good = Tx([TxIn(t.txid, 0, witness=[raw_challenge_item(d, r, po, b"\x01\x02", a)])], tx.vout)
        assert ch.node.validate(good, ch.h + 1) == 1_000


def test_every_rejection_has_a_stable_reason_id():
    import re
    from es8 import REASONS
    src = (HERE / "es8.py").read_text()
    msgs = set(re.findall(r'Invalid\("([^"]*)"\)', src))
    assert msgs == set(REASONS), (msgs - set(REASONS), set(REASONS) - msgs)
    assert len(set(REASONS.values())) == len(REASONS)


def test_published_vectors_replay_from_json_alone():
    import replay_vectors
    v = json.loads((HERE / "es8_vectors.json").read_text())
    bad = [(sc["name"], b) for sc in v["scenarios"] for b in replay_vectors.replay(sc)]
    assert not bad, bad


def test_outer_position_with_unused_bits_is_invalid():
    """Revision 8.3: the outer merkle path, like the inner one, must consume every position bit."""
    ch = chain()
    ch.mine_to(10)
    r, a = pq_rescue(ch)
    ch.mine_to(P.T - 1)
    bad = replace(a, position=a.position | (1 << len(a.branch)))
    with pytest.raises(Invalid, match="outer position out of range"):
        ch.node.validate(with_bundle(r, [(0, EV_RESCUE, e1_payload(bad, (2,)))]), ch.h + 1)
    ch.node.validate(with_bundle(r, [(0, EV_RESCUE, e1_payload(a, (2,)))]), ch.h + 1)


# ================================================================== revision 8.4

FAKE = Descriptor(b"\x07" * 32, 0, 5_000, SPK, CLASS_E5, DEST_B, 0)


def _rescue_challenge_case(wrap=None):
    ch = chain()
    if wrap:
        wrap(ch)
    ch.mine_to(10)
    tx, a = rescue(ch)
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch)
    ch.mine([t])
    return ch, t, d, tx, a, [TxOut(60_000, DEST_A), TxOut(39_000, SPK)]


def _unnamed_case(name, wrap=None):
    """Returns (chain, honest tx, the same tx with an unnamed escrow-form output). wrap(ch), if
    given, is called on the fresh chain before anything is mined (the vector recorder uses it)."""
    if name == "pre_trigger_spend_of_u":
        ch = chain()
        if wrap:
            wrap(ch)
        ch.mine_to(50)
        def mk(extra):
            c = CARS.next(CAR_B)
            outs = [TxOut(AMT - 1_000 - (5_000 if extra else 0), DEST_B)]
            if extra:
                outs.append(TxOut(5_000, FAKE.spk()))
            outs.append(TxOut(CAR_AMT - 500, e0_standin(CAR_B)))
            tx = Tx([TxIn(*U), TxIn(*c)], outs)
            sign_all(tx, [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))], {0: ALICE}, CAR_B)
            return tx
        return ch, mk(False), mk(True)
    if name == "challenge_zero_value":
        ch, t, d, tx, a, outs = _rescue_challenge_case(wrap)
        return ch, challenge(t, d, tx, None, a, outs, CAR_A), \
            challenge(t, d, tx, None, a, outs + [TxOut(0, FAKE.spk())], CAR_A)
    if name == "challenge_sponsor_funded":
        ch, t, d, tx, a, outs = _rescue_challenge_case(wrap)
        def mk(extra):
            c = CARS.next(CAR_A)
            o = outs + ([TxOut(5_000, FAKE.spk())] if extra else []) \
                + [TxOut(CAR_AMT - 300 - (5_000 if extra else 0), e0_standin(CAR_A))]
            ch_tx = challenge(t, d, tx, None, a, o, CAR_A, extra_ins=[TxIn(*c)])
            coins = [(d.amount, d.spk()), (CAR_AMT, e0_standin(CAR_A))]
            sign_all(ch_tx, coins, {}, CAR_A)
            return ch_tx
        return ch, mk(False), mk(True)
    if name == "post_trigger_carriers_only":
        ch = chain()
        if wrap:
            wrap(ch)
        ch.mine_to(P.T + 5)
        def mk(extra):
            c = CARS.next(CAR_A)
            o = [TxOut(CAR_AMT - 300 - (5_000 if extra else 0), e0_standin(CAR_A))]
            if extra:
                o.insert(0, TxOut(5_000, FAKE.spk()))
            tx = Tx([TxIn(*c)], o)
            sign_all(tx, [(CAR_AMT, e0_standin(CAR_A))], {}, CAR_A)
            return tx
        return ch, mk(False), mk(True)
    raise ValueError(name)


UNNAMED_CASES = ["pre_trigger_spend_of_u", "challenge_zero_value",
                 "challenge_sponsor_funded", "post_trigger_carriers_only"]


@pytest.mark.parametrize("name", UNNAMED_CASES)
def test_unnamed_escrow_form_output_is_invalid_in_every_transaction(name):
    """Revision 8.4: after activation, an escrow-form output (OP_3 PUSH32) is valid only as the
    output an E3 or E5 entry of the same transaction names: before the trigger, in challenges and
    settlements, and in transactions with no elliptic-curve input. A second implementation read
    §7.4 as scoped to direct post-trigger spends of U; both readings fitted revision 8.3."""
    ch, honest, bad = _unnamed_case(name)
    ch.node.validate(honest, ch.h + 1)
    with pytest.raises(Invalid, match="without an escrowed input"):
        ch.node.validate(bad, ch.h + 1)


def test_trigger_beyond_32_bits_means_no_trigger():
    """Revision 8.4: heights are plain integers; canary height + d above 2^32-1 is no trigger."""
    pc = Params(T=None, W=20, k=20, d=2**32 - 5)
    ch = chain(p=pc)
    ch.mine_to(3)
    ch.mine([], canary=True)                       # canary at 4: 4 + d = 2^32 - 1, a trigger
    assert ch.node.trigger() == 2**32 - 1
    ch2 = chain(p=replace(pc, d=2**32 - 4))
    ch2.mine_to(3)
    ch2.mine([], canary=True)                      # 4 + d = 2^32: no trigger
    assert ch2.node.trigger() is None
    t, _ = e5_theft(ch2)
    with pytest.raises(Invalid, match="not allowed before the trigger"):
        ch2.node.validate(t, ch2.h + 1)


@pytest.mark.parametrize("mutate,rid", [
    (lambda b: b[:-1], "ENC.TRUNCATED"),
    (lambda b: b + b"\x00", "ENC.TRAILING"),
    (lambda b: b[:4] + b"\xfd\x01\x00" + b[5:], "ENC.NONCANONICAL"),
])
def test_malformed_embedded_commitment_tx_has_an_enc_reason(mutate, rid):
    """Revision 8.4: a malformed transaction embedded in evidence maps to an ENC.* reason."""
    ch = chain()
    ch.mine_to(10)
    r, a = pq_rescue(ch)
    ch.mine_to(P.T - 1)
    bad = replace(a, commit_tx=mutate(a.commit_tx))
    with pytest.raises(Invalid) as e:
        ch.node.validate(with_bundle(r, [(0, EV_RESCUE, e1_payload(bad, (2,)))]), ch.h + 1)
    assert es8.reason_id(e.value) == rid


# ================================================================== revision 8.5: E3 challenges re-escrow
# Under 8.4.5 the first three tests below showed the flaw: a thief's challenge of his own escrow
# settled at once. In 8.5 it pays a 0x13 re-escrow with the same settlement height.

def test_85_e3_self_challenge_re_escrows_and_the_owners_lower_bound_reclaims():
    ch = chain(); ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch, dest=DEST_A, car_key=CAR_A)          # bound 100
    tx_b1, d_b1, a_b1 = commit_e3(ch, dest=DEST_B, car_key=CAR_B)       # 101
    tx_b2, d_b2, a_b2 = commit_e3(ch, dest=DEST_B, car_key=CAR_B)       # 102
    deep(ch, a_b2)
    sb = e3_spend(tx_b2, d_b2, a_b2); ch.mine([sb])
    out1, rd1 = reesc(ch, sb, d_b2, d_b1)
    c1 = challenge(sb, d_b2, tx_b1, d_b1, a_b1, [out1], CAR_B)
    ch.mine([c1])                                                       # not final any more
    assert not any(c.spk == DEST_B for c in ch.node.utxos.values())
    out2, rd2 = reesc(ch, c1, rd1, d_a)
    assert rd2.settle_h == rd1.settle_h                                 # inherited, not restarted
    c2 = challenge(c1, rd1, tx_a, d_a, a_a, [out2], CAR_A)
    ch.mine([c2])
    settle_at_height(ch, c2, rd2)
    assert any(c.spk == DEST_A and c.amount == AMT for c in ch.node.utxos.values())


def test_85_e5_then_own_e3_does_not_beat_a_lower_bound():
    ch = chain(); ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch, dest=DEST_A, car_key=CAR_A)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    ch.mine_to(d_b.commit_h + P.k + 1)
    t, d = e5_theft(ch); ch.mine([t])
    e = ch.h
    out1, rd1 = reesc(ch, t, d, d_b)
    c1 = challenge(t, d, tx_b, d_b, a_b, [out1], CAR_B)
    ch.mine([c1])
    assert not any(c.spk == DEST_B for c in ch.node.utxos.values())      # not final any more
    out2, rd2 = reesc(ch, c1, rd1, d_a)
    c2 = challenge(c1, rd1, tx_a, d_a, a_a, [out2], CAR_A)
    ch.mine([c2])
    assert rd1.settle_h == rd2.settle_h == e + P.W
    settle_at_height(ch, c2, rd2)
    assert any(c.spk == DEST_A and c.amount == AMT for c in ch.node.utxos.values())


def test_85_self_challenge_does_not_defeat_a_pre_trigger_rescue():
    ch = chain(); ch.mine_to(10)
    tx_r, a_r = rescue(ch)
    ch.mine_to(P.T - 1)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    ch.mine_to(d_b.commit_h + P.k + 1)
    t, d = e5_theft(ch); ch.mine([t])
    out1, rd1 = reesc(ch, t, d, d_b)
    c1 = challenge(t, d, tx_b, d_b, a_b, [out1], CAR_B)
    ch.mine([c1])
    ch.mine([challenge(c1, rd1, tx_r, None, a_r, [TxOut(60_000, DEST_A), TxOut(39_000, SPK)], CAR_A)])
    assert any(c.spk == DEST_A and c.amount == 60_000 for c in ch.node.utxos.values())


def test_85_settlement_height_is_inherited_not_restarted():
    ch = chain(); ch.mine_to(P.T - 1)
    commits = [commit_e3(ch, dest=DEST_B, car_key=CAR_B) for _ in range(3)]
    ch.mine_to(commits[-1][1].commit_h + P.k + 1)
    t, d = e5_theft(ch); ch.mine([t])
    s0 = settle_height(ch, t, d)
    prev, pd = t, d
    for tx_c, d_c, a_c in reversed(commits):
        out, rd = reesc(ch, prev, pd, d_c)
        c = challenge(prev, pd, tx_c, d_c, a_c, [out], CAR_B)
        ch.mine([c])
        assert rd.settle_h == s0
        prev, pd = c, rd
    assert ch.h < s0


@pytest.mark.parametrize("field", ["txid", "vout", "amount", "prev_spk"])
def test_85_committed_descriptor_must_name_es_u_exactly(field):
    """Each of CD's four U fields must equal E's (CHAL.E3_U_MISMATCH)."""
    ch = chain(); ch.mine_to(P.T - 1)
    good = Descriptor(U[0], U[1], AMT, SPK, CLASS_E3, DEST_A, ch.h + 1)
    d_bad = replace(good, **{"txid": dict(txid=b"\x09" * 32), "vout": dict(vout=U[1] + 1),
                             "amount": dict(amount=AMT + 1), "prev_spk": dict(prev_spk=DEST_B)}[field])
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(AMT, d_bad.spk()), TxOut(CAR_AMT - 500, e0_standin(CAR_A))])
    sign_all(tx, [(AMT, SPK), (CAR_AMT, e0_standin(CAR_A))], {0: ALICE}, CAR_A)
    a = ch.anchor([leaf(tx)])[0]
    ch.mine_to(ch.h + P.k + 1)
    t, d = e5_theft(ch); ch.mine([t])
    with pytest.raises(Invalid) as e:
        ch.mine([challenge(t, d, tx, d_bad, a, [reesc(ch, t, d, d_bad)[0]], CAR_A)])
    assert es8.reason_id(e.value) == "CHAL.E3_U_MISMATCH"


def test_85_embedded_committed_tx_versus_an_ordinary_transaction():
    """A bundle-free committed tx with one 0x03 escrow output is valid evidence inside an E3
    challenge, which then creates the 0x13; the same 0x03 output in an ordinary transaction,
    with no bundle entry naming it, is rejected."""
    ch = chain(); ch.mine_to(P.T - 1)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    assert all(len(i.witness) <= 2 for i in tx_b.vin) and not any(
        len(i.witness) == 2 and i.witness[1][:4] == es8.EV_TAG for i in tx_b.vin)   # no bundle
    ch.mine_to(d_b.commit_h + P.k + 1)
    t, d = e5_theft(ch); ch.mine([t])
    out, rd = reesc(ch, t, d, d_b)
    c = challenge(t, d, tx_b, d_b, a_b, [out], CAR_B)
    ch.mine([c])
    assert (ch.node.utxos[(c.txid, 0)].amount, ch.node.utxos[(c.txid, 0)].spk) == (AMT, rd.spk())
    sp = CARS.next(CAR_A)
    ordinary = Tx([TxIn(*sp)], [TxOut(CAR_AMT - 500, d_b.spk())])
    sign_e0(ordinary, 0, CAR_A, [(CAR_AMT, e0_standin(CAR_A))])
    with pytest.raises(Invalid) as e:
        ch.mine([ordinary])
    assert es8.reason_id(e.value) == "ALLOC.UNNAMED_ESCROW_OUTPUT"


@pytest.mark.parametrize("shape", ["sig_then_bundle", "bundle_first", "three_items"])
def test_85_committed_carriers_must_carry_only_a_signature(shape):
    ch = chain(); ch.mine_to(P.T - 1)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    ch.mine_to(d_b.commit_h + P.k + 1)
    t, d = e5_theft(ch); ch.mine([t])
    bad = tx_b.copy()
    sig = bad.vin[1].witness[0]
    b = bundle([(0, EV_NONE, e5_payload(0, DEST_B))])
    bad.vin[1].witness = {"sig_then_bundle": [sig, b], "bundle_first": [b, sig],
                          "three_items": [sig, b"\x01", b"\x02"]}[shape]
    with pytest.raises(Invalid) as e:
        ch.mine([challenge(t, d, bad, d_b, a_b, [reesc(ch, t, d, d_b)[0]], CAR_B)])
    assert es8.reason_id(e.value) == "CHAL.HAS_BUNDLE"


def test_85_committed_escrow_worth_less_than_u_is_rejected():
    ch = chain(); ch.mine_to(P.T - 1)
    tx, d_s = escrowing_short(ch.h + 1, 90_000)
    a = ch.anchor([leaf(tx)])[0]
    ch.mine_to(ch.h + P.k + 1)
    t, d = e5_theft(ch); ch.mine([t])
    with pytest.raises(Invalid) as e:
        ch.mine([challenge(t, d, tx, d_s, a, [reesc(ch, t, d, d_s)[0]], CAR_A)])
    assert es8.reason_id(e.value) == "CHAL.E3_ESCROW_VALUE"


@pytest.mark.parametrize("raw,reason", [
    ("bound0", "DESC.E13_BOUND"), ("no_s", "ENC.TRUNCATED"), ("trailing", "ENC.TRAILING")])
def test_85_re_escrow_descriptor_encoding(raw, reason):
    good = Descriptor(U[0], U[1], AMT, SPK, CLASS_R, DEST_A, 100, 200)
    assert Descriptor.parse(good.ser()) == good
    b = {"bound0": replace(good, commit_h=0).ser(), "no_s": good.ser()[:-4],
         "trailing": good.ser() + b"\x00"}[raw]
    with pytest.raises(Invalid) as e:
        Descriptor.parse(b)
    assert es8.reason_id(e.value) == reason


def test_85_old_descriptor_classes_are_byte_identical():
    d3 = Descriptor(U[0], U[1], AMT, SPK, CLASS_E3, DEST_A, 100)
    d5 = Descriptor(U[0], U[1], AMT, SPK, CLASS_E5, DEST_A, 0)
    for d in (d3, d5):
        assert d.ser().endswith(u32(d.commit_h)) and Descriptor.parse(d.ser()) == d


def test_85_settlement_height_beyond_32_bits_blocks_only_e3_challenges():
    p = replace(P, W=2 ** 32)
    ch = chain(p=p); ch.mine_to(10)
    tx_r, a_r = rescue(ch)
    ch.mine_to(p.T - 1)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    ch.mine_to(d_b.commit_h + p.k + 1)
    t, d = e5_theft(ch); ch.mine([t])
    rd = Descriptor(d.txid, d.vout, d.amount, d.prev_spk, CLASS_R, d_b.dest_spk, d_b.commit_h, 0xFFFFFFFF)
    with pytest.raises(Invalid) as e:
        ch.mine([challenge(t, d, tx_b, d_b, a_b, [TxOut(AMT, rd.spk())], CAR_B)])
    assert es8.reason_id(e.value) == "ALLOC.REESCROW_HEIGHT_RANGE"
    ch.mine([challenge(t, d, tx_r, None, a_r, [TxOut(60_000, DEST_A), TxOut(39_000, SPK)], CAR_A)])


@pytest.mark.parametrize("first", ["A", "B"])
def test_85_equal_bounds_first_to_confirm_stands(first):
    ch = chain(); ch.mine_to(P.T - 1)
    bound = ch.h + 1
    tx_a, d_a = escrowing(U, CLASS_E3, DEST_A, bound, car_key=CAR_A)
    tx_b, d_b = escrowing(U, CLASS_E3, DEST_B, bound, car_key=CAR_B)
    a_a, a_b = ch.anchor([leaf(tx_a), leaf(tx_b)])
    ch.mine_to(bound + P.k + 1)
    t, d = e5_theft(ch, dest=DEST_B); ch.mine([t])
    order = [(tx_a, d_a, a_a, CAR_A), (tx_b, d_b, a_b, CAR_B)]
    if first == "B":
        order.reverse()
    (t1, d1, n1, k1), (t2, d2, n2, k2) = order
    out1, rd1 = reesc(ch, t, d, d1)
    c1 = challenge(t, d, t1, d1, n1, [out1], k1)
    ch.mine([c1])
    with pytest.raises(Invalid, match="strictly older"):
        ch.mine([challenge(c1, rd1, t2, d2, n2, [reesc(ch, c1, rd1, d2)[0]], k2)])
    settle_at_height(ch, c1, rd1)
    assert any(c.spk == d1.dest_spk for c in ch.node.utxos.values())


def test_85_two_escrows_challenged_together_each_get_their_own_re_escrow():
    ch = chain(coins=((U, AMT, SPK), (U2, AMT, SPK))); ch.mine_to(P.T - 1)
    tx1, d1, a1 = commit_e3(ch, u=U, dest=DEST_A, car_key=CAR_A)
    tx2, d2, a2 = commit_e3(ch, u=U2, dest=DEST_A, car_key=CAR_A)
    ch.mine_to(d2.commit_h + P.k + 1)
    t1, e1 = e5_theft(ch, u=U)
    t2, e2 = e5_theft(ch, u=U2)
    ch.mine([t1, t2])
    o1, r1 = reesc(ch, t1, e1, d1)
    o2, r2 = reesc(ch, t2, e2, d2)
    assert o1.spk != o2.spk                                    # each names its own U
    w1 = escrow_ev(EV_CHALLENGE, challenge_payload(e1, tx1, d1, [(CAR_AMT, e0_standin(CAR_A))], a1, dchange(tx1)))
    w2 = escrow_ev(EV_CHALLENGE, challenge_payload(e2, tx2, d2, [(CAR_AMT, e0_standin(CAR_A))], a2, dchange(tx2)))
    sp = CARS.next(CAR_A)
    outs = [o2, o1, TxOut(CAR_AMT - 1_000, e0_standin(CAR_A))]       # order is free
    tx = Tx([TxIn(t1.txid, 0, witness=[w1]), TxIn(t2.txid, 0, witness=[w2]), TxIn(*sp)], outs)
    sign_e0(tx, 2, CAR_A, [(AMT, e1.spk()), (AMT, e2.spk()), (CAR_AMT, e0_standin(CAR_A))])
    ch.mine([tx])
    assert {(c.amount, c.spk) for c in ch.node.utxos.values()} >= {(AMT, r1.spk()), (AMT, r2.spk())}


def test_85_reorg_removing_the_first_escrow_removes_its_re_escrows():
    ch = chain(); ch.mine_to(P.T - 1)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    ch.mine_to(d_b.commit_h + P.k + 1)
    t, d = e5_theft(ch); ch.mine([t])
    c1 = challenge(t, d, tx_b, d_b, a_b, [reesc(ch, t, d, d_b)[0]], CAR_B)
    ch.mine([c1])
    ch.reorg(2, [Block(), Block()])
    assert not any(es8.is_escrow(c.spk) for c in ch.node.utxos.values())


def test_85_reorg_changing_the_first_escrows_height_invalidates_the_old_re_escrow():
    ch = chain(); ch.mine_to(P.T - 1)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    ch.mine_to(d_b.commit_h + P.k + 1)
    t, d = e5_theft(ch)
    tb = ch.mine([t])
    c1 = challenge(t, d, tx_b, d_b, a_b, [reesc(ch, t, d, d_b)[0]], CAR_B)  # s for E at this height
    ch.reorg(1, [Block(), tb])                                  # E now one block later
    with pytest.raises(Invalid, match="fixed by evidence"):
        ch.mine([c1])                                           # old s no longer matches
    ch.mine([challenge(t, d, tx_b, d_b, a_b, [reesc(ch, t, d, d_b)[0]], CAR_B)])


# ================================================================== bare P2PK (the early coinbase form)

P2PK_C = p2pk(ALICE.public_key.format())                      # 33-byte key
P2PK_U = p2pk(ALICE.public_key.format(compressed=False))      # 65-byte key, as in early coinbases


def test_p2pk_spend_after_the_trigger_without_evidence_is_invalid():
    for pk in (P2PK_C, P2PK_U):
        ch = chain(coins=((U, AMT, pk),))
        ch.mine_to(P.T - 1)
        tx = Tx([TxIn(*U)], [TxOut(AMT - 500, DEST_B)])
        sign_all(tx, [(AMT, pk)], {0: ALICE}, CAR_A)
        legacy_consensus_accepts(tx, [(AMT, pk)])                # valid to a node without the fork
        with pytest.raises(Invalid, match="without evidence bundle"):
            ch.mine([tx])


@pytest.mark.parametrize("pk", [P2PK_C, P2PK_U], ids=["compressed", "uncompressed"])
def test_p2pk_spend_before_the_trigger_is_ordinary(pk):
    ch = chain(coins=((U, AMT, pk),))
    ch.mine_to(10)
    tx = Tx([TxIn(*U)], [TxOut(AMT - 500, DEST_B)])
    sign_all(tx, [(AMT, pk)], {0: ALICE}, CAR_A)
    ch.mine([tx])
    assert any(c.spk == DEST_B for c in ch.node.utxos.values())


def test_p2pk_u_escrows_with_untouched_scriptsig_and_settles_to_the_spender():
    for pk in (P2PK_C, P2PK_U):
        ch = chain(coins=((U, AMT, pk),))
        ch.mine_to(P.T - 1)
        tx, d = escrowing(U, CLASS_E5, DEST_B, u_spk=pk)
        assert tx.vin[0].witness == [] and len(tx.vin[0].script_sig) in (71, 72, 73)
        t = with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])
        legacy_consensus_accepts(t, prevs(t))
        ch.mine([t])
        ch.mine_to(settle_height(ch, t, d) - 1)
        ch.mine([settle(t, d)])
        assert any(c.spk == DEST_B and c.amount == AMT for c in ch.node.utxos.values())


@pytest.mark.parametrize("pk", [P2PK_C, P2PK_U], ids=["compressed", "uncompressed"])
def test_p2pk_rescue_settles_immediately_and_reclaims_an_escrow(pk):
    for direct in (True, False):
        ch = chain(coins=((U, AMT, pk),))
        ch.mine_to(10)
        c = CARS.next(CAR_A)
        tx = Tx([TxIn(*U), TxIn(*c)],
                [TxOut(60_000, DEST_A), TxOut(39_000, pk), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
        sign_all(tx, [(AMT, pk), (CAR_AMT, e0_standin(CAR_A))], {0: ALICE}, CAR_A)
        a = ch.anchor([leaf(tx)])[0]
        ch.mine_to(P.T - 1)
        if direct:
            ch.mine([with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, dchange(tx)))])])
        else:
            t, d = escrowing(U, CLASS_E5, DEST_B, u_spk=pk, car_key=CAR_B)
            t = with_bundle(t, [(0, EV_NONE, e5_payload(0, DEST_B))])
            ch.mine([t])
            ch.mine([challenge(t, d, tx, None, a, [TxOut(60_000, DEST_A), TxOut(39_000, pk)], CAR_A)])
        assert any(c.spk == DEST_A and c.amount == 60_000 for c in ch.node.utxos.values())


@pytest.mark.parametrize("pk", [P2PK_C, P2PK_U], ids=["compressed", "uncompressed"])
def test_p2pk_e3_commitment_and_challenge(pk):
    ch = chain(coins=((U, AMT, pk),))
    ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch, dest=DEST_A, car_key=CAR_A, u_spk=pk)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B, u_spk=pk)
    deep(ch, a_b)
    sb = e3_spend(tx_b, d_b, a_b)
    ch.mine([sb])
    ch.mine([challenge(sb, d_b, tx_a, d_a, a_a, [reesc(ch, sb, d_b, d_a)[0]], CAR_A)])


@pytest.mark.parametrize("pk", [P2PK_C, P2PK_U], ids=["compressed", "uncompressed"])
def test_bad_p2pk_signature_on_u_is_invalid(pk):
    ch = chain(coins=((U, AMT, pk),))
    ch.mine_to(P.T - 1)
    tx, _ = escrowing(U, CLASS_E5, DEST_B, u_spk=pk)
    good = tx.vin[0].script_sig
    tx.vin[0].script_sig = flip(good, 12)
    with pytest.raises(Invalid, match="p2pk"):
        ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])
    tx.vin[0].script_sig = good[:-1] + b"\x81"                # only SIGHASH_ALL is modelled
    with pytest.raises(Invalid, match="p2pk"):
        ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


# ================================================================== 8.5.1: an escrow's destination may not have escrow form

ESC_DEST = b"\x53\x20" + b"\x11" * 32        # escrow form, naming nothing


def test_e5_with_an_escrow_form_destination_is_refused():
    """Before 8.5.1 this spend was accepted, and its settlement created an escrow-form output that
    no bundle entry and no 0x13 pair names, which §4 forbids. It is now refused when created."""
    ch = chain()
    ch.mine_to(P.T - 1)
    t, _ = e5_theft(ch, dest=ESC_DEST)
    with pytest.raises(Invalid, match="escrow destination may not have escrow form"):
        ch.mine([t])


def test_e3_spend_with_an_escrow_form_destination_is_refused():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, d, a = commit_e3(ch, dest=ESC_DEST)
    deep(ch, a)
    with pytest.raises(Invalid, match="escrow destination may not have escrow form"):
        ch.mine([e3_spend(tx, d, a)])


def test_e3_challenge_whose_commitment_pays_an_escrow_form_destination_is_refused():
    """The committed transaction is never validated itself, so the challenge checks CD's D_s: the
    0x13 re-escrow would otherwise settle to an escrow-form output."""
    ch = chain()
    ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch, dest=ESC_DEST, car_key=CAR_A)
    tx_b, d_b, a_b = commit_e3(ch, dest=DEST_B, car_key=CAR_B)
    deep(ch, a_b)
    sb = e3_spend(tx_b, d_b, a_b)
    ch.mine([sb])
    out, _ = reesc(ch, sb, d_b, d_a)
    with pytest.raises(Invalid, match="escrow destination may not have escrow form"):
        ch.mine([challenge(sb, d_b, tx_a, d_a, a_a, [out], CAR_A)])


# ================================================================== 8.5.2: whole-transaction evidence is the owner's own
# (Faycal, Delving 3637/27). Anyone can anchor a leaf, so evidence built from an owner's signature
# by someone else must not reach further than the owner signed.

TR_COIN = ((U, AMT, TR_SPK),)
ATTACKER = b"\x00\x14" + b"\xaa" * 20


def test_a_holder_relabelling_the_owners_destination_as_change_is_refused():
    """A holder of the owner's SIGHASH_ALL rescue anchors a second leaf over it, declaring a
    carrier prevout that pays PQ_DEST and listing output 0 as change. Before 8.5.2 the owner's
    60,000 dropped out of the required outputs and went to fee. The carrier's signature does not
    verify against the declared prevout. The owner's own leaf still works."""
    ch = chain()
    ch.mine_to(10)
    r, a = pq_rescue(ch)
    other = [(99_000, PQ_DEST)]
    a_h = ch.anchor([commit_leaf(r, [(AMT, SPK)] + other, (0,))])[0]
    t, d = stolen_after(ch)
    variant = present(t, d, r, other, a_h, (0,), [TxOut(39_000, SPK), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
    with pytest.raises(Invalid, match="carrier's signature does not verify"):
        ch.node.validate(variant, ch.h + 1)
    ch.mine([present(t, d, r, [(CAR_AMT, e0_standin(CAR_A))], a, (2,),
                     [TxOut(60_000, PQ_DEST), TxOut(39_000, SPK)])])


def tr_rescue(ch, ht):
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(99_000, DEST_A), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
    coins = [(AMT, TR_SPK), (CAR_AMT, e0_standin(CAR_A))]
    sign_p2tr(tx, 0, TR_TWEAKED, coins, ht)
    sign_e0(tx, 1, CAR_A, coins)
    return tx, ch.anchor([leaf(tx)])[0]


@pytest.mark.parametrize("ht", [0x00, 0x01])
def test_a_taproot_rescue_signed_all_is_accepted(ht):
    ch = chain(coins=TR_COIN)
    ch.mine_to(10)
    tx, a = tr_rescue(ch, ht)
    ch.mine_to(P.T - 1)
    ch.mine([with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, dchange(tx)))])])


@pytest.mark.parametrize("ht", [0x02, 0x03, 0x81, 0x82, 0x83])
def test_a_taproot_rescue_not_signed_all_is_refused(ht):
    """8.5.2: a NONE, SINGLE or ANYONECANPAY signature on U leaves outputs or inputs that the
    owner did not sign, which a holder of the signature could fill in before anchoring."""
    ch = chain(coins=TR_COIN)
    ch.mine_to(10)
    tx, a = tr_rescue(ch, ht)
    ch.mine_to(P.T - 1)
    with pytest.raises(Invalid, match="U must be signed SIGHASH_ALL"):
        ch.mine([with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, dchange(tx)))])])


def test_a_holder_of_a_sighash_none_signature_cannot_challenge_with_outputs_of_its_own():
    """The owner signed U with SIGHASH_NONE, which commits no outputs. A holder builds a committed
    transaction spending U alone and paying itself, anchors it before T, and challenges a thief's
    escrow. Before 8.5.2 the challenge paid the holder; now U must be signed SIGHASH_ALL."""
    ch = chain(coins=TR_COIN)
    ch.mine_to(10)
    own = Tx([TxIn(*U)], [TxOut(99_000, DEST_A)])
    sign_p2tr(own, 0, TR_TWEAKED, [(AMT, TR_SPK)], 0x02)
    forged = Tx([TxIn(*U, witness=list(own.vin[0].witness))], [TxOut(AMT, ATTACKER)])
    a = ch.anchor([commit_leaf(forged, [(AMT, TR_SPK)], ())])[0]
    ch.mine_to(P.T - 1)
    t, d = e5_theft(ch, u_spk=TR_SPK, u_key=TR_TWEAKED)
    ch.mine([t])
    with pytest.raises(Invalid, match="U must be signed SIGHASH_ALL"):
        ch.node.validate(present(t, d, forged, [], a, (), [TxOut(AMT, ATTACKER)]), ch.h + 1)


# ================================================================== E3 boundaries (minimal-core test gaps)

def test_e3_spend_one_block_short_of_k_deep_fails_and_exactly_k_deep_passes():
    ch = chain(); ch.mine_to(P.T - 1)
    tx, d, a = commit_e3(ch)
    ch.mine_to(a.height + P.k - 2)
    with pytest.raises(Invalid) as e:
        ch.mine([e3_spend(tx, d, a)])                         # h = a + k - 1
    assert es8.reason_id(e.value) == "CLASS.E3_YOUNGER_THAN_K"
    assert ch.h == a.height + P.k - 2                         # the rejected block was not added
    ch.mine()                                                 # h = a + k - 1, empty
    ch.mine([e3_spend(tx, d, a)])                             # h = a + k: a = h - k
    assert ch.h == a.height + P.k


@pytest.mark.parametrize("offset,ok", [(0, True), (-1, False), (1, True)])
def test_e3_challenge_of_an_e5_escrow_at_the_e_minus_k_threshold(offset, ok):
    ch = chain(); ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch)
    b = d_a.commit_h
    ch.mine_to(b + P.k + offset - 1)
    t, d = e5_theft(ch); ch.mine([t])
    e = ch.node.utxos[(t.txid, 0)].height
    assert e == b + P.k + offset                              # bound = e - k - offset
    c = challenge(t, d, tx_a, d_a, a_a, [reesc(ch, t, d, d_a)[0]], CAR_A)
    if ok:
        ch.mine([c])
    else:
        with pytest.raises(Invalid) as err:
            ch.mine([c])
        assert es8.reason_id(err.value) == "CHAL.E3_NOT_K_OLDER"


def test_e3_thresholds_near_height_zero_do_not_wrap():
    p = replace(P, T=2)
    ch = chain(p=p); ch.mine_to(p.T - 1)
    tx_a, d_a, a_a = commit_e3(ch)                            # bound and anchor at height 2 < k
    with pytest.raises(Invalid) as e:
        ch.mine([e3_spend(tx_a, d_a, a_a)])                   # h = 3, h - k < 0
    assert es8.reason_id(e.value) == "CLASS.E3_YOUNGER_THAN_K"
    t, d = e5_theft(ch); ch.mine([t])                         # e = 3, e - k < 0
    with pytest.raises(Invalid) as e:
        ch.mine([challenge(t, d, tx_a, d_a, a_a, [reesc(ch, t, d, d_a)[0]], CAR_A)])
    assert es8.reason_id(e.value) == "CHAL.E3_NOT_K_OLDER"


@pytest.mark.parametrize("cls,bound,reason", [
    (CLASS_E3, 0, "DESC.E3_BOUND"), (CLASS_E5, 1, "DESC.E5_BOUND")])
def test_e3_and_e5_descriptor_bounds(cls, bound, reason):
    good = Descriptor(U[0], U[1], AMT, SPK, cls, DEST_A, 100 if cls == CLASS_E3 else 0)
    assert Descriptor.parse(good.ser()) == good
    with pytest.raises(Invalid) as e:
        Descriptor.parse(replace(good, commit_h=bound).ser())
    assert es8.reason_id(e.value) == reason


# ================================================================== E3 reorgs across thresholds, and re-escrow sequences

@pytest.mark.parametrize("proof,reason", [
    ("stale", "ANCHOR.MERKLE"),                 # the original spend still names the old anchor block
    ("rebuilt", "CLASS.E3_YOUNGER_THAN_K")])    # a proof for the anchor's new height, one block short of k
def test_reorg_that_cuts_an_anchor_below_k_depth_invalidates_the_e3_spend(proof, reason):
    ch = chain(); ch.mine_to(P.T - 1)
    tx, d, a = commit_e3(ch, margin=5)                        # bound a + 5, so the anchor can move up
    deep(ch, a)
    sp = e3_spend(tx, d, a); ch.mine([sp])                    # h = a + k: valid on the first chain
    a2 = replace(a, height=a.height + 1)
    old = ch.blocks[a.height:]                                # anchor block .. spend block
    last = old[-1] if proof == "stale" else Block([e3_spend(tx, d, a2)])
    moved = [Block(), old[0]] + old[1:-2] + [last]            # anchor one block later, spend at the same height
    assert len(moved) == len(old)
    with pytest.raises(Invalid) as e:
        ch.reorg(len(old), moved)                             # the competing chain is invalid at the spend
    assert es8.reason_id(e.value) == reason
    assert ch.h == a.height + P.k - 1 and (U[0], U[1]) in ch.node.utxos   # valid as far as the spend
    deep(ch, a2)
    sp2 = e3_spend(tx, d, a2); ch.mine([sp2])                 # k deep from the moved anchor
    assert (U[0], U[1]) not in ch.node.utxos
    assert ch.node.utxos[(sp2.txid, 0)].height == a2.height + P.k
    assert settle_height(ch, sp2, d) == a2.height + P.k + P.W


def test_reorg_that_moves_an_e5_escrow_within_k_of_the_bound_makes_it_unchallengeable():
    ch = chain(); ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch)
    b = d_a.commit_h
    ch.mine_to(b + P.k - 1)
    t, d = e5_theft(ch); ch.mine([t])                         # e = b + k: challengeable
    assert ch.node.utxos[(t.txid, 0)].height == b + P.k
    theft_block = ch.blocks[b + P.k]
    ch.reorg(P.k, [Block() for _ in range(P.k - 2)] + [theft_block, Block()])
    assert ch.node.utxos[(t.txid, 0)].height == b + P.k - 1  # e = b + k - 1 on the new chain
    with pytest.raises(Invalid) as e:
        ch.mine([challenge(t, d, tx_a, d_a, a_a, [reesc(ch, t, d, d_a)[0]], CAR_A)])
    assert es8.reason_id(e.value) == "CHAL.E3_NOT_K_OLDER"
    settle_at_height(ch, t, d)                                # the thief's escrow settles to him
    assert any(c.spk == DEST_B and c.amount == AMT for c in ch.node.utxos.values())


def test_reorg_removing_only_the_latest_re_escrow_restores_the_previous_one():
    ch = chain(); ch.mine_to(P.T - 1)
    tx_a, d_a, a_a = commit_e3(ch, dest=DEST_A, car_key=CAR_A)          # bound 100
    tx_b1, d_b1, a_b1 = commit_e3(ch, dest=DEST_B, car_key=CAR_B)       # 101
    tx_b2, d_b2, a_b2 = commit_e3(ch, dest=DEST_B, car_key=CAR_B)       # 102
    deep(ch, a_b2)
    sb = e3_spend(tx_b2, d_b2, a_b2); ch.mine([sb])
    out1, rd1 = reesc(ch, sb, d_b2, d_b1)
    c1 = challenge(sb, d_b2, tx_b1, d_b1, a_b1, [out1], CAR_B); ch.mine([c1])
    out2, rd2 = reesc(ch, c1, rd1, d_a)
    c2 = challenge(c1, rd1, tx_a, d_a, a_a, [out2], CAR_A); ch.mine([c2])
    ch.reorg(1, [Block()])                                    # only the latest re-escrow is reorged out
    assert (c1.txid, 0) in ch.node.utxos and (c2.txid, 0) not in ch.node.utxos
    ch.mine([c2])                                             # the owner's lower bound challenges again
    assert rd2.settle_h == rd1.settle_h
    settle_at_height(ch, c2, rd2)
    assert any(c.spk == DEST_A and c.amount == AMT for c in ch.node.utxos.values())


def test_successive_re_escrows_settle_only_at_the_inherited_height():
    ch = chain(); ch.mine_to(P.T - 1)
    commits = [commit_e3(ch, dest=DEST_B, car_key=CAR_B) for _ in range(3)]
    ch.mine_to(commits[-1][1].commit_h + P.k + 1)
    t, d = e5_theft(ch); ch.mine([t])
    s0 = settle_height(ch, t, d)
    prev, pd = t, d
    for tx_c, d_c, a_c in reversed(commits):
        out, rd = reesc(ch, prev, pd, d_c)
        c = challenge(prev, pd, tx_c, d_c, a_c, [out], CAR_B)
        ch.mine([c])
        prev, pd = c, rd
    ch.mine_to(s0 - 2)
    early = Tx([TxIn(prev.txid, 0, witness=[escrow_ev(EV_SETTLE, varbytes(pd.ser()))])],
               [TxOut(pd.amount, pd.dest_spk)])
    with pytest.raises(Invalid) as e:
        ch.mine([early])                                      # h = s0 - 1
    assert es8.reason_id(e.value) == "ESCROW.EARLY_SETTLEMENT"
    assert ch.h == s0 - 2                                     # the rejected block was not added
    ch.mine()                                                 # h = s0 - 1, empty
    ch.mine([early])                                          # h = s0
    assert ch.h == s0 and (prev.txid, 0) not in ch.node.utxos
    assert any(c.spk == DEST_B and c.amount == AMT for c in ch.node.utxos.values())


# ================================================================== Taproot script path and the
# authorizing SHRINCS predicate (docs/MINIMAL_CORE.md, draft 3.15). Numbers are the note's vectors.
# Signatures are SHRINCS 0.2.0 through its vendored Python reference (es8.shrincs_key); the opcode
# rules follow the pinned OP_CHECKSHRINCS draft. Classification is read from the node: an input whose spend is valid before
# T and still valid without evidence at T is E0; one that then needs evidence is elliptic-curve.

from es8 import (OP_CHECKSHRINCS, OP_CHECKSHRINCSADD, OP_CHECKSHRINCSVERIFY, p2tr_scripts,
                 shrincs_key, sign_tapscript, verify_input)

SH_INT = PrivateKey(bytes.fromhex("47" * 32))      # internal key of the P2TR output
SH_KEY = PrivateKey(bytes.fromhex("58" * 32))      # seeds the owner's SHRINCS key
KS1 = PrivateKey(bytes.fromhex("69" * 32))          # a secp256k1 key in mixed leaves
SK = shrincs_key(SH_KEY)                           # 48 bytes
KS1X = KS1.public_key.format(compressed=True)[1:]
UT = (b"\x07" * 32, 0)
OP_1, OP_DROP, OP_DUP, OP_IF, OP_ELSE, OP_ENDIF = b"\x51", b"\x75", b"\x76", b"\x63", b"\x67", b"\x68"
VFY, CHK, ADD = bytes([OP_CHECKSHRINCSVERIFY]), bytes([OP_CHECKSHRINCS]), bytes([OP_CHECKSHRINCSADD])
PUSH_SK = b"\x30" + SK
BAD_SHR = b"\xfe" + b"\x00" * (es8.shrincs_sig_size(0xFE) - 1)   # well-formed length, not a valid signature

L1 = PUSH_SK + VFY + OP_1                                          # vectors 1, 2, 10, 11
L3 = OP_IF + PUSH_SK + VFY + OP_ELSE + b"\x20" + KS1X + b"\xad" + OP_ENDIF + OP_1
L4 = VFY + OP_1                                                    # key from the witness
L5 = PUSH_SK + CHK + OP_DROP + OP_1                                # also vector 17
L6 = b"\x21" + b"\x02" * 33 + VFY + OP_1                           # unknown key type
L9 = b"\x20" + KS1X + b"\xad" + PUSH_SK + CHK                       # the pinned draft's example
L16 = PUSH_SK + CHK
L18 = PUSH_SK + OP_DUP + OP_DROP + VFY + OP_1
L19 = PUSH_SK + b"\x6b\x6c" + VFY + OP_1
L20 = {"PUSHDATA1": b"\x4c\x30", "PUSHDATA2": b"\x4d\x30\x00", "PUSHDATA4": b"\x4e\x30\x00\x00\x00"}
LADD = PUSH_SK.join([b"\x00", ADD]) + OP_1 + b"\x87"               # OP_0 <SK> CHECKSHRINCSADD 1 EQUAL


def sh_output(script, internal=SH_INT):
    spk, tk, cbs = p2tr_scripts(internal, [script])
    return spk, tk, cbs[0]


def shr(ht=0, key=SH_KEY):
    return lambda tx, coins, script: sign_tapscript(tx, 0, key, coins, script, ht, shrincs=True)


def k1sig(ht=0):
    return lambda tx, coins, script: sign_tapscript(tx, 0, KS1, coins, script, ht)


def const(b):
    return lambda tx, coins, script: b


def sh_spend(op, amt, spk, script, cb, stack, outs, extra_ins=(), extra_coins=()):
    """A script-path spend of (op, amt, spk) at input 0; stack: builders for the initial stack."""
    tx = Tx([TxIn(*op)] + list(extra_ins), outs)
    coins = [(amt, spk)] + list(extra_coins)
    tx.vin[0].witness = [f(tx, coins, script) for f in stack] + [script, cb]
    return tx


def node_class(ch, tx):
    """'E0' or 'EC', from the node: valid at T - 1 (the script succeeds), then at T either valid
    without evidence (E0) or refused for want of it (elliptic-curve)."""
    ch.node.validate(tx, P.T - 1)
    try:
        ch.node.validate(tx, P.T)
        return "E0"
    except Invalid as e:
        assert es8.reason_id(e) == "EV.MISSING_BUNDLE", e
        return "EC"


def sh_case(script, stack, outs=None):
    spk, tk, cb = sh_output(script)
    ch = chain(coins=((UT, AMT, spk),))
    ch.mine_to(P.T - 2)
    tx = sh_spend(UT, AMT, spk, script, cb, stack, outs or [TxOut(AMT - 500, DEST_A)])
    return ch, tx


SCRIPT_VECTORS = [
    ("v01 CHECKSHRINCSVERIFY, SIGHASH_DEFAULT", L1, [shr(0x00)], "E0"),
    ("v01 CHECKSHRINCSVERIFY, SIGHASH_ALL", L1, [shr(0x01)], "E0"),
    ("v03 check in a branch not taken", L3, [k1sig(), const(b"")], "EC"),
    ("v04 key taken from the witness", L4, [shr(), const(SK)], "EC"),
    ("v05 non-verify form, result dropped", L5, [const(b"")], "EC"),
    ("v06 unknown key type", L6, [const(b"\x01" * 64)], "EC"),
    ("v09 mixed leaf, SHRINCS in SIGHASH_DEFAULT", L9, [shr(), k1sig()], "E0"),
    ("v11 SIGHASH_NONE", L1, [shr(0x02)], "EC"),
    ("v11 SIGHASH_SINGLE", L1, [shr(0x03)], "EC"),
    ("v11 SIGHASH_ALL|ANYONECANPAY", L1, [shr(0x81)], "EC"),
    ("v16 terminal OP_CHECKSHRINCS", L16, [shr()], "E0"),
    ("v17 OP_CHECKSHRINCS not last", L5, [shr()], "EC"),
    ("v18 key through OP_DUP OP_DROP", L18, [shr()], "EC"),
    ("v19 key through the alternate stack", L19, [shr()], "EC"),
    ("OP_CHECKSHRINCSADD never qualifies", LADD, [shr()], "EC"),
] + [(f"v20 key pushed with {n}", pre + SK + VFY + OP_1, [shr()], "EC") for n, pre in L20.items()]


@pytest.mark.parametrize("name,script,stack,want", SCRIPT_VECTORS, ids=[v[0] for v in SCRIPT_VECTORS])
def test_shrincs_predicate_script_vectors(name, script, stack, want):
    ch, tx = sh_case(script, stack)
    assert node_class(ch, tx) == want
    spk = ch.node.utxos[UT].spk
    assert verify_input(tx, 0, tx.vin[0].witness, [(AMT, spk)]) == (want == "E0")


def test_v02_invalid_shrincs_signature_fails_the_spend():
    def bad(tx, coins, script):
        s = bytearray(shr()(tx, coins, script)); s[5] ^= 1
        return bytes(s)
    ch, tx = sh_case(L1, [bad])
    for h in (P.T - 1, P.T):
        with pytest.raises(Invalid, match="bad SHRINCS signature"):
            ch.node.validate(tx, h)


def test_v02_pre_fork_rules_accept_what_the_fork_refuses():
    """The SHRINCS opcodes are OP_SUCCESSx to a node without the fork, so a spend with a bad SHRINCS
    signature is valid there: the new rule only refuses, as a soft fork must."""
    def bad(tx, coins, script):
        return BAD_SHR
    ch, tx = sh_case(L1, [bad])
    legacy_consensus_accepts(tx, [(AMT, ch.node.utxos[UT].spk)])
    with pytest.raises(Invalid, match="bad SHRINCS signature"):
        ch.node.validate(tx, P.T)


def test_shrincs_rules_apply_from_activation_not_from_the_trigger():
    """Activation is at height 0 (ES8 §4); T only switches on the evidence rules. At T - 1 a bad
    SHRINCS signature is already invalid to the node, while a node without the fork accepts it."""
    ch, tx = sh_case(L1, [lambda tx, coins, script: BAD_SHR])
    assert P.T - 1 < P.T
    with pytest.raises(Invalid, match="bad SHRINCS signature"):
        ch.node.validate(tx, P.T - 1)
    legacy_consensus_accepts(tx, [(AMT, ch.node.utxos[UT].spk)])


def test_v10_malformed_shrincs_signature_fails_the_spend():
    ch, tx = sh_case(L1, [lambda tx, coins, script: shr()(tx, coins, script)[:63]])
    with pytest.raises(Invalid, match="tapscript: bad signature encoding"):
        ch.node.validate(tx, P.T)


def test_explicit_hash_type_zero_fails():
    ch, tx = sh_case(L1, [lambda tx, coins, script: shr()(tx, coins, script) + b"\x00"])
    with pytest.raises(Invalid, match="tapscript: bad signature encoding"):
        ch.node.validate(tx, P.T)


def test_v07_key_path_spend_of_the_same_output_is_elliptic_curve():
    spk, tk, cb = sh_output(L1)
    ch = chain(coins=((UT, AMT, spk),))
    ch.mine_to(P.T - 2)
    tx = Tx([TxIn(*UT)], [TxOut(AMT - 500, DEST_A)])
    sign_p2tr(tx, 0, tk, [(AMT, spk)])
    assert node_class(ch, tx) == "EC"


def test_control_block_must_commit_to_the_leaf():
    spk, tk, cb = sh_output(L1)
    ch = chain(coins=((UT, AMT, spk),))
    tx = sh_spend(UT, AMT, spk, L16, cb, [shr()], [TxOut(AMT - 500, DEST_A)])    # a leaf the output lacks
    with pytest.raises(Invalid, match="control block does not commit"):
        ch.node.validate(tx, P.T)


def test_a_qualifying_spend_may_carry_no_evidence_bundle():
    """An E0 input takes no bundle entry; a bundle in a transaction with no EC input is invalid."""
    spk, tk, cb = sh_output(L1)
    ch = chain(coins=((UT, AMT, spk),))
    ch.mine_to(P.T - 1)
    c = CARS.next(CAR_A)
    coins = [(AMT, spk), (CAR_AMT, e0_standin(CAR_A))]
    tx = sh_spend(UT, AMT, spk, L1, cb, [shr()], [TxOut(AMT, DEST_A), TxOut(CAR_AMT - 500, e0_standin(CAR_A))],
                  [TxIn(*c)], coins[1:])
    sign_e0(tx, 1, CAR_A, coins)
    with pytest.raises(Invalid, match="bundle not allowed"):
        ch.node.validate(with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_A))]), ch.h + 1)
    ch.mine([tx])


def reuse_case(script, owner_stack, attacker_stack, owner_outs, attacker_outs):
    """The owner's signed spend is broadcast, exposing its signatures; the attacker reuses them."""
    spk, tk, cb = sh_output(script)
    ch = chain(coins=((UT, AMT, spk),))
    owner = sh_spend(UT, AMT, spk, script, cb, owner_stack, owner_outs)
    exposed = owner.vin[0].witness
    attack = Tx([TxIn(*UT)], attacker_outs)
    attack.vin[0].witness = [f(attack, [(AMT, spk)], script) if callable(f) else exposed[f]
                             for f in attacker_stack] + [script, cb]
    return ch, owner, attack


def test_v13_reused_sighash_none_signature_passes_the_script_but_is_not_e0():
    ch, owner, attack = reuse_case(L1, [shr(0x02)], [0], [TxOut(AMT - 500, DEST_A)], [TxOut(AMT - 500, DEST_B)])
    assert attack.vin[0].witness[0] == owner.vin[0].witness[0]
    assert node_class(ch, attack) == "EC"


def test_v14_reused_sighash_single_signature_passes_the_script_but_is_not_e0():
    ch, owner, attack = reuse_case(L1, [shr(0x03)], [0], [TxOut(60_000, DEST_A)],
                                   [TxOut(60_000, DEST_A), TxOut(39_500, DEST_B)])
    assert node_class(ch, attack) == "EC"


def test_v15_mixed_leaf_fresh_ec_signature_does_not_repair_a_weak_shrincs_signature():
    ch, owner, attack = reuse_case(L9, [shr(0x02), k1sig()], [0, k1sig()],
                                   [TxOut(AMT - 500, DEST_A)], [TxOut(AMT - 500, DEST_B)])
    assert node_class(ch, attack) == "EC"


def test_v12_carrier_signature_must_be_sighash_default():
    ch = chain()
    ch.mine_to(P.T - 1)
    tx, _ = escrowing(U, CLASS_E5, DEST_B)
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))]
    from es8 import _even
    tx.vin[1].witness = [_even(CAR_B).sign_schnorr(bip341_sighash(tx, 1, coins, 0x02), b"\x00" * 32) + b"\x02"]
    with pytest.raises(Invalid, match="carrier: witness must be"):    # ES8 §1: sig is exactly 64 bytes
        ch.node.validate(with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))]), ch.h + 1)


def test_v12_challenge_citing_a_weak_mode_carrier_fails():
    ch = chain()
    ch.mine_to(10)
    r, a = rescue(ch)
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_A))]
    from es8 import _even
    r.vin[1].witness = [_even(CAR_A).sign_schnorr(bip341_sighash(r, 1, coins, 0x02), b"\x00" * 32) + b"\x02"]
    a = ch.anchor([leaf(r)])[0]
    t, d = stolen_after(ch)
    with pytest.raises(Invalid) as e:
        ch.node.validate(challenge(t, d, r, None, a, [TxOut(60_000, DEST_A), TxOut(39_000, SPK)], CAR_A), ch.h + 1)
    assert es8.reason_id(e.value) == "CHAL.CARRIER_SIGNATURE"


def test_direct_e1_evidence_with_a_script_path_u_is_refused():
    """A script-path spend that does not qualify is elliptic-curve, but its E1 evidence is refused:
    U in whole-transaction evidence must be spent through the key path (EV.U_SCRIPT_PATH)."""
    spk, tk, cb = sh_output(L5)
    ch = chain(coins=((UT, AMT, spk),))
    ch.mine_to(10)
    c = CARS.next(CAR_A)
    coins = [(AMT, spk), (CAR_AMT, e0_standin(CAR_A))]
    tx = sh_spend(UT, AMT, spk, L5, cb, [shr()], [TxOut(99_000, DEST_A), TxOut(CAR_AMT - 300, e0_standin(CAR_A))],
                  [TxIn(*c)], coins[1:])
    sign_e0(tx, 1, CAR_A, coins)
    a = ch.anchor([leaf(tx)])[0]
    ch.mine_to(P.T - 1)
    with pytest.raises(Invalid) as e:
        ch.node.validate(with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, dchange(tx)))]), ch.h + 1)
    assert es8.reason_id(e.value) == "EV.U_SCRIPT_PATH"


# ---- race vectors 21 to 27: one P2TR output U with the SHRINCS leaf L1 and a key path whose key
#      the attacker can derive (R_TK). Owner carriers are CAR_A, the attacker's CAR_B.

R_SPK, R_TK, R_CB = sh_output(L1)
R_COIN = ((UT, AMT, R_SPK),)


def owner_shrincs_spend(dest=PQ_DEST):
    return sh_spend(UT, AMT, R_SPK, L1, R_CB, [shr()], [TxOut(AMT - 500, dest)])


def attacker_e5(ch):
    return e5_theft(ch, u=UT, dest=DEST_B, u_spk=R_SPK, u_key=R_TK)


def owner_key_path_rescue(ch):
    """A pre-trigger E1 rescue signed through the key path, anchored at once."""
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*UT), TxIn(*c)], [TxOut(99_000, DEST_A), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
    coins = [(AMT, R_SPK), (CAR_AMT, e0_standin(CAR_A))]
    sign_p2tr(tx, 0, R_TK, coins)
    sign_e0(tx, 1, CAR_A, coins)
    return tx, ch.anchor([leaf(tx)])[0]


def owner_script_path_e3(ch, bound):
    """An E3 committed transaction whose U spend is the SHRINCS script path (vector 27)."""
    d = Descriptor(UT[0], UT[1], AMT, R_SPK, CLASS_E3, DEST_A, bound)
    c = CARS.next(CAR_A)
    coins = [(AMT, R_SPK), (CAR_AMT, e0_standin(CAR_A))]
    tx = sh_spend(UT, AMT, R_SPK, L1, R_CB, [shr()], [TxOut(AMT, d.spk()), TxOut(CAR_AMT - 500, e0_standin(CAR_A))],
                  [TxIn(*c)], coins[1:])
    sign_e0(tx, 1, CAR_A, coins)
    return tx, d, ch.anchor([leaf(tx)])[0]


def test_v21_owner_shrincs_spend_first_is_settled_and_the_key_path_spend_fails():
    ch = chain(coins=R_COIN)
    ch.mine_to(P.T)
    ch.mine([owner_shrincs_spend()])
    t, _ = attacker_e5(ch)
    with pytest.raises(Invalid, match="missing or spent input"):
        ch.node.validate(t, ch.h + 1)


def test_v22_attacker_key_path_first_owner_recovers_with_key_path_e1():
    ch = chain(coins=R_COIN)
    ch.mine_to(10)
    r, a1 = owner_key_path_rescue(ch)
    assert a1.height < P.T
    ch.mine_to(P.T)
    t, d = attacker_e5(ch)
    ch.mine([t])
    ch.mine([challenge(t, d, r, None, a1, [TxOut(99_000, DEST_A)], CAR_A)])
    assert any(c.spk == DEST_A and c.amount == 99_000 for c in ch.node.utxos.values())


def test_v23_attacker_e3_commitment_has_nothing_to_challenge_when_the_owner_is_e0():
    def world():
        ch = chain(coins=R_COIN)
        ch.mine_to(P.T)
        tx_a, d_a, a_a = commit_e3(ch, u=UT, dest=DEST_B, car_key=CAR_B, u_spk=R_SPK, u_key=R_TK)
        assert P.T <= a_a.height <= d_a.commit_h
        ch.mine_to(d_a.commit_h + P.k - 1)                    # the owner's spend lands at e = b_a + k
        return ch, tx_a, d_a, a_a
    ch, tx_a, d_a, a_a = world()
    ch.mine([owner_shrincs_spend()])
    assert d_a.commit_h <= ch.h - P.k
    with pytest.raises(Invalid, match="missing or spent input"):
        ch.node.validate(e3_spend(tx_a, d_a, a_a), ch.h + 1)
    # the counterfactual: had the owner's spend been escrowed at e, the attacker's E3 challenge wins
    ch, tx_a, d_a, a_a = world()
    t, d = e5_theft(ch, u=UT, dest=PQ_DEST, car_key=CAR_A, u_spk=R_SPK, u_key=R_TK)
    ch.mine([t])
    out, rd = reesc(ch, t, d, d_a)
    ch.mine([challenge(t, d, tx_a, d_a, a_a, [out], CAR_B)])
    assert rd.dest_spk == DEST_B


def test_v24_reorg_to_the_attackers_spend_leaves_the_owners_e1_valid():
    ch = chain(coins=R_COIN)
    ch.mine_to(10)
    r, a1 = owner_key_path_rescue(ch)
    ch.mine_to(P.T)
    ch.mine([owner_shrincs_spend()])
    t, d = attacker_e5(ch)
    ch.reorg(1, [Block([t])])
    assert (t.txid, 0) in ch.node.utxos and a1.height < P.T
    ch.mine([challenge(t, d, r, None, a1, [TxOut(99_000, DEST_A)], CAR_A)])


def test_v25_owner_key_path_e3_anchored_k_before_the_escrow_recovers():
    ch = chain(coins=R_COIN)
    ch.mine_to(P.T)
    tx_o, d_o, a_o = commit_e3(ch, u=UT, dest=DEST_A, car_key=CAR_A, u_spk=R_SPK, u_key=R_TK)
    ch.mine_to(d_o.commit_h + P.k - 1)
    t, d = attacker_e5(ch)
    ch.mine([t])
    assert P.T <= a_o.height <= d_o.commit_h <= ch.h - P.k
    out, rd = reesc(ch, t, d, d_o)
    ch.mine([challenge(t, d, tx_o, d_o, a_o, [out], CAR_A)])
    assert rd.dest_spk == DEST_A


def test_v26_owner_e3_anchored_after_the_escrow_is_too_late():
    ch = chain(coins=R_COIN)
    ch.mine_to(P.T)
    t, d = attacker_e5(ch)
    ch.mine([t])
    e = ch.h
    tx_o, d_o, a_o = commit_e3(ch, u=UT, dest=DEST_A, car_key=CAR_A, u_spk=R_SPK, u_key=R_TK)
    assert d_o.commit_h >= a_o.height > e - P.k
    out, _ = reesc(ch, t, d, d_o)
    with pytest.raises(Invalid) as ex:
        ch.node.validate(challenge(t, d, tx_o, d_o, a_o, [out], CAR_A), ch.h + 1)
    assert es8.reason_id(ex.value) == "CHAL.E3_NOT_K_OLDER"


def test_v27_script_path_u_in_e3_evidence_fails_only_on_ev_u_script_path():
    ch = chain(coins=R_COIN)
    ch.mine_to(P.T)
    tx_o, d_o, a_o = owner_script_path_e3(ch, ch.h + 1)
    ch.mine_to(d_o.commit_h + P.k - 1)
    t, d = attacker_e5(ch)
    ch.mine([t])
    assert P.T <= a_o.height <= d_o.commit_h <= ch.h - P.k
    out, _ = reesc(ch, t, d, d_o)
    with pytest.raises(Invalid) as ex:
        ch.node.validate(challenge(t, d, tx_o, d_o, a_o, [out], CAR_A), ch.h + 1)
    assert es8.reason_id(ex.value) == "EV.U_SCRIPT_PATH"
    # the same challenge with only the rule under test removed is valid: no other rule fires
    saved = es8.require_key_path_u
    es8.require_key_path_u = lambda *a: None
    try:
        ch.node.validate(challenge(t, d, tx_o, d_o, a_o, [out], CAR_A), ch.h + 1)
    finally:
        es8.require_key_path_u = saved
    ch.mine_to(settle_height(ch, t, d) - 1)
    ch.mine([settle(t, d)])
    assert any(c.spk == DEST_B for c in ch.node.utxos.values())



# ---- independent conformance: BIP341 script-path construction and Bitcoin Core's script assets

from es8 import taproot_commits, taproot_output_key, tapleaf_hash, tapbranch


def test_bip341_script_path_construction_vectors():
    """The seven scriptPubKey cases of the BIP341 wallet vectors: leaf hashes, merkle root, tweak,
    output key and every control block, from the internal key and script tree alone."""
    v = json.loads((HERE / "vectors" / "bip341_wallet_test_vectors.json").read_text())
    n_cb = 0
    for case in v["scriptPubKey"]:
        g, inter, exp = case["given"], case["intermediary"], case["expected"]
        px = bytes.fromhex(g["internalPubkey"])
        leaves = {}

        def walk(t):
            if t is None:
                return b""
            if isinstance(t, dict):
                h = tapleaf_hash(bytes.fromhex(t["script"]), t["leafVersion"])
                leaves[t["id"]] = (bytes.fromhex(t["script"]), t["leafVersion"])
                return h
            return tapbranch(walk(t[0]), walk(t[1]))
        root = walk(g["scriptTree"])
        assert [tapleaf_hash(*leaves[i]).hex() for i in sorted(leaves)] == inter.get("leafHashes", [])
        if g["scriptTree"] is not None:
            assert root.hex() == inter["merkleRoot"]
        assert tagged_tweak(px, root).hex() == inter["tweak"]
        q = taproot_output_key(px, root)
        assert q[0].hex() == inter["tweakedPubkey"] and exp["scriptPubKey"] == "5120" + q[0].hex()
        for i, cb in enumerate(exp.get("scriptPathControlBlocks", [])):
            assert taproot_commits(bytes.fromhex(cb), leaves[i][0], q[0])
            bad = bytearray(bytes.fromhex(cb)); bad[0] ^= 1
            assert not taproot_commits(bytes(bad), leaves[i][0], q[0])      # wrong parity
            n_cb += 1
    assert n_cb == 12


def tagged_tweak(px, root):
    return es8.tagged("TapTweak", px + root)


def test_core_script_assets_taproot():
    """Every Taproot entry of Bitcoin Core's script_assets_test.json (qa-assets 0742ab8, vendored in
    vectors/ with its provenance): each success witness verifies and each final failure fails, under
    pre-fork rules, with no case outside the prototype's opcode subset."""
    import gzip
    from es8 import Reader
    v = json.loads(gzip.open(HERE / "vectors" / "core_script_assets_taproot.json.gz").read())
    assert v["commit"] == "0742ab8d70ce703a720ccaa47ac22c3dbcd3a2f9"

    def txout(h):
        b = bytes.fromhex(h)
        r = Reader(b[8:])
        return int.from_bytes(b[:8], "little"), r.take(r.compact())
    ok = fail = 0
    for t in v["tests"]:
        prev, i = [txout(p) for p in t["prevouts"]], t["index"]
        tx = parse_tx(bytes.fromhex(t["tx"]))
        for side in ("success", "failure"):
            if side not in t or (side == "failure" and not t.get("final")):
                continue
            w = [bytes.fromhex(x) for x in t[side]["witness"]]
            try:
                es8.verify_input(tx, i, w, prev, fork=False)
                got = True
            except Invalid as e:
                assert not es8.reason_id(e).startswith("PROTO"), (t["comment"], e)
                got = False
            assert got == (side == "success"), (t["comment"], side)
            ok += side == "success"
            fail += side == "failure"
    assert (len(v["tests"]), ok, fail) == (1119, 1119, 359)


def test_hashcover_pq_script_assets():
    """The OP_CHECKSHRINCS reference implementation's own vectors (bitcoin-hashcover/bitcoin
    a1ccb975, src/test/data/pq_script_assets.json; vendored in vectors/ with the P2TR and P2WSH
    entries kept and the P2MR entries, which the prototype does not implement, left out): each
    success witness verifies and each failure fails, under the rules the entry's flags name, with
    real SHRINCS 0.2.0 signatures and no case outside the prototype."""
    import gzip
    from es8 import Reader
    v = json.loads(gzip.open(HERE / "vectors" / "hashcover_pq_script_assets.json.gz").read())
    assert v["commit"] == "a1ccb975db4e16aa95f54bbc741a4b2460e0c4b8"
    assert v["sha256_of_source"] == "94add2cb3418f610ce8e1c1971f7690fc0e0cdd23a5a82c767cae80fdb2018e0"

    def txout(h):
        b = bytes.fromhex(h)
        r = Reader(b[8:])
        return int.from_bytes(b[:8], "little"), r.take(r.compact())
    # The prototype's reason for each failure entry, matched to the entry's description. A stateful
    # indicator with a wrong-length body fails at the length rule, which is part of verification.
    reasons = {
        'checkshrincs/single: explicit hash type 0x00': 'SIG.TAPSCRIPT_ENCODING',
        'checkshrincs/single: explicit hash type 0x04': 'SIG.TAPROOT_HASHTYPE',
        'checkshrincs/single: S + 2 bytes': 'SIG.TAPSCRIPT_ENCODING',
        'checkshrincs/single: S - 1 bytes': 'SIG.TAPSCRIPT_ENCODING',
        'checkshrincs/single: altered byte': 'SIG.TAPSCRIPT_SHRINCS',
        'checkshrincs/single: signature over key_version 0': 'SIG.TAPSCRIPT_SHRINCS',
        'checkshrincs/single: signature with an empty context': 'SIG.TAPSCRIPT_SHRINCS',
        'checkshrincs/single: signature by another key': 'SIG.TAPSCRIPT_SHRINCS',
        'checkshrincs/empty_key: empty key, empty signature: fails': 'SIG.TAPSCRIPT_EMPTY_KEY',
        'checkshrincs/empty_key: empty key, signature: fails': 'SIG.TAPSCRIPT_EMPTY_KEY',
        'checkshrincs/single: stateful indicator: charged 75, then verified': 'SIG.TAPSCRIPT_ENCODING',
        'checkshrincs/single: stateless indicator: charged 750 before verification': 'SIG.TAPSCRIPT_BUDGET',
        'checkshrincs/mix_stateful: OP_CHECKSIG* checks then one SHRINCS check: budget of 1624 does not': 'SIG.TAPSCRIPT_BUDGET',
        'checkshrincs/mix_stateless: OP_CHECKSIG* checks then one SHRINCS check: budget of 6649 does not': 'SIG.TAPSCRIPT_BUDGET',
        'checkshrincs/verify: OP_CHECKSHRINCSVERIFY, empty signature': 'SIG.TAPSCRIPT_CHECKSHRINCSVERIFY',
        'checkshrincs/add2: empty signature adds 0': 'SIG.TAPSCRIPT',
        'checkshrincs/add2: invalid second signature of the right length': 'SIG.TAPSCRIPT_SHRINCS',
        'checkshrincs/drop: a 6001-byte witness element': 'SIG.TAPSCRIPT_SIZE',
        'checkshrincs/push_over: a 6001-byte push': 'SIG.TAPSCRIPT_PUSH_SIZE',
        'checkshrincs/plain_drop: no OP_CHECKSHRINCS*: the 520-byte limit stays': 'SIG.TAPSCRIPT_SIZE',
        'checkshrincs/plain_push: no OP_CHECKSHRINCS*: the 520-byte push limit stays': 'SIG.TAPSCRIPT_PUSH_SIZE',
        'checkshrincs/single: SIGHASH_SINGLE without an output at its index': 'SIG.TAPROOT_SINGLE',
        'checkshrincs/codesep: signature without the codeseparator position': 'SIG.TAPSCRIPT_SHRINCS',
        'checkshrincs/under: OP_CHECKSHRINCS with one stack item': 'SIG.TAPSCRIPT_UNDERFLOW',
        'checkshrincs/under_verify: OP_CHECKSHRINCSVERIFY with one stack item': 'SIG.TAPSCRIPT_UNDERFLOW',
        'checkshrincs/under_add: OP_CHECKSHRINCSADD with two stack items': 'SIG.TAPSCRIPT_UNDERFLOW',
        'checkshrincs/add_num: OP_CHECKSHRINCSADD with a 5-byte number': 'SIG.TAPSCRIPT_NUM_SIZE',
        'checkshrincs/wsh: OP_CHECKSHRINCS executed: a bad opcode': 'SIG.P2WSH_BAD_OPCODE',
    }
    ok = fail = 0
    for t in v["tests"]:
        prev, i = [txout(p) for p in t["prevouts"]], t["index"]
        tx = parse_tx(bytes.fromhex(t["tx"]))
        side = "success" if "success" in t else "failure"
        w = [bytes.fromhex(x) for x in t[side]["witness"]]
        try:
            es8.verify_input(tx, i, w, prev, fork="CHECKSHRINCS" in t["flags"].split(","))
            got = True
        except Invalid as e:
            assert es8.reason_id(e) == reasons[t["comment"]], (t["comment"], e)
            got = False
        assert got == (side == "success"), (t["comment"], side)
        ok += got
        fail += not got
    assert (len(v["tests"]), ok, fail, len(reasons)) == (75, 47, 28, 28)


def _p2wsh(script, stack=()):
    spk = b"\x00\x20" + es8.sha256(script)
    tx = Tx([TxIn(b"\x01" * 32, 0)], [TxOut(1000, b"\x51")])
    es8.run_p2wsh(tx, 0, list(stack) + [script], spk, 2000)


def _pushdata(form, data):
    if form == 1:
        return b"\x4c" + len(data).to_bytes(1, "little") + data
    return (b"\x4d" + len(data).to_bytes(2, "little") if form == 2 else b"\x4e" + len(data).to_bytes(4, "little")) + data


@pytest.mark.parametrize("form", [1, 2, 4])
def test_p2wsh_pushdata_is_skipped_whole_in_an_unexecuted_branch(form):
    """The data of an unexecuted OP_PUSHDATA1/2/4 is never read as opcodes: here it is 104 bytes whose
    first byte is OP_ENDIF (0x68), and the length byte of OP_PUSHDATA1 is 0x68 as well."""
    data = b"\x68" + b"\xd2" * 103
    _p2wsh(b"\x00\x63" + _pushdata(form, data) + b"\x68\x51")
    _p2wsh(b"\x51\x63" + _pushdata(form, data) + b"\x75\x68\x51")     # executed: pushed, then dropped


@pytest.mark.parametrize("script", [b"\x00\x63\x4c", b"\x00\x63\x4c\x05\x01\x68\x51",
                                    b"\x00\x63\x4d\x01", b"\x00\x63\x4e\xff\xff\x00\x00\x68\x51",
                                    b"\x05\x01\x51"])
def test_p2wsh_push_past_the_end_fails(script):
    with pytest.raises(Invalid, match="p2wsh: push past the end of the script"):
        _p2wsh(script)


@pytest.mark.parametrize("executed", [True, False])
def test_p2wsh_push_over_520_bytes_fails_executed_or_not(executed):
    _p2wsh((b"\x51" if executed else b"\x00") + b"\x63" + _pushdata(2, b"\x01" * 520) + b"\x75\x68\x51"
           if executed else b"\x00\x63" + _pushdata(2, b"\x01" * 520) + b"\x68\x51")
    with pytest.raises(Invalid, match="p2wsh: push too large"):
        _p2wsh((b"\x51" if executed else b"\x00") + b"\x63" + _pushdata(2, b"\x01" * 521) + b"\x75\x68\x51")


def test_p2wsh_witness_item_over_520_bytes_fails():
    _p2wsh(b"\x75\x51", [b"\x01" * 520])
    with pytest.raises(Invalid, match="p2wsh: witness item too large"):
        _p2wsh(b"\x75\x51", [b"\x01" * 521])


@pytest.mark.parametrize("op", sorted(es8.P2WSH_ALWAYS_FAIL))
def test_p2wsh_disabled_opcodes_fail_even_in_an_unexecuted_branch(op):
    with pytest.raises(Invalid, match="p2wsh: disabled opcode"):
        _p2wsh(b"\x00\x63" + bytes([op]) + b"\x68\x51")


def test_p2wsh_undefined_opcode_only_fails_when_executed():
    _p2wsh(b"\x00\x63\xd2\x68\x51")
    with pytest.raises(Invalid, match="p2wsh: bad opcode"):
        _p2wsh(b"\x51\x63\xd2\x68\x51")


def test_p2wsh_opcode_count_limit():
    _p2wsh(b"\x75" * 201 + b"\x51", [b"\x01"] * 201)                 # 201 counted opcodes
    with pytest.raises(Invalid, match="p2wsh: too many opcodes"):
        _p2wsh(b"\x75" * 202 + b"\x51", [b"\x01"] * 202)
    with pytest.raises(Invalid, match="p2wsh: too many opcodes"):     # unexecuted opcodes count too
        _p2wsh(b"\x00\x63" + b"\x61" * 200 + b"\x68\x51")


def test_p2wsh_checkmultisig_keys_count_towards_the_opcode_limit():
    keys = [PrivateKey(bytes([k]) * 32).public_key.format(compressed=True) for k in range(1, 21)]
    def ms(extra):
        return b"\x75" * extra + b"\x00" + b"".join(b"\x21" + k for k in keys[:16]) + b"\x60\xae"
    _p2wsh(ms(184), [b""] + [b"\x01"] * 184)    # 0-of-16: 184 OP_DROPs + OP_CHECKMULTISIG + 16 keys = 201
    with pytest.raises(Invalid, match="p2wsh: too many opcodes"):
        _p2wsh(ms(185), [b""] + [b"\x01"] * 185)


def test_p2wsh_script_size_limit():
    body = _pushdata(2, b"\x01" * 500) + b"\x75"
    big = body * 19 + b"\x51"
    assert len(big) <= 10000
    _p2wsh(big)
    with pytest.raises(Invalid, match="p2wsh: script too large"):
        _p2wsh(body * 20 + b"\x51")


@pytest.mark.parametrize("script,stack", [(b"\x75\x51", []), (b"\xae", []), (b"\x00\x52\xae", [b""])])
def test_p2wsh_stack_underflow_is_a_rejection_not_a_crash(script, stack):
    with pytest.raises(Invalid, match="p2wsh: stack underflow"):
        _p2wsh(script, stack)


@pytest.mark.parametrize("script,reason", [(b"\x00\x01\x15\xae", "key count out of range"),
                                           (b"\x52\x00\x51\xae", "signature count out of range")])
def test_p2wsh_checkmultisig_count_bounds(script, reason):
    with pytest.raises(Invalid, match=reason):
        _p2wsh(script, [b"", b"\x01"])


@pytest.mark.parametrize("item", [b"", b"\x00", b"\x80", b"\x00\x00", b"\x00\x80", b"\x00" * 32])
def test_p2wsh_final_item_is_cast_to_bool(item):
    """Bitcoin casts the final item to a boolean: any run of zero bytes, with or without a final 0x80
    (negative zero), is false. Found by a differential test against the independent Go implementation."""
    with pytest.raises(Invalid, match="p2wsh: script failed or stack not clean"):
        _p2wsh(b"\x75" + _pushdata(1, item) if item else b"\x75\x00", [b"\x01"])


@pytest.mark.parametrize("item", [b"\x01", b"\x81", b"\x00\x01", b"\x80\x00"])
def test_p2wsh_final_item_nonzero_is_true(item):
    _p2wsh(b"\x75" + _pushdata(1, item), [b"\x01"])


def test_p2wsh_stack_limit_is_checked_after_every_opcode():
    """Bitcoin checks the 1,000-element limit after each opcode (interpreter.cpp, "Size limits"); the
    initial-stack check applies to tapscript only, so a v0 witness of 1,001 items whose script starts
    by dropping one is not rejected for its size. No such spend can be valid: v0 needs exactly one
    item at the end, and 201 counted opcodes cannot remove a thousand, so the difference shows only
    in which error a spend fails with."""
    with pytest.raises(Invalid, match="p2wsh: script failed or stack not clean"):
        _p2wsh(b"\x51\x51", [b"\x01"] * 998)                         # reaches 1,000: within the limit
    with pytest.raises(Invalid, match="p2wsh: stack too large"):
        _p2wsh(b"\x51\x51", [b"\x01"] * 999)                         # reaches 1,001 after the last push
    with pytest.raises(Invalid, match="p2wsh: stack too large"):
        _p2wsh(b"\x51\x51\x75\x75", [b"\x01"] * 999)                 # dropping afterwards does not help
    with pytest.raises(Invalid, match="p2wsh: script failed or stack not clean"):
        _p2wsh(b"\x75", [b"\x01"] * 1001)                             # 1,000 after the first opcode


@pytest.mark.parametrize("op", [0x65, 0x66])
def test_tapscript_verif_fails_even_in_an_unexecuted_branch(op):
    with pytest.raises(Invalid, match="tapscript: OP_VERIF or OP_VERNOTIF"):
        run_leaf(b"\x00\x63" + bytes([op]) + b"\x68\x51", [])


# ---- resource limits and edge cases of the tapscript interpreter

def run_leaf(script, stack, fork=True):
    """Verify a one-leaf P2TR script-path spend; returns the SHRINCS record or raises Invalid."""
    spk, tk, cb = sh_output(script)
    tx = Tx([TxIn(*UT)], [TxOut(AMT - 500, DEST_A)])
    coins = [(AMT, spk)]
    tx.vin[0].witness = [f(tx, coins, script) if callable(f) else f for f in stack] + [script, cb]
    return verify_input(tx, 0, tx.vin[0].witness, coins, fork)


def push_data(b):
    return (bytes([len(b)]) if len(b) < 0x4C else b"\x4c" + bytes([len(b)]) if len(b) < 256
            else b"\x4d" + len(b).to_bytes(2, "little")) + b


@pytest.mark.parametrize("size,with_shrincs,ok", [(520, False, True), (521, False, False),
                                                  (6000, True, True), (6001, True, False)])
def test_initial_stack_element_limits(size, with_shrincs, ok):
    tail = (OP_0x(0) + OP_IF + VFY + OP_ENDIF) if with_shrincs else b""
    script = OP_DROP + tail + OP_1
    if ok:
        run_leaf(script, [b"\x01" * size])
    else:
        with pytest.raises(Invalid, match="initial stack element too large"):
            run_leaf(script, [b"\x01" * size])


def OP_0x(n):
    return b"\x00" if n == 0 else bytes([0x50 + n])


@pytest.mark.parametrize("size,with_shrincs,ok", [(520, False, True), (521, False, False),
                                                  (6000, True, True), (6001, True, False)])
def test_push_limits(size, with_shrincs, ok):
    tail = (OP_0x(0) + OP_IF + VFY + OP_ENDIF) if with_shrincs else b""
    script = push_data(b"\x01" * size) + OP_DROP + tail + OP_1
    if ok:
        run_leaf(script, [])
    else:
        with pytest.raises(Invalid, match="push too large"):
            run_leaf(script, [])


def test_the_shrincs_element_limit_does_not_apply_before_the_fork():
    """Before the fork the SHRINCS opcodes are OP_SUCCESSx, so the script succeeds unconditionally
    whatever its elements; under the fork 6,000 bytes is the limit."""
    script = OP_DROP + OP_0x(0) + OP_IF + VFY + OP_ENDIF + OP_1
    run_leaf(script, [b"\x01" * 7000], fork=False)
    with pytest.raises(Invalid, match="initial stack element too large"):
        run_leaf(script, [b"\x01" * 7000])


def test_stack_limit_of_one_thousand():
    drops = b"\x6d" * 500 + OP_1                      # 500 x OP_2DROP clears 1,000 elements
    run_leaf(b"\x51" + drops, [b"\x01"] * 999)        # 999 + 1 = 1,000: allowed
    with pytest.raises(Invalid, match="stack too large"):
        run_leaf(b"\x51\x51" + drops, [b"\x01"] * 999)
    with pytest.raises(Invalid, match="stack too large"):
        run_leaf(OP_1, [b"\x01"] * 1001)


def budget_script(m, key=b"\x01\x02", op=b"\xad"):
    return (OP_DUP + key + op) * m + OP_DROP + OP_1


def boundary(make_script, stack, cost, sig_size=64):
    """The largest m whose script fits the BIP342 budget, found from the witness size. A callable
    stack item stands for a signature of sig_size bytes."""
    m = 1
    while m < 1000:
        spk, tk, cb = sh_output(make_script(m + 1))
        w = [s if not callable(s) else b"\x00" * sig_size for s in stack] + [make_script(m + 1), cb]
        size = len(es8.compact(len(w))) + sum(len(es8.varbytes(x)) for x in w)
        if cost * (m + 1) > 50 + size:
            return m
        m += 1
    raise AssertionError("no budget boundary below 1,000 checks")


def test_sigops_budget_for_checksig():
    stack = [b"\x01" * 64]                              # non-empty signature, 1-byte unknown key
    m = boundary(budget_script, stack, 50)
    run_leaf(budget_script(m), stack)
    with pytest.raises(Invalid, match="sigops budget exceeded"):
        run_leaf(budget_script(m + 1), stack)


def test_sigops_budget_charges_75_per_shrincs_check():
    def make(m):
        return (OP_DUP + PUSH_SK + VFY) * m + OP_DROP + OP_1
    m = boundary(make, [shr()], 75, sig_size=es8.shrincs_sig_size(254))   # a stateful signature at state 0
    run_leaf(make(m), [shr()])
    with pytest.raises(Invalid, match="sigops budget exceeded"):
        run_leaf(make(m + 1), [shr()])


def test_checkshrincsadd_edge_cases():
    eq = lambda n: (bytes([0x50 + n]) if n else b"\x00") + b"\x87"   # <n> OP_EQUAL
    run_leaf(b"\x00" + PUSH_SK + ADD + eq(0), [b""])                     # empty signature: n unchanged
    run_leaf(b"\x00" + b"\x21" + b"\x02" * 33 + ADD + eq(1), [b"\x01" * 64])  # unknown key type: n + 1
    run_leaf(b"\x00" + PUSH_SK + ADD + eq(1), [shr()])                     # verified: n + 1, no record
    assert run_leaf(b"\x00" + PUSH_SK + ADD + eq(1), [shr()]) is False
    with pytest.raises(Invalid, match="numeric operand longer than 4 bytes"):
        run_leaf(b"\x05\x01\x00\x00\x00\x00" + PUSH_SK + ADD + OP_1, [shr()])


@pytest.mark.parametrize("branch", ["executed", "unexecuted"])
def test_undefined_op_success_makes_the_leaf_valid_and_never_qualifies(branch):
    cond = b"\x51" if branch == "executed" else b"\x00"
    script = PUSH_SK + VFY + cond + OP_IF + b"\x50" + OP_ENDIF + b"\x6a"   # OP_SUCCESS80, then OP_RETURN
    assert run_leaf(script, [shr()]) is False          # succeeds unconditionally, nothing recorded
    assert run_leaf(script, [b"\x00" * 64]) is False   # even with a bad SHRINCS signature


def test_every_byte_of_the_shrincs_key_is_bound():
    other = SK[:47] + bytes([SK[47] ^ 1])
    script = b"\x30" + other + VFY + OP_1
    with pytest.raises(Invalid, match="bad SHRINCS signature"):
        run_leaf(script, [lambda tx, coins, s: sign_tapscript(tx, 0, SH_KEY, coins, s, 0, shrincs=True)])


def test_codeseparator_position_enters_the_signature_message():
    script = b"\xab" + b"\x20" + KS1X + b"\xac"
    def sig_at(pos):
        def f(tx, coins, s):
            msg = es8.tapscript_sighash(tx, 0, coins, 0, s, 0x00, None, pos)
            return es8._even(KS1).sign_schnorr(msg, b"\x00" * 32)
        return f
    run_leaf(script, [sig_at(0)])
    with pytest.raises(Invalid, match="tapscript: bad signature"):
        run_leaf(script, [sig_at(0xFFFFFFFF)])


# ================================================================== revision 8.7: bundle size

def sized_e5(size, dest_fill=b"\x00"):
    """An E5 spend of U whose bundle is exactly `size` bytes (size >= 264), made so by padding D_s.
    Bundle = tag 4 + version 1 + count 1 + index 1 + kind 1 + compact(P) 3 + P, P = 4 + 3 + len(D_s)."""
    dlen = size - 18
    dest = b"\x6a" + dest_fill * (dlen - 1)          # OP_RETURN-led script: no escrow form, valid to create
    tx, d = escrowing(U, CLASS_E5, dest)
    t = with_bundle(tx, [(0, EV_NONE, e5_payload(0, dest))])
    assert len(t.vin[1].witness[1]) == size
    return t, d


@pytest.mark.parametrize("size", [5778, 5779, 6000])
def test_87_bundle_up_to_6000_bytes_is_valid(size):
    ch = chain(); ch.mine_to(P.T - 1)
    t, _ = sized_e5(size)
    ch.mine([t])


def test_87_bundle_of_6001_bytes_is_rejected_by_the_stand_in_carrier():
    """The stand-in carrier is an unknown witness version, which accepts any witness before the
    fork; ES8 now rejects a bundle that no real carrier could hold."""
    ch = chain(); ch.mine_to(P.T - 1)
    t, _ = sized_e5(6001)
    legacy_consensus_accepts(t, prevs(t))                  # nodes without the fork accept it
    with pytest.raises(Invalid) as e:
        ch.mine([t])
    assert es8.reason_id(e.value) == "EV.BUNDLE_SIZE"


def test_87_oversized_malformed_bundle_is_invalid():
    ch = chain(); ch.mine_to(P.T - 1)
    t, _ = sized_e5(6001)
    t.vin[1].witness[1] = b"XSEV" + t.vin[1].witness[1][4:]
    with pytest.raises(Invalid) as e:
        ch.mine([t])
    assert es8.reason_id(e.value) == "EV.BUNDLE_SIZE"      # the prototype checks size first; not normative


def test_87_6000_byte_bundle_with_a_malformed_entry_gets_the_parse_reason():
    ch = chain(); ch.mine_to(P.T - 1)
    t, _ = sized_e5(6000)
    b = bytearray(t.vin[1].witness[1]); b[7] = 0x7F        # kind byte of the one entry
    t.vin[1].witness[1] = bytes(b)
    with pytest.raises(Invalid) as e:
        ch.mine([t])
    assert es8.reason_id(e.value) == "EV.KIND"


def anchor_through(ch, leaf_, extra_out_size):
    """Anchor one leaf through a commitment transaction with an extra output of the given script size."""
    from es8 import commitment_tx, merkle_branch
    ctx = commitment_tx(leaf_, 77_000 + ch.h)
    ctx.vout.append(TxOut(0, b"\x6a" + b"\x00" * (extra_out_size - 1)))
    ch.mine([], [ctx])
    return AnchorProof(ch.h, ctx.ser(witness=False), 0, (), 0, merkle_branch([ctx.txid], 0), 0)


def test_87_oversized_e1_evidence_is_usable_through_a_self_escrow_and_challenge():
    """E1 evidence too large for the bundle cannot be spent directly, but the owner can spend U as
    E5 to herself and challenge that escrow with it: escrow evidence is not in the bundle."""
    ch = chain(); ch.mine_to(10)
    c = CARS.next(CAR_A)
    tx = Tx([TxIn(*U), TxIn(*c)], [TxOut(60_000, DEST_A), TxOut(39_000, SPK), TxOut(CAR_AMT - 300, e0_standin(CAR_A))])
    sign_all(tx, [(AMT, SPK), (CAR_AMT, e0_standin(CAR_A))], {0: ALICE}, CAR_A)
    a = anchor_through(ch, leaf(tx), 6_000)
    ch.mine_to(P.T - 1)
    direct = with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, dchange(tx)))])
    assert len(direct.vin[1].witness[1]) > 6000
    with pytest.raises(Invalid) as e:
        ch.mine([direct])
    assert es8.reason_id(e.value) == "EV.BUNDLE_SIZE"
    own, d = e5_theft(ch, dest=DEST_A, car_key=CAR_A)      # the owner's own E5 spend
    ch.mine([own])
    ch.mine([challenge(own, d, tx, None, a, [TxOut(60_000, DEST_A), TxOut(39_000, SPK)], CAR_A)])
    assert any(c.spk == DEST_A and c.amount == 60_000 for c in ch.node.utxos.values())


def test_silent_attacker_earlier_commitment_takes_an_owner_escrow_opened_later():
    """model/DRAFT11.md section 4: the attacker commits by E3 as soon as he breaks the key and stays
    silent; the owner, acting later, commits and spends directly by E3, which opens an escrow; the
    attacker's strictly lower bound challenges it, the coin is re-escrowed to him at the original
    settlement height, the owner's later bound cannot displace him, and the re-escrow settles to him at
    that height and not before. An owner who committed before the break is not exposed to this."""
    ch = chain(); ch.mine_to(P.T - 1)
    tx_att, d_att, a_att = commit_e3(ch, dest=DEST_B, car_key=CAR_B)      # at the break, anchored silently
    ch.mine_to(ch.h + 20)                                                 # no visible action meanwhile
    tx_own, d_own, a_own = commit_e3(ch, dest=DEST_A, car_key=CAR_A)      # the owner, after the break
    assert d_att.commit_h < d_own.commit_h                                # strictly lower bound
    deep(ch, a_own)
    own = e3_spend(tx_own, d_own, a_own); ch.mine([own])                  # opens the owner's escrow
    e = ch.node.utxos[(own.txid, 0)].height
    s_orig = e + P.W
    assert d_att.commit_h <= e - P.k                                      # the attacker's commitment is eligible
    out, rd = reesc(ch, own, d_own, d_att)
    assert rd.cls == CLASS_R and rd.settle_h == s_orig                    # 0x13 re-escrow, original height kept
    att = challenge(own, d_own, tx_att, d_att, a_att, [out], CAR_B)
    ch.mine([att])                                                        # the attacker goes loud
    out2, _ = reesc(ch, att, rd, d_own)
    with pytest.raises(Invalid) as ex:                                    # the owner's later bound loses
        ch.mine([challenge(att, rd, tx_own, d_own, a_own, [out2], CAR_A)])
    assert es8.reason_id(ex.value) == "CHAL.E3_NOT_OLDER"
    ch.mine_to(s_orig - 2)
    early = settle(att, rd)
    with pytest.raises(Invalid) as ex:
        ch.mine([early])                                                  # one block before s: rejected
    assert es8.reason_id(ex.value) == "ESCROW.EARLY_SETTLEMENT"
    ch.mine_to(s_orig - 1)
    ch.mine([settle(att, rd)])                                            # at s_orig: accepted
    assert ch.h == s_orig
    assert any(c.spk == DEST_B and c.amount == AMT for c in ch.node.utxos.values())
    assert not any(c.spk == DEST_A and c.amount == AMT for c in ch.node.utxos.values())


def test_hashstone_c2_vectors():
    """Revision 8.8 draft, first implementation gate: Hashstone's 200 vectors for leaf version 0xc2
    and P2MR (bitcoin-hashstone/bips 8d59a4c3, bip-tapscript-c2/test-vectors.json, vendored unmodified
    in vectors/hashstone_c2_vectors.json) give the recorded outcome, with real BIP363 SHRINCS and
    P-521 signatures, and each failure has the prototype reason matching Core's error."""
    import hashlib as _h
    from es8 import Reader
    raw = (HERE / "vectors" / "hashstone_c2_vectors.json").read_bytes()
    assert _h.sha256(raw).hexdigest() == "d65614c00c2aa321d211c12dec489df85a81a50c908e3627d5cba26cababcb62"
    v = json.loads(raw)
    assert len(v) == 200

    def txout(h):
        b = bytes.fromhex(h)
        r = Reader(b[8:])
        return int.from_bytes(b[:8], "little"), r.take(r.compact())
    hashtype = {"SIG.TAPROOT_HASHTYPE", "SIG.TAPROOT_SINGLE", "SIG.TAPSCRIPT_ENCODING"}
    core = {
        "Empty public key in tapscript": {"SIG.TAPSCRIPT_EMPTY_KEY"},
        "Invalid P-521 signature": {"SIG.TAPSCRIPT_P521"},
        "Invalid P-521 signature hash type": hashtype,
        "Invalid P-521 signature size": {"SIG.TAPSCRIPT_ENCODING"},
        "Invalid SHRINCS signature": {"SIG.TAPSCRIPT_SHRINCS"},
        "Invalid SHRINCS signature hash type": hashtype,
        "Invalid SHRINCS signature size": {"SIG.TAPSCRIPT_ENCODING"},
        "Invalid Schnorr signature size": {"SIG.TAPSCRIPT_ENCODING"},
        "OP_CHECKMULTISIG(VERIFY) is not available in tapscript": {"SIG.TAPSCRIPT_DISABLED"},
        "OP_IF/NOTIF argument must be minimal in tapscript": {"SIG.TAPSCRIPT_MINIMALIF"},
        "Operation not valid with the current stack size": {"SIG.TAPSCRIPT_UNDERFLOW"},
        "Push value size limit exceeded": {"SIG.TAPSCRIPT_PUSH_SIZE", "SIG.TAPSCRIPT_SIZE"},
        "Script evaluated without error but finished with a false/empty top stack element": {"SIG.TAPSCRIPT"},
        "Script failed an OP_CHECKSIGVERIFY operation": {"SIG.TAPSCRIPT_CHECKSIGVERIFY"},
        "Script failed an OP_EQUALVERIFY operation": {"SIG.TAPSCRIPT_EQUALVERIFY"},
        "Script failed an OP_VERIFY operation": {"SIG.TAPSCRIPT_VERIFY"},
        "Script number overflowed or is non-minimally encoded": {"SIG.TAPSCRIPT_NUM_SIZE"},
        "Stack size limit exceeded": {"SIG.TAPSCRIPT_STACK"},
        "Too much signature validation relative to witness weight": {"SIG.TAPSCRIPT_BUDGET"},
        "Witness program hash mismatch": {"SIG.TAPROOT_COMMITMENT"},
    }
    ok = fail = 0
    for t in v:
        prev, i = [txout(p) for p in t["prevouts"]], int(t["index"])
        tx = parse_tx(bytes.fromhex(t["tx"]))
        side = "success" if "success" in t else "failure"
        w = [bytes.fromhex(x) for x in t[side]["witness"]]
        flags = t.get("flags", "").split(",")
        try:
            es8.verify_input(tx, i, w, prev, fork=False, hashstone="P2MR" in flags and "TAPSCRIPT_C2" in flags)
            got = True
        except Invalid as e:
            assert es8.reason_id(e) in core[t["error"]], (t["comment"], e, t["error"])
            got = False
        assert got == (side == "success"), (t["comment"], side)
        ok += got
        fail += not got
    assert (ok, fail) == (118, 82)
