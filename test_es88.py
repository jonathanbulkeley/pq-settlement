"""Tests for the revision 8.8 draft (docs/ES8_8.8_DRAFT.md, "Vectors 8.8 would add"): the Hashstone
carrier (R2 to R5), the authorizing record in leaf version 0xc2 (R6) and the deployment gate (R1).
The shared fixtures are test_es8.py's; both deployments are active from height 0 unless a test
says otherwise (a test fixture, not a rule)."""
import hashlib
from dataclasses import replace

import pytest

import es8
import test_es8 as T
from es8 import (CLASS_E5, EV_CHALLENGE, EV_NONE, EV_RESCUE, SHRINCS363, SHRINCS_CTX, TAPLEAF_C2,
                 TAPLEAF_TAPSCRIPT, Chain, Invalid, Node, Params, Tx, TxIn, TxOut, bundle, carrier_leaf,
                 carrier_output, carrier_sig, challenge_payload, committed_form, e1_payload, e5_payload,
                 escrow_ev, shrincs363_keypair, shrincs363_sig_size, tapbranch, tapleaf_hash,
                 tapscript_sighash, u64, varbytes)
from test_es8 import (ALICE, AMT, CAR_A, CAR_AMT, CAR_B, CARS, DEST_A, DEST_B, P, SPK, U, chain, dchange,
                      e0_standin, leaf, prevs, rescue, sign_all, stolen_after, with_bundle)

SIB1 = hashlib.sha256(b"ES8 8.8 test sibling 1").digest()
SIB2 = hashlib.sha256(b"ES8 8.8 test sibling 2").digest()


def rid(e):
    return es8.reason_id(e.value)


def p2mr(root):
    return b"\x52\x20" + root


def custom_carrier(key, siblings):
    """A carrier leaf for this key at depth len(siblings) (0 to 128), returning (spk, script, control)."""
    script = carrier_leaf(shrincs363_keypair(key)[1])
    k = tapleaf_hash(script, TAPLEAF_C2)
    for s in siblings:
        k = tapbranch(k, s)
    return p2mr(k), script, bytes([TAPLEAF_C2 | 1]) + b"".join(siblings)


CUSTOM_OP = (b"\xc7" * 32, 0)


def custom_chain(spk, amt=CAR_AMT):
    return chain(coins=((U, AMT, SPK), (CUSTOM_OP, amt, spk)))


def e5_spend(car_op, car_spk, car_key, script=None, control=None, ht=0, dest=DEST_B):
    """An E5 spend of U with one carrier input at index 1; returns (tx, descriptor, coins). The
    carrier's witness is <sig> <empty> <script> <control>; the caller sets the bundle."""
    d = es8.Descriptor(U[0], U[1], AMT, SPK, CLASS_E5, dest, 0)
    tx = Tx([TxIn(*U), TxIn(*car_op)], [TxOut(AMT, d.spk()), TxOut(CAR_AMT - 500, car_spk)])
    coins = [(AMT, SPK), (CAR_AMT, car_spk)]
    es8.sign_p2wpkh(tx, 0, ALICE, AMT)
    _, s0, c0 = carrier_output(car_key)
    script, control = script or s0, control or c0
    msg = tapscript_sighash(tx, 1, coins, ht, script, 0x03, None, 0xFFFFFFFF, TAPLEAF_C2)
    sig = SHRINCS363.shrincs_sign(msg, SHRINCS_CTX, shrincs363_keypair(car_key)[0], 0, None)
    tx.vin[1].witness = [sig if ht == 0 else sig + bytes([ht]), b"", script, control]
    return tx, d, coins


def put_bundle(tx, d, idx=1):
    t = tx.copy()
    t.vin[idx].witness[1] = bundle([(0, EV_NONE, e5_payload(0, d.dest_spk))])
    return t


# ================================================================== R2: carrier depth and the placeholder

@pytest.mark.parametrize("depth", [1, 2])
@pytest.mark.parametrize("with_bundle_", [True, False])
def test_carrier_leaf_at_depth_one_and_two(depth, with_bundle_):
    """A carrier at Merkle depth 1 or 2 is a carrier: with a bundle it carries the E5 entry after
    the trigger; with an empty second element it is a carrier without a bundle, valid before T."""
    spk, script, control = custom_carrier(CAR_B, [SIB1, SIB2][:depth])
    ch = custom_chain(spk)
    tx, d, _ = e5_spend(CUSTOM_OP, spk, CAR_B, script, control)
    if with_bundle_:
        ch.mine_to(P.T - 1)
        ch.mine([put_bundle(tx, d)])
    else:
        ch.mine_to(10)
        plain = Tx([TxIn(*CUSTOM_OP)], [TxOut(CAR_AMT - 500, spk)])
        coins = [(CAR_AMT, spk)]
        msg = tapscript_sighash(plain, 0, coins, 0, script, 0x03, None, 0xFFFFFFFF, TAPLEAF_C2)
        sig = SHRINCS363.shrincs_sign(msg, SHRINCS_CTX, shrincs363_keypair(CAR_B)[0], 0, None)
        plain.vin[0].witness = [sig, b"", script, control]
        assert es8.carrier_inputs(plain, coins) == [0]
        ch.mine([plain])


def test_carrier_leaf_at_depth_zero_is_not_a_carrier():
    """A one-byte control block (depth 0): Hashstone's rules alone accept the spend (BIP360 0.13.0
    runs leaves at every depth), but R2 requires depth 1 to 128, so it is not a carrier."""
    spk, script, control = custom_carrier(CAR_B, [])
    assert len(control) == 1
    ch = custom_chain(spk)
    tx, d, coins = e5_spend(CUSTOM_OP, spk, CAR_B, script, control)
    t = put_bundle(tx, d)
    es8.verify_p2mr(t, 1, t.vin[1].witness, coins)          # Hashstone's rules: the spend verifies
    ch.mine_to(P.T - 1)
    with pytest.raises(Invalid) as e:
        ch.mine([t])
    assert rid(e) == "CARRIER.LEAF"


def two_carrier_e5(ch, second=b"", drop_second=False):
    """An E5 spend of U paid for by two of the thief's carriers (inputs 1 and 2); the bundle is in
    the lowest-index carrier."""
    d = es8.Descriptor(U[0], U[1], AMT, SPK, CLASS_E5, DEST_B, 0)
    c1, c2 = CARS.next(CAR_B), CARS.next(CAR_B)
    tx = Tx([TxIn(*U), TxIn(*c1), TxIn(*c2)], [TxOut(AMT, d.spk()), TxOut(2 * CAR_AMT - 500, e0_standin(CAR_B))])
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B)), (CAR_AMT, e0_standin(CAR_B))]
    sign_all(tx, coins, {0: ALICE}, CAR_B)
    tx.vin[1].witness[1] = bundle([(0, EV_NONE, e5_payload(0, DEST_B))])
    tx.vin[2].witness[1] = second
    if drop_second:
        w = tx.vin[2].witness
        tx.vin[2].witness = [w[0]] + w[2:]
    return tx, d


def test_two_carriers_with_the_placeholder_are_valid():
    ch = chain(); ch.mine_to(P.T - 1)
    tx, _ = two_carrier_e5(ch)
    assert [len(i.witness) for i in tx.vin[1:]] == [4, 4] and tx.vin[2].witness[1] == b""
    ch.mine([tx])


def test_second_carrier_with_a_non_empty_placeholder_is_invalid():
    ch = chain(); ch.mine_to(P.T - 1)
    tx, _ = two_carrier_e5(ch, second=b"\x00")
    with pytest.raises(Invalid) as e:
        ch.mine([tx])
    assert rid(e) == "CARRIER.PLACEHOLDER"


def test_second_carrier_without_the_placeholder_is_invalid():
    ch = chain(); ch.mine_to(P.T - 1)
    tx, _ = two_carrier_e5(ch, drop_second=True)
    with pytest.raises(Invalid) as e:
        ch.mine([tx])
    assert rid(e) == "CARRIER.WITNESS"


def test_committed_form_with_two_carriers_and_a_challenge_that_verifies_both():
    """R2a: both second elements (the bundle and the placeholder) are removed; R4 then verifies
    each committed carrier's signature from the anchored prevouts."""
    ch = chain(); ch.mine_to(10)
    r, a, _ = T.rescue_two_carriers(ch)
    r.vin[1].witness[1] = bundle([(0, EV_NONE, e5_payload(0, DEST_A))])  # any bundle: not signed, removed
    cf = es8.parse_tx(committed_form(r, prevs(r)))
    assert [len(i.witness) for i in cf.vin] == [2, 3, 3]
    assert [i.witness for i in cf.vin[1:]] == [[w[0]] + w[2:] for w in (r.vin[1].witness, r.vin[2].witness)]
    t, d = stolen_after(ch)
    other = [(CAR_AMT, e0_standin(CAR_A)), (CAR_AMT, e0_standin(CAR_A))]
    w = escrow_ev(EV_CHALLENGE, challenge_payload(d, r, None, other, a, dchange(r)))
    ch.mine([Tx([TxIn(t.txid, 0, witness=[w])], [TxOut(99_000, DEST_A)])])


# ================================================================== R2: each failure of the carrier form

def r2_spk(mutate):
    _, s0, c0 = carrier_output(CAR_B)
    return mutate([None, None, s0, c0], e0_standin(CAR_B))[1]


def r2_case(mutate):
    ch = custom_chain(r2_spk(mutate))
    tx = r2_tx(mutate, CUSTOM_OP)
    ch.mine_to(P.T - 1)
    return ch, tx


def r2_tx(mutate, op):
    """An E5 spend with a bundle in a carrier at op whose witness or leaf is changed by
    mutate(w, spk), which returns (witness, spk of the funded coin). The spend is signed under the
    changed leaf, so only the R2 form is wrong."""
    _, s0, c0 = carrier_output(CAR_B)
    w, spk = mutate([None, None, s0, c0], e0_standin(CAR_B))
    d = es8.Descriptor(U[0], U[1], AMT, SPK, CLASS_E5, DEST_B, 0)
    tx = Tx([TxIn(*U), TxIn(*op)], [TxOut(AMT, d.spk()), TxOut(CAR_AMT - 500, spk)])
    coins = [(AMT, SPK), (CAR_AMT, spk)]
    es8.sign_p2wpkh(tx, 0, ALICE, AMT)
    script = w[-2] if w[-1][:1] != b"\x50" else w[-3]
    lv = (w[-1] if w[-1][:1] != b"\x50" else w[-2])[0] & 0xFE
    msg = tapscript_sighash(tx, 1, coins, 0, script, 0x03, None, 0xFFFFFFFF, lv)
    sig = SHRINCS363.shrincs_sign(msg, SHRINCS_CTX, shrincs363_keypair(CAR_B)[0], 0, None)
    w[0], w[1] = sig, bundle([(0, EV_NONE, e5_payload(0, DEST_B))])
    tx.vin[1].witness = w
    return tx


def leaf_root(script, lv, siblings=(es8.CARRIER_SIBLING,)):
    k = tapleaf_hash(script, lv)
    for s in siblings:
        k = tapbranch(k, s)
    return p2mr(k)


R2_FAILURES = {
    # not the carrier leaf: the input is an ordinary P2MR spend, so no carrier reads the bundle
    "another script": (lambda w, spk: (w[:2] + [w[2][:50] + b"\xad\x51", w[3]],
                                       leaf_root(w[2][:50] + b"\xad\x51", TAPLEAF_C2)), "EV.MISSING_BUNDLE"),
    "key pushed with OP_PUSHDATA1": (lambda w, spk: (w[:2] + [b"\x75\x4c\x30" + w[2][2:], w[3]],
                                     leaf_root(b"\x75\x4c\x30" + w[2][2:], TAPLEAF_C2)), "EV.MISSING_BUNDLE"),
    # the same script in leaf version 0xc0 is not a carrier, and BIP342's 520-byte element limit
    # rejects the SHRINCS signature before anything else
    "leaf version 0xc0": (lambda w, spk: (w[:3] + [bytes([TAPLEAF_TAPSCRIPT | 1]) + w[3][1:]],
                                          leaf_root(w[2], TAPLEAF_TAPSCRIPT)), "SIG.TAPSCRIPT_SIZE"),
    # the carrier leaf, but not spent as R2 requires
    "control byte 0xc2": (lambda w, spk: (w[:3] + [b"\xc2" + w[3][1:]], spk), "CARRIER.LEAF"),
    "path that does not reach the program": (lambda w, spk: (w[:3] + [w[3][:1] + SIB1], spk), "CARRIER.LEAF"),
    "annex": (lambda w, spk: (w + [b"\x50"], spk), "CARRIER.WITNESS"),
    "fifth witness item": (lambda w, spk: ([w[0], w[1], b"", w[2], w[3]], spk), "CARRIER.WITNESS"),
}


@pytest.mark.parametrize("name", list(R2_FAILURES))
def test_each_failure_of_the_carrier_form(name):
    mutate, reason = R2_FAILURES[name]
    ch, tx = r2_case(mutate)
    with pytest.raises(Invalid) as e:
        ch.mine([tx])
    assert rid(e) == reason, (name, str(e.value))


# ================================================================== R3 and R5 step 1: hash types

BAD_HT = [0x02, 0x03, 0x81, 0x82, 0x83]


def resized(sig, n):
    return sig[:n] if n <= len(sig) else sig + b"\x01" * (n - len(sig))


@pytest.mark.parametrize("case", ["ht_%02x" % h for h in BAD_HT] + ["explicit_00", "empty",
                                                                     "ends_01_wrong_length"])
def test_carrier_spend_hash_types(case):
    """R3: only an S-byte signature (SIGHASH_DEFAULT) or S + 1 bytes ending 0x01 (SIGHASH_ALL)
    authorizes a carrier. The others here are all valid or satisfied under Hashstone alone, except
    the last: a signature ending 0x01 whose length is neither S nor S + 1 fails R5 step 1."""
    ch = chain(); ch.mine_to(P.T - 1)
    tx, d = T.escrowing(U, CLASS_E5, DEST_B)
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))]
    if case.startswith("ht_"):
        tx.vin[1].witness[0] = carrier_sig(tx, 1, CAR_B, coins, int(case[3:], 16))
    elif case == "explicit_00":
        tx.vin[1].witness[0] = carrier_sig(tx, 1, CAR_B, coins) + b"\x00"
    elif case == "empty":
        tx.vin[1].witness[0] = b""
    else:
        s = carrier_sig(tx, 1, CAR_B, coins)
        tx.vin[1].witness[0] = resized(s, len(s) + 2)[:-1] + b"\x01"     # S + 2 bytes, last 0x01
        assert len(tx.vin[1].witness[0]) == shrincs363_sig_size(s[0]) + 2
    t = with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])
    with pytest.raises(Invalid) as e:
        ch.mine([t])
    assert rid(e) == "CARRIER.SIGHASH"


def test_carrier_spend_with_sighash_all_is_valid():
    ch = chain(); ch.mine_to(P.T - 1)
    tx, d = T.escrowing(U, CLASS_E5, DEST_B)
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))]
    tx.vin[1].witness[0] = carrier_sig(tx, 1, CAR_B, coins, 0x01)
    ch.mine([with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))])])


@pytest.mark.parametrize("case", ["ht_%02x" % h for h in BAD_HT] + ["explicit_00", "empty"])
def test_challenge_carrier_hash_types(case):
    ch = chain(); ch.mine_to(10)
    r, a = rescue(ch)
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_A))]
    if case.startswith("ht_"):
        r.vin[1].witness[0] = carrier_sig(r, 1, CAR_A, coins, int(case[3:], 16))
    elif case == "explicit_00":
        r.vin[1].witness[0] = carrier_sig(r, 1, CAR_A, coins) + b"\x00"
    else:
        r.vin[1].witness[0] = b""
    a = ch.anchor([leaf(r)])[0]
    t, d = stolen_after(ch)
    with pytest.raises(Invalid) as e:
        ch.node.validate(T.challenge(t, d, r, None, a, [TxOut(60_000, DEST_A), TxOut(39_000, SPK)], CAR_A),
                         ch.h + 1)
    assert rid(e) == "CHAL.CARRIER_SIGHASH"


# ================================================================== R4: what the challenge checks

def challenge_of(t, d, r, other, a, change=None):
    w = escrow_ev(EV_CHALLENGE, challenge_payload(d, r, None, other, a, dchange(r) if change is None else change))
    return Tx([TxIn(t.txid, 0, witness=[w])], [TxOut(60_000, DEST_A), TxOut(39_000, SPK)])


def test_committed_carrier_declaring_another_partys_output_fails_the_leaf_check():
    """The committed carrier is signed with CAR_A's leaf but the anchored leaf declares CAR_B's
    P2MR output as its prevout: R4 step 1, the leaf does not reach the declared output."""
    ch = chain(); ch.mine_to(10)
    r, _ = rescue(ch)
    other = [(CAR_AMT, e0_standin(CAR_B))]
    a = ch.anchor([es8.commit_leaf(r, [(AMT, SPK)] + other, ())])[0]
    t, d = stolen_after(ch)
    with pytest.raises(Invalid) as e:
        ch.node.validate(challenge_of(t, d, r, other, a, ()), ch.h + 1)
    assert rid(e) == "CHAL.CARRIER_LEAF"


def anchored_variant(ch, r, change_fn, other):
    v = r.copy()
    change_fn(v)
    a = ch.anchor([es8.commit_leaf(v, [(AMT, SPK)] + other, ())])[0]
    return v, a


def test_challenge_with_a_changed_carrier_amount_fails_the_carrier_signature():
    """The committed tx anchored with the carrier's amount declared differently: U's BIP143
    signature covers only U's own amount and still verifies; the carrier's BIP341 message covers
    every input's amount, so R4 step 3 fails."""
    ch = chain(); ch.mine_to(10)
    r, _ = rescue(ch)
    other = [(CAR_AMT + 1, e0_standin(CAR_A))]
    a = ch.anchor([es8.commit_leaf(r, [(AMT, SPK)] + other, ())])[0]
    t, d = stolen_after(ch)
    with pytest.raises(Invalid) as e:
        ch.node.validate(challenge_of(t, d, r, other, a, ()), ch.h + 1)
    assert rid(e) == "CHAL.CARRIER_SIGNATURE"


@pytest.mark.parametrize("change", ["input added", "inputs swapped", "carrier outpoint changed"])
def test_challenge_after_the_committed_inputs_change(change):
    """Adding an input, swapping two inputs or changing a carrier's outpoint also changes U's own
    SIGHASH_ALL message (BIP143 hashPrevouts, or U's index), so in the prototype U's signature fails
    first; the carrier's R4 check would fail as well. The order of checks is not normative (§17)."""
    ch = chain(); ch.mine_to(10)
    r, _ = rescue(ch)
    car = [(CAR_AMT, e0_standin(CAR_A))]
    if change == "input added":
        extra = CARS.next(CAR_A)
        v, a = anchored_variant(ch, r, lambda v: v.vin.append(TxIn(*extra, witness=list(r.vin[1].witness))), car + car)
        other = car + car
    elif change == "inputs swapped":
        def sw(v):
            v.vin[0], v.vin[1] = v.vin[1], v.vin[0]
        v = r.copy(); sw(v)
        other = car
        # U is now input 1; the leaf's prevouts follow the committed tx's input order
        a = ch.anchor([es8.commit_leaf(v, car + [(AMT, SPK)], ())])[0]
    else:
        v, a = anchored_variant(ch, r, lambda v: setattr(v.vin[1], "txid", b"\xee" * 32), car)
        other = car
    t, d = stolen_after(ch)
    with pytest.raises(Invalid) as e:
        ch.node.validate(challenge_of(t, d, v, other, a, ()), ch.h + 1)
    assert rid(e) == "SIG.P2WPKH", (change, str(e.value))
    # R4 step 3 on its own: the carrier's signature does not verify against the variant's message
    j = next(k for k, i in enumerate(v.vin) if es8.is_carrier_leaf(i.witness[-2]))
    sig, _, script, _ = v.vin[j].witness
    vp = [(AMT, SPK) if (i.txid, i.vout) == U else other[0] for i in v.vin]
    msg = tapscript_sighash(v, j, vp, 0x00, script, 0x03, None, 0xFFFFFFFF, TAPLEAF_C2)
    assert not SHRINCS363.shrincs_verify(msg, sig, SHRINCS_CTX, script[2:50])


def test_challenge_with_a_declared_prevout_changed_after_anchoring_fails_the_anchor():
    ch = chain(); ch.mine_to(10)
    r, a = rescue(ch)
    t, d = stolen_after(ch)
    with pytest.raises(Invalid) as e:
        ch.node.validate(challenge_of(t, d, r, [(CAR_AMT + 1, e0_standin(CAR_A))], a), ch.h + 1)
    assert rid(e) == "ANCHOR.LEAF_MISMATCH"


def test_a_carriers_bundle_alone_can_change_and_its_signature_still_verifies():
    tx, d = T.escrowing(U, CLASS_E5, DEST_B)
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))]
    for x in (b"", bundle([(0, EV_NONE, e5_payload(0, DEST_B))]), b"\x01" * 6000):
        t = tx.copy()
        t.vin[1].witness[1] = x
        es8.verify_p2mr(t, 1, t.vin[1].witness, coins)
        Node.check_carrier(t, 1, coins, True)


# ================================================================== the largest carrier witness

def largest_carrier():
    """A 6,000-byte bundle with a stateless SIGHASH_ALL signature (5,777 + 1 bytes) in one carrier."""
    t, d = T.sized_e5(6000)
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))]
    t.vin[1].witness[0] = carrier_sig(t, 1, CAR_B, coins, 0x01, stateless=True)
    return t, coins


def test_largest_bundle_with_a_stateless_signature_in_one_carrier():
    """Valid, within the 6,000-byte element limit and the sigops budget (50 + witness size, of
    which the stateless check takes 1,000)."""
    t, coins = largest_carrier()
    w = t.vin[1].witness
    assert [len(x) for x in w] == [5778, 6000, 51, 33]
    size = len(es8.compact(len(w))) + sum(len(varbytes(x)) for x in w)
    assert 50 + size - 1000 >= 0
    ch = chain(); ch.mine_to(P.T - 1)
    ch.mine([t])


# ================================================================== R5: the message, independently

def _h(b):
    return hashlib.sha256(b).digest()


def _tag(name, b):
    t = _h(name.encode())
    return _h(t + t + b)


def _ser_out(value, spk):
    return value.to_bytes(8, "little") + bytes([len(spk)]) + spk


def bip341_c2_msg(tx, idx, prevouts, ht, script, pk_version=0x03):
    """BIP341 SigMsg (hash types 0x00 and 0x01, no annex) with BIP342's extension, written from the
    BIPs and not from es8.py: epoch 0, then hash_type, nVersion, nLockTime, sha_prevouts, sha_amounts,
    sha_scriptpubkeys, sha_sequences, sha_outputs, spend_type 2, input_index, then tapleaf_hash,
    key_version and codesep_pos 0xffffffff."""
    assert ht in (0x00, 0x01) and all(len(s) < 0xfd for _, s in prevouts)
    m = bytes([0x00, ht]) + tx.version.to_bytes(4, "little") + tx.locktime.to_bytes(4, "little")
    m += _h(b"".join(i.txid + i.vout.to_bytes(4, "little") for i in tx.vin))
    m += _h(b"".join(v.to_bytes(8, "little") for v, _ in prevouts))
    m += _h(b"".join(bytes([len(s)]) + s for _, s in prevouts))
    m += _h(b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin))
    m += _h(b"".join(_ser_out(o.value, o.spk) for o in tx.vout))
    m += bytes([0x02]) + idx.to_bytes(4, "little")
    leaf_hash = _tag("TapLeaf", bytes([TAPLEAF_C2, len(script)]) + script)
    m += leaf_hash + bytes([pk_version]) + b"\xff\xff\xff\xff"
    return _tag("TapSighash", m), leaf_hash


@pytest.mark.parametrize("ht", [0x00, 0x01])
def test_r5_message_built_independently(ht):
    """R5 byte for byte: the message a challenge verifies equals an independent BIP341/BIP342
    message, equals the message of the carrier's original spend, and is the same whether or not the
    second witness element is present."""
    tx, d = T.escrowing(U, CLASS_E5, DEST_B)
    coins = [(AMT, SPK), (CAR_AMT, e0_standin(CAR_B))]
    tx.vin[1].witness[0] = carrier_sig(tx, 1, CAR_B, coins, ht)
    sig, _, script, control = tx.vin[1].witness
    msg, leaf_hash = bip341_c2_msg(tx, 1, coins, ht, script)
    assert leaf_hash == tapleaf_hash(script, TAPLEAF_C2)
    assert msg == tapscript_sighash(tx, 1, coins, ht, script, 0x03, None, 0xFFFFFFFF, TAPLEAF_C2)
    cf = es8.parse_tx(committed_form(with_bundle(tx, [(0, EV_NONE, e5_payload(0, DEST_B))]), coins))
    assert len(cf.vin[1].witness) == 3
    assert bip341_c2_msg(cf, 1, coins, ht, cf.vin[1].witness[1])[0] == msg
    body = sig if ht == 0 else sig[:-1]
    assert len(sig) == shrincs363_sig_size(sig[0]) + (ht != 0)
    assert SHRINCS363.shrincs_verify(msg, body, SHRINCS_CTX, script[2:50])


# ================================================================== R6: the authorizing record in leaf 0xc2

def c2_leaf(script, stack):
    return T.run_leaf(script, stack)


def test_r6_key_reaching_the_opcode_through_op_swap_does_not_qualify():
    """The same 48 bytes reach OP_CHECKSIGVERIFY, but the instruction before it is OP_SWAP, not the
    48-byte push: the leaf succeeds and does not qualify."""
    script = T.PUSH_SK + b"\x7c\x7c" + T.VFY + T.OP_1
    assert c2_leaf(script, [T.shr()]) is False


def test_r6_only_the_executed_qualifying_check_sets_the_record():
    qualifying = T.PUSH_SK + T.VFY
    both = b"\x00" + T.OP_IF + qualifying + T.OP_ENDIF + qualifying + T.OP_1     # first unexecuted
    assert c2_leaf(both, [T.shr()]) is True
    only_unexecuted = b"\x00" + T.OP_IF + qualifying + T.OP_ENDIF + T.OP_1
    assert c2_leaf(only_unexecuted, []) is False


def test_r6_a_leaf_that_fails_after_a_qualifying_check_does_not_satisfy_the_predicate():
    script = T.PUSH_SK + T.VFY + b"\x00\x69" + T.OP_1            # ... 0 OP_VERIFY
    with pytest.raises(Invalid, match="VERIFY failed"):
        c2_leaf(script, [T.shr()])


# ================================================================== R1: the deployment gate

def gated_chain(hashstone_h, es8_h, p=P):
    return chain(p=replace(p, hashstone_h=hashstone_h, es8_h=es8_h))


INACTIVE = {"hashstone inactive": (300, 0), "ES8 scheduled, hashstone inactive": (300, 250),
            "hashstone active, ES8 inactive": (0, 300)}


@pytest.mark.parametrize("state", list(INACTIVE))
def test_no_es8_rule_applies_where_es8_is_inactive(state):
    """After the fixed trigger (T = 100) but below activation: an elliptic-curve spend needs no bundle
    (classification), an unnamed escrow-form output is accepted (§4), and a carrier's second element
    is not parsed (garbage accepted)."""
    ch = gated_chain(*INACTIVE[state]); ch.mine_to(P.T + 5)
    plain = Tx([TxIn(*U)], [TxOut(AMT - 500, DEST_B)])
    es8.sign_p2wpkh(plain, 0, ALICE, AMT)
    d = es8.Descriptor(U[0], U[1], AMT, SPK, CLASS_E5, DEST_B, 0)
    c = CARS.next(CAR_B)
    unnamed = Tx([TxIn(*c)], [TxOut(CAR_AMT - 500, d.spk())])
    es8.sign_e0(unnamed, 0, CAR_B, [(CAR_AMT, e0_standin(CAR_B))])
    unnamed.vin[0].witness[1] = b"not a bundle"
    ch.mine([plain, unnamed])


def test_hashstone_rules_apply_alone_where_es8_is_inactive():
    """Hashstone active, ES8 not: a bad SHRINCS signature in a carrier is still invalid (Hashstone's
    own rule), though nothing of ES8 is checked."""
    ch = gated_chain(0, 300); ch.mine_to(P.T + 5)
    c = CARS.next(CAR_B)
    t = Tx([TxIn(*c)], [TxOut(CAR_AMT - 500, e0_standin(CAR_B))])
    es8.sign_e0(t, 0, CAR_B, [(CAR_AMT, e0_standin(CAR_B))])
    b = bytearray(t.vin[0].witness[0]); b[40] ^= 1
    t.vin[0].witness[0] = bytes(b)
    with pytest.raises(Invalid, match="bad SHRINCS signature"):
        ch.mine([t])


def test_es8_applies_from_the_height_where_both_are_active():
    ch = gated_chain(150, 120); ch.mine_to(148)
    plain = Tx([TxIn(*U)], [TxOut(AMT - 500, DEST_B)])
    es8.sign_p2wpkh(plain, 0, ALICE, AMT)
    ch.node.validate(plain, 149)                              # h = 149: ES8 inactive, accepted
    with pytest.raises(Invalid) as e:
        ch.node.validate(plain, 150)                          # h = 150: both active, after T
    assert rid(e) == "EV.MISSING_BUNDLE"


def test_static_carrier_vectors_match_the_generator():
    import json
    import pathlib
    import carrier_vectors
    f = pathlib.Path(__file__).with_name("vectors") / "es8_88_carrier.json"
    got = carrier_vectors.build()
    assert json.loads(f.read_text()) == got
    r0, r1, big = got["vectors"]
    assert (r0["signature_length"], r1["signature_length"]) == (r0["signature_length"], r0["signature_length"] + 1)
    assert all(r["result"] and r["msg_equals_committed_form_msg"] for r in (r0, r1))
    assert big["element_sizes"] == [5778, 6000, 51, 33] and big["valid"]


def test_nodes_without_hashstone_accept_any_p2mr_witness():
    """Before Hashstone a P2MR output is an unknown witness version (BIP141), so a carrier with a
    broken signature is valid to such a node; ES8's pre-fork check must not verify it."""
    c = CARS.next(CAR_B)
    t = Tx([TxIn(*c)], [TxOut(CAR_AMT - 500, e0_standin(CAR_B))])
    coins = [(CAR_AMT, e0_standin(CAR_B))]
    es8.sign_e0(t, 0, CAR_B, coins)
    b = bytearray(t.vin[0].witness[0]); b[40] ^= 1
    t.vin[0].witness[0] = bytes(b)
    es8.legacy_consensus_accepts(t, coins)
    assert es8.verify_input(t, 0, t.vin[0].witness, coins, hashstone=False) is False
    with pytest.raises(Invalid, match="bad SHRINCS signature"):
        es8.pre_fork_accepts(t, coins, hashstone=True)


def test_value_is_conserved_where_es8_is_inactive():
    ch = gated_chain(300, 0); ch.mine_to(10)
    t = Tx([TxIn(*U)], [TxOut(AMT + 1, DEST_B)])
    es8.sign_p2wpkh(t, 0, ALICE, AMT)
    with pytest.raises(Invalid) as e:
        ch.mine([t])
    assert rid(e) == "TX.OUTPUTS_EXCEED_INPUTS"
