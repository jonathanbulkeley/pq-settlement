"""DRAFT: vectors for per-pair E1 (ES8 §19), in a separate file so es8_vectors.json is unchanged.

Writes es8_vectors_pair_draft.json in the format of es8_vectors.json (VECTORS.md): replayable
scenarios, replayed by replay_vectors.py with the file as its argument, plus static preimages for
the pair leaf and the 0x83 signature hash. The scenario builders are the tests' own
(test_draft_pair_e1.py). A step is marked single_violation only where exactly one rule is broken."""
import json

import test_draft_pair_e1 as P
import test_es8 as T
from es8 import (CLASS_E5, EV_NONE, EV_PAIR, MAX_PAIR_INDEX, Tx, TxIn, TxOut, e0_standin, e5_payload,
                 p2pkh, pair_leaf_fields, pair_payload, sign_e0, sign_p2pk, sign_p2pkh, single_acp_sighash,
                 strip_codesep, u32, u64, varbytes, compact)
from es8_vectors import Rec


def scenarios():
    S = []

    # ---------------------------------------------------------------- batch with an early spend
    ch = P.pair_chain()
    r = Rec("pair: batch after one owner's early spend", ch,
            "three owners anchor SINGLE|ANYONECANPAY pairs under one root before T; owner 2 spends early")
    ch.mine_to(10)
    tpl = P.pair_template()
    proofs = P.anchored_pairs(ch, tpl)
    ch.mine([P.early_spend(1)])
    ch.mine_to(P.PT.T - 1)
    tx, _, c = P.batch(tpl, keep=(0, 2))
    good = P.pairs_bundle(tx, c, proofs, (0, 2))
    tx3, _, c3 = P.batch(tpl, keep=(0, 1, 2))
    r.attempt("batch including owner 2's spent pair", P.pairs_bundle(tx3, c3, proofs, (0, 1, 2)), single=True)
    mv, coins, _ = P.batch(tpl, keep=(0, 2))
    mv.vin[1], mv.vin[2] = mv.vin[2], mv.vin[1]
    mv.vout[1], mv.vout[2] = mv.vout[2], mv.vout[1]
    coins[1], coins[2] = coins[2], coins[1]
    for j in (2, 3):
        sign_e0(mv, j, T.CAR_A, coins)
    P.put_bundle(mv, 2, [(0, EV_PAIR, pair_payload(proofs[0])), (1, EV_PAIR, pair_payload(proofs[2]))])
    r.attempt("owner 3's pair moved to position 1", mv)
    assert r.attempt("batch of pairs 1 and 3, a carrier filling position 1", good)
    ch.mine([good])
    r.attempt("the same batch again", good, single=True)
    S.append(r.out)

    # ---------------------------------------------------------------- challenges of an E5 escrow
    ch = P.pair_chain()
    r = Rec("pair: challenges of an E5 escrow", ch, "pairs anchored before T against a thief's E5 escrow of U1")
    ch.mine_to(10)
    tpl = P.pair_template()
    proofs = P.anchored_pairs(ch, tpl)
    ss_ceiling = P.signed_pair_at(MAX_PAIR_INDEX)
    a_ceiling = P.anchored_at(ch, MAX_PAIR_INDEX, ss_ceiling)
    ss_past = P.signed_pair_at(MAX_PAIR_INDEX + 1)
    a_past = P.anchored_at(ch, MAX_PAIR_INDEX + 1, ss_past)
    ss_all = P.signed_pair_at(0, hash_type=0x01)
    a_all = P.anchored_at(ch, 0, ss_all)
    ss_w = P.signed_pair_at(0)
    a_w = P.anchored_at(ch, 0, ss_w, wit=(b"\x01",))
    ss_big = P.signed_pair_at(0, ov=P.V + 5)
    a_big = P.anchored_at(ch, 0, ss_big, ov=P.V + 5)
    esc_spk = b"\x53\x20" + b"\x00" * 32
    ss_esc = P.signed_pair_at(0, ospk=esc_spk)
    a_esc = P.anchored_at(ch, 0, ss_esc, ospk=esc_spk)
    ss_one = b"\x01\x83"
    a_one = P.anchored_at(ch, 0, ss_one)
    sig0 = P.signed_pair_at(0)[1:]
    ss_pd1 = b"\x4c" + bytes([len(sig0)]) + sig0
    a_pd1 = P.anchored_at(ch, 0, ss_pd1)
    ch.mine_to(P.PT.T)
    t, d = P.thief_e5(ch, 0)
    a_late = P.anchored_at(ch, 0, ss_w)                                # anchored after T
    forged = P.signed_pair_at(0, ospk=T.DEST_B)                        # the thief's own pair, after T
    w = P.challenge_with
    assert r.attempt("pair challenge at position 0", P.pair_challenge(t, d, tpl, 0, proofs[0]))
    assert r.attempt(f"pair challenge at the ceiling, position {MAX_PAIR_INDEX}", w(ch, t, d, MAX_PAIR_INDEX, ss_ceiling, a_ceiling))
    r.attempt(f"position {MAX_PAIR_INDEX + 1}, one past the ceiling", w(ch, t, d, MAX_PAIR_INDEX + 1, ss_past, a_past), single=True)
    r.attempt("position 0xFFFFFFFF", w(ch, t, d, 0xFFFFFFFF, tpl.vin[0].script_sig, proofs[0]))
    r.attempt("a SIGHASH_ALL pair", w(ch, t, d, 0, ss_all, a_all), single=True)
    r.attempt("a pair with a witness item", w(ch, t, d, 0, ss_w, a_w, wit=(b"\x01",)), single=True)
    r.attempt("an empty signature push", w(ch, t, d, 0, b"\x00", proofs[0]))
    r.attempt("a one-byte signature (0x83 only)", w(ch, t, d, 0, ss_one, a_one), single=True)
    r.attempt("a valid signature behind OP_PUSHDATA1", w(ch, t, d, 0, ss_pd1, a_pd1), single=True)
    r.attempt("an output above E's amount", w(ch, t, d, 0, ss_big, a_big, ov=P.V + 5), single=True)
    r.attempt("an escrow-form output", w(ch, t, d, 0, ss_esc, a_esc, ospk=esc_spk), single=True)
    r.attempt("owner 2's pair against U1's escrow", P.pair_challenge(t, d, tpl, 1, proofs[1]))
    r.attempt("the thief's post-trigger pair with owner 2's anchor", w(ch, t, d, 0, forged, proofs[1], ospk=T.DEST_B), single=True)
    r.attempt("a pair anchored after T", w(ch, t, d, 0, ss_w, a_late, wit=()), single=True)
    s = T.settle_height(ch, t, d)
    ch.mine_to(s - 2)
    assert r.attempt("pair challenge at the window's last height (s - 1)", P.pair_challenge(t, d, tpl, 0, proofs[0]))
    ch.mine()
    r.attempt("pair challenge at the settlement height s", P.pair_challenge(t, d, tpl, 0, proofs[0]), single=True)
    S.append(r.out)

    # ---------------------------------------------------------------- E3 and 0x13 escrows
    ch = P.pair_chain()
    r = Rec("pair: challenges of an E3 escrow and a 0x13 re-escrow", ch, "")
    ch.mine_to(10)
    tpl = P.pair_template()
    proofs = P.anchored_pairs(ch, tpl)
    ch.mine_to(P.PT.T - 1)
    tx_b1, d_b1, a_b1 = T.commit_e3(ch, u=P.U1, dest=T.DEST_B, car_key=T.CAR_B, u_spk=P.S1, u_key=P.K1, amt=P.V)
    tx_b2, d_b2, a_b2 = T.commit_e3(ch, u=P.U1, dest=T.DEST_B, car_key=T.CAR_B, u_spk=P.S1, u_key=P.K1, amt=P.V)
    T.deep(ch, a_b2)
    sb = T.e3_spend(tx_b2, d_b2, a_b2)
    ch.mine([sb])
    assert r.attempt("pair challenge of the E3 escrow", P.pair_challenge(sb, d_b2, tpl, 0, proofs[0]))
    out1, rd1 = T.reesc(ch, sb, d_b2, d_b1)
    c1 = T.challenge(sb, d_b2, tx_b1, d_b1, a_b1, [out1], T.CAR_B)
    ch.mine([c1])
    assert r.attempt("pair challenge of the 0x13 re-escrow", P.pair_challenge(c1, rd1, tpl, 0, proofs[0]))
    S.append(r.out)

    # ---------------------------------------------------------------- P2PKH
    spks = tuple(p2pkh(k.public_key.format()) for k in P.KEYS)
    ch = P.pair_chain(spks)
    r = Rec("pair: P2PKH, directly and as a challenge", ch, "")
    ch.mine_to(10)
    tpl = Tx([TxIn(*u) for u in P.US], [TxOut(P.V - 1_000, T.DEST_A) for _ in range(3)])
    for j in range(3):
        sign_p2pkh(tpl, j, P.KEYS[j], hash_type=0x83)
    proofs = P.anchored_pairs(ch, tpl, spks)
    h = single_acp_sighash(2, P.U1[0], P.U1[1], spks[0], 0xfffffffd, 0, P.V - 1_000, T.DEST_B, 0)
    from secp import ecdsa_sign
    sig = ecdsa_sign(P.K3, h) + b"\x83"
    pub3 = P.K3.public_key.format()
    ss_k3 = bytes([len(sig)]) + sig + bytes([len(pub3)]) + pub3
    a_k3 = P.anchored_at(ch, 0, ss_k3, ospk=T.DEST_B, spk=spks[0])
    ch.mine_to(P.PT.T - 1)
    tx, _, c = P.batch(tpl, keep=(2,), spks=spks)
    assert r.attempt("P2PKH pair 3 at position 2", P.pairs_bundle(tx, c, proofs, (2,)))
    ch.mine()
    etx, d = T.escrowing(P.U1, CLASS_E5, T.DEST_B, car_key=T.CAR_B, u_spk=spks[0], u_key=P.K1, amt=P.V)
    t = T.with_bundle(etx, [(0, EV_NONE, e5_payload(0, T.DEST_B))])
    ch.mine([t])
    assert r.attempt("P2PKH pair challenge of an E5 escrow", P.pair_challenge(t, d, tpl, 0, proofs[0]))
    r.attempt("a P2PKH pair signed with another key and carrying that key", P.challenge_with(ch, t, d, 0, ss_k3, a_k3, ospk=T.DEST_B), single=True)
    S.append(r.out)

    # ---------------------------------------------------------------- 0x83 outside pairs; segwit refused
    ch = P.pair_chain()
    r = Rec("pair: an ordinary P2PK spend signed 0x83, and malformed signatures", ch,
            "the P2PK and P2PKH checks accept 0x83 for every spend (ES8 §19)")
    ch.mine_to(10)
    sp = Tx([TxIn(*P.U1)], [TxOut(P.V - 500, T.DEST_B)])
    sign_p2pk(sp, 0, P.K1, P.S1, hash_type=0x83)
    r.attempt("an empty scriptSig", Tx([TxIn(*P.U1)], [TxOut(P.V - 500, T.DEST_B)]), single=True)
    r.attempt("an empty signature push", Tx([TxIn(*P.U1, script_sig=b"\x00")], [TxOut(P.V - 500, T.DEST_B)]))
    assert r.attempt("an ordinary P2PK spend signed 0x83", sp)
    S.append(r.out)

    ch = T.chain()
    r = Rec("pair: a segwit U is refused", ch, "U is P2WPKH")
    ch.mine_to(10)
    c = T.CARS.next(T.CAR_A)
    tx = Tx([TxIn(*T.U), TxIn(*c)], [TxOut(T.AMT - 1_000, T.DEST_A), TxOut(T.CAR_AMT, e0_standin(T.CAR_A))])
    coins = [(T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_A))]
    T.sign_all(tx, coins, {0: T.ALICE}, T.CAR_A)
    a = ch.anchor([P.pair_leaf(tx, 0, coins[0])])[0]
    ch.mine_to(P.PT.T - 1)
    r.attempt("a per-pair rescue of a P2WPKH U", P.put_bundle(tx, 1, [(0, EV_PAIR, pair_payload(a))]), single=True)
    S.append(r.out)

    # ---------------------------------------------------------------- v2.3: key encodings, one evidence form
    ch = P.pair_chain(P.ENC_SPKS)
    r = Rec("pair: key encodings and one evidence form (v2.3)", ch,
            "owner 1 P2PK with a 65-byte key, owner 2 P2PKH of a 65-byte key, owner 3 P2PKH of a 33-byte key; "
            "a pair must have the challenge's form (direct pushes, 0x83) to spend directly")
    ch.mine_to(10)
    tpl = P.enc_template()
    proofs = P.anchored_pairs(ch, tpl, P.ENC_SPKS)
    pd = P.enc_template()
    pd.vin[0].script_sig = P.pushdata(b"\x4c", pd.vin[0].script_sig[1:])
    pd_proofs = P.anchored_pairs(ch, pd, P.ENC_SPKS)
    c_all = T.CARS.next(T.CAR_A)
    all_tx = Tx([TxIn(*P.US[2]), TxIn(*c_all)], [TxOut(P.V - 1_000, T.DEST_A), TxOut(T.CAR_AMT - 300, e0_standin(T.CAR_A))])
    all_coins = [(P.V, P.ENC_SPKS[2]), (T.CAR_AMT, e0_standin(T.CAR_A))]
    sig_all = P.es8.ecdsa_sign(P.K3, P.es8.legacy_sighash(all_tx, 0, P.ENC_SPKS[2], 1)) + b"\x01"
    all_tx.vin[0].script_sig = P.push1(sig_all) + P.push1(P.PUB33[2])
    sign_e0(all_tx, 1, T.CAR_A, all_coins)
    a_all = ch.anchor([P.pair_leaf(all_tx, 0, all_coins[0])])[0]
    ch.mine_to(P.PT.T - 1)
    tx, _, c = P.batch(pd, keep=(0,), spks=P.ENC_SPKS)
    r.attempt("a direct pair whose signature is behind OP_PUSHDATA1", P.pairs_bundle(tx, c, pd_proofs, (0,)), single=True)
    r.attempt("a direct pair signed SIGHASH_ALL", P.put_bundle(all_tx, 1, [(0, EV_PAIR, pair_payload(a_all))]), single=True)
    tx, coins_s, c = P.batch(tpl, keep=(0, 1, 2), spks=P.ENC_SPKS)
    tx.vout[-1].value += 500
    P.resign_carriers(tx, coins_s)
    r.attempt("v2.4: the assembler moves 500 of U's unsigned surplus into its carrier change",
              P.pairs_bundle(tx, c, proofs, (0, 1, 2)), single=True)
    tx, _, c = P.batch(tpl, keep=(0, 1, 2), spks=P.ENC_SPKS)
    assert r.attempt("three pairs, one of each key encoding", P.pairs_bundle(tx, c, proofs, (0, 1, 2)))
    S.append(r.out)

    # ---------------------------------------------------------------- v2.5: after Faycal's notes (3637/27)
    ch = P.pair_chain()
    r = Rec("pair: low S, and an owner's pair inside an assembler's whole-transaction leaf (v2.5)", ch,
            "low S is part of the evidence form; whole-transaction evidence needs U signed SIGHASH_ALL (revision 8.5.2)")
    ch.mine_to(10)
    hs = P.pair_template()
    hs.vin[0].script_sig = P.high_s_scriptsig(hs.vin[0].script_sig)
    hs_proofs = P.anchored_pairs(ch, hs)
    owner_pq = e0_standin(P.PrivateKey(b"\x44" * 32))
    attacker = b"\x00\x14" + b"\xaa" * 20
    tpl5 = P.pair_template(dests=(owner_pq, T.DEST_A, T.DEST_A))
    c5 = Tx([TxIn(*P.US[0], script_sig=tpl5.vin[0].script_sig), TxIn(b"\x99" * 32, 0, witness=[b"\x00" * 64])],
            [tpl5.vout[0], TxOut(P.V, attacker)])
    other5 = [(P.V, owner_pq)]
    # v2.5.1: the carrier is signed over its declared prevout (with the stand-in key of owner_pq), so
    # U's 0x83 signature is the only rule the challenge breaks (EV.U_SIGHASH); in v2.5 it was zeros
    sign_e0(c5, 1, P.PrivateKey(b"\x44" * 32), [(P.V, P.S1)] + other5)
    a5 = ch.anchor([P.es8.commit_leaf(c5, [(P.V, P.S1)] + other5, (0,))])[0]
    ch.mine_to(P.PT.T - 1)
    tx, _, c = P.batch(hs, keep=(0,))
    r.attempt("a direct pair whose signature has a high S", P.pairs_bundle(tx, c, hs_proofs, (0,)), single=True)
    ch.mine()
    t5, d5 = P.thief_e5(ch, 1)
    t5b, d5b = P.thief_e5(ch, 0)
    r.attempt("the assembler's challenge: owner 1's 0x83 pair in a whole-transaction leaf, paying itself",
              Tx([TxIn(t5b.txid, 0, witness=[P.escrow_ev(P.es8.EV_CHALLENGE,
                  P.es8.challenge_payload(d5b, c5, None, other5, a5, (0,)))])], [TxOut(P.V, attacker)]), single=True)
    S.append(r.out)

    # ---------------------------------------------------------------- v2.5.1: high S in segwit v0
    u2 = (b"\x02" * 32, 0)
    ch = T.chain(coins=((T.U, T.AMT, T.SPK), (u2, T.AMT, T.WSH)))
    r = Rec("high S in segwit v0 (v2.5.1)", ch,
            "consensus accepts a high S in every ECDSA input; LOW_S is relay policy, so these ordinary spends are valid")
    w = T.ordinary_spend()
    w.vin[0].witness[0] = P.high_s_sig(w.vin[0].witness[0])
    assert r.attempt("an ordinary P2WPKH spend with a high S", w)
    m = Tx([TxIn(*u2)], [TxOut(T.AMT - 500, T.DEST_B)])
    m.vin[0].witness = [b""] + [P.high_s_sig(P.es8.sign_p2wsh_sig(m, 0, k, T.MS, T.AMT)) for k in (T.K1, T.K2)] + [T.MS]
    assert r.attempt("an ordinary P2WSH 2-of-2 spend with two high-S signatures", m)
    S.append(r.out)
    return S


def statics():
    tpl = P.pair_template()
    i, o = tpl.vin[0], tpl.vout[0]
    leaf_pre = (u32(0) + i.txid + u32(i.vout) + u32(i.sequence) + u64(P.V) + varbytes(P.S1)
                + varbytes(i.script_sig) + compact(0) + u64(o.value) + varbytes(o.spk))
    sh_pre = (u32(tpl.version) + compact(1) + i.txid + u32(i.vout) + varbytes(strip_codesep(P.S1)) + u32(i.sequence)
              + compact(3) + (u64(0xffffffffffffffff) + compact(0)) * 2 + u64(tpl.vout[2].value)
              + varbytes(tpl.vout[2].spk) + u32(tpl.locktime) + bytes.fromhex("83000000"))
    return {
        "pair_leaf": {"tag": "ES/pair", "preimage": leaf_pre.hex(),
                      "leaf": pair_leaf_fields(0, i.txid, i.vout, i.sequence, P.V, P.S1, i.script_sig, [], o.value, o.spk).hex()},
        "single_acp_sighash": {"note": "the 0x83 hash of the input at position 2, from its fields",
                               "preimage": sh_pre.hex(),
                               "hash": single_acp_sighash(tpl.version, i.txid, i.vout, P.S1, i.sequence, 2,
                                                          tpl.vout[2].value, tpl.vout[2].spk, tpl.locktime).hex()},
        "max_pair_index": MAX_PAIR_INDEX,
    }


def run():
    return {"spec": "ES8 §19 draft (per-pair E1), v2.5.1; not part of revision 8.5",
            "keys": {"owner_privkeys": ["41" * 32, "42" * 32, "43" * 32], "carrier_A_privkey": "aa" * 32,
                     "carrier_B_privkey": "bb" * 32},
            "scenarios": scenarios(), **statics()}


if __name__ == "__main__":
    out = run()
    with open("es8_vectors_pair_draft.json", "w") as f:
        json.dump(out, f, indent=1)
    n = sum(1 for s in out["scenarios"] for st in s["steps"] if "attempt" in st)
    single = sum(1 for s in out["scenarios"] for st in s["steps"] if st.get("single_violation"))
    print(len(out["scenarios"]), "scenarios,", n, "attempts,", single, "single-violation rejections")
