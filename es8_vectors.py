"""Generate the ES8 test vectors (es8_vectors.json, revision 8.6 draft) from fixed keys.

Every validity result is a step in a replayable scenario: a set of funded coins, then a sequence
of blocks, reorgs and attempted transactions. A second implementation replays each scenario from
the JSON alone and must reach the same outcome at every step; for steps marked
single_violation it must also name the same rejection reason (ES8 §17). VECTORS.md describes the
format. The scenario builders are the ones the tests use (test_es8.py), so the vectors and the
tests cannot drift apart.
"""
import json
from dataclasses import replace

import test_es8 as T
import es8
from es8 import (CLASS_E5, EV_NONE, EV_RESCUE, Block, Invalid, Params, Tx, TxIn, TxOut, agg_branch,
                 agg_climb, agg_root, bundle, commit_leaf, committed_form, e0_standin, e1_payload,
                 e5_payload, legacy_consensus_accepts, op_return, p2tr_scripts, reason_id, sign_p2tr, tagged, u64,
                 varbytes, TAPLEAF_TAPSCRIPT, TAPLEAF_C2)


def block_json(b):
    return {"txs": [t.ser().hex() for t in b.txs], "commit_txs": [t.ser().hex() for t in b.commit_txs],
            "canary": b.canary}


class Rec:
    """Records a scenario as it runs: blocks mined, reorgs, and attempted transactions."""

    def __init__(self, name, ch, note=""):
        self.ch, self.steps = ch, []
        self.out = {"name": name, "note": note,
                    "params": {"T": ch.p.T, "W": ch.p.W, "k": ch.p.k, "d": ch.p.d,
                               # revision 8.8, R1: recorded only when not 0, so older scenarios are unchanged
                               **{k: getattr(ch.p, k) for k in ("hashstone_h", "es8_h") if getattr(ch.p, k)}},
                    "funding": [{"txid": op[0][::-1].hex(), "vout": op[1], "amount": amt, "spk": spk.hex()}
                                for op, amt, spk in ch.funding],
                    "steps": self.steps}
        orig_mine, orig_reorg = ch.mine, ch.reorg

        def mine(txs=(), commit_txs=(), canary=False):
            b = orig_mine(txs, commit_txs, canary)
            if not b.txs and not b.commit_txs and not b.canary:
                if self.steps and "empty_blocks" in self.steps[-1]:
                    self.steps[-1]["empty_blocks"] += 1
                else:
                    self.steps.append({"empty_blocks": 1})
            else:
                self.steps.append({"block": block_json(b), "height": ch.h})
            return b

        def reorg(depth, new_blocks):
            orig_reorg(depth, new_blocks)
            self.steps.append({"reorg": {"disconnect": depth, "connect": [block_json(b) for b in new_blocks]},
                               "height_after": ch.h})

        ch.mine, ch.reorg = mine, reorg

    def attempt(self, label, tx, single=False):
        """Validate tx alone as the first transaction of the next block; nothing is applied."""
        h = self.ch.h + 1
        step = {"attempt": label, "height": h, "tx": tx.ser().hex(), "txid": tx.txid[::-1].hex()}
        try:
            step.update(expect="valid", fee=self.ch.node.validate(tx, h))
        except Invalid as e:
            step.update(expect="invalid", reason=reason_id(e), message=str(e), single_violation=single)
        prev = [(self.ch.node.utxos[(i.txid, i.vout)].amount, self.ch.node.utxos[(i.txid, i.vout)].spk)
                for i in tx.vin if (i.txid, i.vout) in self.ch.node.utxos]
        if len(prev) == len(tx.vin):
            try:
                legacy_consensus_accepts(tx, prev)
                step["pre_fork_rules"] = "accepted"
            except Invalid as e:
                step["pre_fork_rules"] = "rejected"           # the verdict only; messages are not normative
        self.steps.append(step)
        return step["expect"] == "valid"


def scenarios():
    S = []

    # ---------------------------------------------------------------- main E3 / E1 scenario
    ch = T.chain()
    r = Rec("e3_race_and_e1_rescue", ch, "the walkthrough scenario")
    ch.mine_to(9)
    rescue, a_r = T.rescue(ch)
    ch.mine_to(T.P.T - 1)
    tx_a, d_a, a_a = T.commit_e3(ch, dest=T.DEST_A, car_key=T.CAR_A)
    tx_b, d_b, a_b = T.commit_e3(ch, dest=T.DEST_B, car_key=T.CAR_B)
    T.deep(ch, a_b)
    sb = T.e3_spend(tx_b, d_b, a_b)
    bad = sb.copy()
    bad.vin[1].witness[1] = b"XSEV" + bad.vin[1].witness[1][4:]
    r.attempt("thief E3 spend, malformed bundle tag", bad, single=True)
    assert r.attempt("thief E3 spend of U, creating E", sb)
    ch.mine([sb])
    r.attempt("owner challenge paying the wrong destination",
              T.challenge(sb, d_b, tx_a, d_a, a_a, [TxOut(T.AMT, T.DEST_B)], T.CAR_A), single=True)
    r.attempt("owner E3 challenge paying U's amount to her destination directly (8.4.5 form)",
              T.challenge(sb, d_b, tx_a, d_a, a_a, [TxOut(T.AMT, T.DEST_A)], T.CAR_A), single=True)
    owner_out, owner_rd = T.reesc(ch, sb, d_b, d_a)
    owner = T.challenge(sb, d_b, tx_a, d_a, a_a, [owner_out], T.CAR_A)
    assert r.attempt("owner E3 challenge of E (lower bound), paying the 0x13 re-escrow", owner)
    rescue_ch = T.challenge(sb, d_b, rescue, None, a_r, [TxOut(60_000, T.DEST_A), TxOut(39_000, T.SPK)], T.CAR_A)
    assert r.attempt("rescue (E1) challenge of the same E; conflicts with the owner's E3 challenge", rescue_ch)
    ch.mine([owner])
    r.attempt("rescue challenge of the spent E after the owner's challenge was mined", rescue_ch, single=True)
    owner_settle_h = owner_rd.settle_h
    ch.mine_to(owner_settle_h - 2)
    early = Tx([TxIn(owner.txid, 0, witness=[T.escrow_ev(T.EV_SETTLE, T.varbytes(owner_rd.ser()))])],
               [TxOut(owner_rd.amount, owner_rd.dest_spk)])
    r.attempt("settlement of the re-escrow one block before its settlement height", early, single=True)
    ch.mine()
    owner_settle = early
    assert r.attempt("settlement of the re-escrow at its settlement height", owner_settle)
    S.append(r.out)
    walk = {"tx_a": tx_a, "d_a": d_a, "a_a": a_a, "sb": sb, "d_b": d_b, "a_b": a_b, "owner": owner,
            "owner_rd": owner_rd, "owner_settle": owner_settle,
            "rescue": rescue, "a_r": a_r, "rescue_ch": rescue_ch}

    # ---------------------------------------------------------------- revision 8.5: self-challenge
    def self_challenge_world(name, note):
        ch = T.chain()
        r = Rec(name, ch, note)
        ch.mine_to(9)
        resc, a_resc = T.rescue(ch)
        ch.mine_to(T.P.T - 1)
        tx_o, d_o, a_o = T.commit_e3(ch, dest=T.DEST_A, car_key=T.CAR_A)       # owner, bound 100
        tx_t1, d_t1, a_t1 = T.commit_e3(ch, dest=T.DEST_B, car_key=T.CAR_B)    # thief, 101
        tx_t2, d_t2, a_t2 = T.commit_e3(ch, dest=T.DEST_B, car_key=T.CAR_B)    # thief, 102
        ch.mine_to(d_t2.commit_h + T.P.k)
        t, d = T.e5_theft(ch)
        ch.mine([t])
        return ch, r, (resc, a_resc), (tx_o, d_o, a_o), (tx_t1, d_t1, a_t1), (tx_t2, d_t2, a_t2), (t, d)

    ch, r, (resc, a_resc), (tx_o, d_o, a_o), (tx_t1, d_t1, a_t1), (tx_t2, d_t2, a_t2), (t, d) = \
        self_challenge_world("8.5 thief challenges his own escrow",
                             "8.4.5 let this settle at once; 8.5 makes it a re-escrow with the same settlement height")
    r.attempt("thief's self-challenge paying his destination directly (8.4.5 form)",
              T.challenge(t, d, tx_t2, d_t2, a_t2, [TxOut(T.AMT, T.DEST_B)], T.CAR_B), single=True)
    out1, rd1 = T.reesc(ch, t, d, d_t2)
    bad_s = replace(rd1, settle_h=rd1.settle_h + 1)
    r.attempt("thief's self-challenge with a re-escrow claiming a later settlement height",
              T.challenge(t, d, tx_t2, d_t2, a_t2, [TxOut(T.AMT, bad_s.spk())], T.CAR_B), single=True)
    sc1 = T.challenge(t, d, tx_t2, d_t2, a_t2, [out1], T.CAR_B)
    assert r.attempt("thief's self-challenge, paying the 0x13 re-escrow", sc1)
    ch.mine([sc1])
    out2, rd2 = T.reesc(ch, sc1, rd1, d_t1)
    sc2 = T.challenge(sc1, rd1, tx_t1, d_t1, a_t1, [out2], T.CAR_B)
    assert r.attempt("thief re-escrows again with his lower bound (same settlement height)", sc2)
    ch.mine([sc2])
    r.attempt("thief tries his higher bound against the lower-bound re-escrow",
              T.challenge(sc2, rd2, tx_t2, d_t2, a_t2, [T.reesc(ch, sc2, rd2, d_t2)[0]], T.CAR_B), single=True)
    out3, rd3 = T.reesc(ch, sc2, rd2, d_o)
    assert r.attempt("owner's lowest bound re-escrows it to her", T.challenge(sc2, rd2, tx_o, d_o, a_o, [out3], T.CAR_A))
    resc_ch = T.challenge(sc2, rd2, resc, None, a_resc, [TxOut(60_000, T.DEST_A), TxOut(39_000, T.SPK)], T.CAR_A)
    assert r.attempt("owner's pre-trigger rescue (E1) reclaims the re-escrow, final", resc_ch)
    ch.mine([resc_ch])
    S.append(r.out)
    walk85 = {"theft": t, "d": d, "sc1": sc1, "rd1": rd1, "sc2": sc2, "rd2": rd2, "resc_ch": resc_ch}

    ch, r, (resc, a_resc), (tx_o, d_o, a_o), (tx_t1, d_t1, a_t1), (tx_t2, d_t2, a_t2), (t, d) = \
        self_challenge_world("8.5 re-escrow rules", "boundary, value, U-field and naming checks")
    out1, rd1 = T.reesc(ch, t, d, d_t2)
    sc1 = T.challenge(t, d, tx_t2, d_t2, a_t2, [out1], T.CAR_B)
    ch.mine([sc1])
    car = e0_standin(T.CAR_B)
    sp = T.CARS.next(T.CAR_B)
    fake = Tx([TxIn(*sp)], [TxOut(T.CAR_AMT - 500, rd1.spk())])
    T.sign_e0(fake, 0, T.CAR_B, [(T.CAR_AMT, car)])
    r.attempt("a carrier-only transaction creating a copy of a 0x13 output", fake, single=True)
    ch.mine_to(rd1.settle_h - 2)
    resc_late = T.challenge(sc1, rd1, resc, None, a_resc, [TxOut(60_000, T.DEST_A), TxOut(39_000, T.SPK)], T.CAR_A)
    assert r.attempt("rescue challenge in the last block before the settlement height", resc_late)
    ch.mine()
    r.attempt("the same rescue challenge at the settlement height", resc_late, single=True)
    st = Tx([TxIn(sc1.txid, 0, witness=[T.escrow_ev(T.EV_SETTLE, T.varbytes(rd1.ser()))])],
            [TxOut(rd1.amount, rd1.dest_spk)])
    assert r.attempt("settlement of the re-escrow at its settlement height", st)
    S.append(r.out)

    ch = T.chain()
    r = Rec("8.5 committed escrow must hold U's whole amount, for the same U", ch)
    ch.mine_to(T.P.T - 1)
    short, d_s = T.escrowing_short(ch.h + 1, 90_000)                    # escrow output 90,000
    a_s = ch.anchor([T.leaf(short)])[0]
    ch.mine_to(ch.h + T.P.k + 1)
    t, d = T.e5_theft(ch)
    ch.mine([t])
    r.attempt("E3 challenge whose committed escrow output holds 90,000 of U's 100,000",
              T.challenge(t, d, short, d_s, a_s, [T.reesc(ch, t, d, d_s)[0]], T.CAR_A), single=True)
    S.append(r.out)

    # ---------------------------------------------------------------- forged prevouts (must reproduce)
    ch = T.chain()
    r = Rec("forged_carrier_prevouts", ch, "revision 7 attack; revision 8 rejects every forged variant")
    ch.mine_to(10)
    pr, pa = T.pq_rescue(ch)
    pt, pd = T.stolen_after(ch)
    car = e0_standin(T.CAR_A)
    honest = T.present(pt, pd, pr, [(T.CAR_AMT, car)], pa, (2,), [TxOut(60_000, T.PQ_DEST), TxOut(39_000, T.SPK)])
    r.attempt("forged amount and script (revision 7: valid, fee 51300)",
              T.present(pt, pd, pr, [(10 ** 8, T.PQ_DEST)], pa, (0,), [TxOut(39_000, T.SPK), TxOut(T.CAR_AMT - 300, car)]),
              single=True)
    r.attempt("forged amount only", T.present(pt, pd, pr, [(T.CAR_AMT + 1, car)], pa, (2,),
                                               [TxOut(60_000, T.PQ_DEST), TxOut(39_000, T.SPK)]), single=True)
    r.attempt("forged script only (several rules break)",
              T.present(pt, pd, pr, [(T.CAR_AMT, T.PQ_DEST)], pa, (0,), [TxOut(39_000, T.SPK), TxOut(T.CAR_AMT - 300, car)]))
    assert r.attempt("honest challenge (fee 1000)", honest)
    S.append(r.out)
    forged_steps = r.steps

    # ---------------------------------------------------------------- destination collision (must reproduce)
    ch = T.chain()
    r = Rec("destination_collision", ch, "5,000 to the carrier's own script plus 5,000 real change; change list (2)")
    ch.mine_to(10)
    c = T.CARS.next(T.CAR_A)
    col = Tx([TxIn(*T.U), TxIn(*c)], [TxOut(5_000, car), TxOut(94_000, T.SPK), TxOut(5_000, car)])
    T.sign_all(col, [(T.AMT, T.SPK), (T.CAR_AMT, car)], {0: T.ALICE}, T.CAR_A)
    ca = ch.anchor([T.leaf(col, (2,))])[0]
    ct, cd = T.stolen_after(ch)
    r.attempt("presenter relabels the 5,000 destination as change",
              T.present(ct, cd, col, [(T.CAR_AMT, car)], ca, (0, 2), [TxOut(94_000, T.SPK)]), single=True)
    r.attempt("challenge omits the 5,000 destination",
              T.present(ct, cd, col, [(T.CAR_AMT, car)], ca, (2,), [TxOut(94_000, T.SPK)]), single=True)
    assert r.attempt("honest challenge reproduces the 5,000 destination",
                     T.present(ct, cd, col, [(T.CAR_AMT, car)], ca, (2,), [TxOut(5_000, car), TxOut(94_000, T.SPK)]))
    S.append(r.out)
    collision_steps = r.steps

    # ---------------------------------------------------------------- Taproot U
    ch = T.chain(coins=((T.U, T.AMT, T.TR_SPK),))
    r = Rec("taproot_u_forged_prevout", ch)
    ch.mine_to(10)
    c = T.CARS.next(T.CAR_A)
    tr = Tx([TxIn(*T.U), TxIn(*c)], [TxOut(60_000, T.PQ_DEST), TxOut(39_000, T.TR_SPK), TxOut(T.CAR_AMT - 300, car)])
    coins = [(T.AMT, T.TR_SPK), (T.CAR_AMT, car)]
    T.sign_p2tr(tr, 0, T.TR_TWEAKED, coins, 0)
    T.sign_e0(tr, 1, T.CAR_A, coins)
    ta = ch.anchor([T.leaf(tr, (2,))])[0]
    ch.mine_to(T.P.T - 1)
    tt, td = T.e5_theft(ch, u_spk=T.TR_SPK, u_key=T.TR_TWEAKED)
    ch.mine([tt])
    r.attempt("forged prevout: U's BIP341 signature and the leaf both fail",
              T.present(tt, td, tr, [(10 ** 8, T.PQ_DEST)], ta, (0,), [TxOut(39_000, T.TR_SPK), TxOut(T.CAR_AMT - 300, car)]))
    assert r.attempt("honest challenge", T.present(tt, td, tr, [(T.CAR_AMT, car)], ta, (2,),
                                                   [TxOut(60_000, T.PQ_DEST), TxOut(39_000, T.TR_SPK)]))
    S.append(r.out)

    # ---------------------------------------------------------------- output matching
    ch, x, y = T.two_identical_rescues()
    r = Rec("byte_identical_outputs_from_two_escrows", ch)
    r.out["funding"] = [{"txid": op[0][::-1].hex(), "vout": op[1], "amount": amt, "spk": spk.hex()}
                        for op, amt, spk in ch.funding]
    # the scenario was built before recording started: re-record its blocks from the chain itself
    r.steps[:0] = [{"block": block_json(b), "height": h} if (b.txs or b.commit_txs or b.canary) else {"empty_blocks": 1}
                   for h, b in enumerate(ch.blocks)]
    ws = [T.escrow_ev(T.EV_CHALLENGE, T.challenge_payload(e, rr, None, [(T.CAR_AMT, car)], a, T.dchange(rr)))
          for rr, a, _, e in (x, y)]
    ins = [TxIn(x[2].txid, 0, witness=[ws[0]]), TxIn(y[2].txid, 0, witness=[ws[1]])]
    o60, o39 = TxOut(60_000, T.DEST_A), TxOut(39_000, T.SPK)
    assert r.attempt("two copies of each required output", Tx(ins, [o60, o39, o60, o39]))
    assert r.attempt("the same outputs in another order", Tx(ins, [o39, o39, o60, o60]))
    r.attempt("one copy of each: one output cannot serve two escrows", Tx(ins, [o60, o39]), single=True)
    r.attempt("an extra copy with no input to fund it", Tx(ins, [o60, o39, o60, o39, o60]), single=True)
    S.append(r.out)

    # ---------------------------------------------------------------- change-list rules
    for name, change, outs, single in [
            ("anchored change list with a duplicate index", (2, 2), [(60_000, T.PQ_DEST), (39_000, T.SPK)], True),
            ("anchored change list out of order", (2, 1), [(60_000, T.PQ_DEST)], False),
            ("anchored change list out of range", (3,), [(60_000, T.PQ_DEST), (39_000, T.SPK), (T.CAR_AMT - 300, None)], False),
            ("anchored change list naming a non-carrier output", (1,), [(60_000, T.PQ_DEST), (T.CAR_AMT - 300, None)], False),
            ("empty change list: carrier change is U-funded and the total exceeds U", (),
             [(60_000, T.PQ_DEST), (39_000, T.SPK), (T.CAR_AMT - 300, None)], True)]:
        ch = T.chain()
        r = Rec("change_list: " + name, ch)
        ch.mine_to(10)
        cr, ca2 = T.pq_rescue(ch, change=change)
        ct2, cd2 = T.stolen_after(ch)
        r.attempt(name, T.present(ct2, cd2, cr, [(T.CAR_AMT, car)], ca2, change,
                                  [TxOut(v, s if s is not None else car) for v, s in outs]), single=single)
        S.append(r.out)
    ch = T.chain()
    r = Rec("change_list: empty list, honest", ch, "every output, including the one to the carrier's script, is U-funded")
    ch.mine_to(10)
    c = T.CARS.next(T.CAR_A)
    er = Tx([TxIn(*T.U), TxIn(*c)], [TxOut(50_000, T.PQ_DEST), TxOut(39_000, T.SPK), TxOut(9_700, car)])
    T.sign_all(er, [(T.AMT, T.SPK), (T.CAR_AMT, car)], {0: T.ALICE}, T.CAR_A)
    ea = ch.anchor([T.leaf(er, ())])[0]
    et, ed = T.stolen_after(ch)
    r.attempt("carrier change omitted", T.present(et, ed, er, [(T.CAR_AMT, car)], ea, (),
                                                  [TxOut(50_000, T.PQ_DEST), TxOut(39_000, T.SPK)]), single=True)
    assert r.attempt("all three outputs reproduced (fee 1300)", T.present(
        et, ed, er, [(T.CAR_AMT, car)], ea, (), [TxOut(50_000, T.PQ_DEST), TxOut(39_000, T.SPK), TxOut(9_700, car)]))
    S.append(r.out)
    ch = T.chain()
    r = Rec("change_list: direct rescue must present the anchored list", ch)
    ch.mine_to(10)
    dr, da = T.pq_rescue(ch)
    ch.mine_to(T.P.T - 1)
    r.attempt("direct E1 spend with an empty list (anchored list is (2))",
              T.with_bundle(dr, [(0, EV_RESCUE, e1_payload(da, ()))]), single=True)
    assert r.attempt("direct E1 spend with the anchored list", T.with_bundle(dr, [(0, EV_RESCUE, e1_payload(da, (2,)))]))
    S.append(r.out)
    ch = T.chain()
    r = Rec("anchor_outer_position_bits", ch, "revision 8.3: the outer path must consume every position bit")
    ch.mine_to(10)
    orr, oa = T.pq_rescue(ch)
    ch.mine_to(T.P.T - 1)
    r.attempt("outer position with a bit set beyond the path",
              T.with_bundle(orr, [(0, EV_RESCUE, e1_payload(replace(oa, position=oa.position | (1 << len(oa.branch))), (2,)))]),
              single=True)
    assert r.attempt("the same rescue with the exact position", T.with_bundle(orr, [(0, EV_RESCUE, e1_payload(oa, (2,)))]))
    S.append(r.out)

    # ---------------------------------------------------------------- revision 8.4
    notes = {"pre_trigger_spend_of_u": "a spend of U before the trigger, no bundle",
             "challenge_zero_value": "an honest E1 challenge plus a 0-value escrow-form output",
             "challenge_sponsor_funded": "the same challenge with a carrier sponsor funding a 5,000 escrow-form output",
             "post_trigger_carriers_only": "a post-trigger transaction spending only a carrier"}
    for name in T.UNNAMED_CASES:
        box = []
        ch_, honest, bad = T._unnamed_case(name, wrap=lambda c: box.append(
            Rec("unnamed_escrow_output: " + name, c, "revision 8.4: an escrow-form output must be "
                "named by an E3/E5 entry of the same transaction, in every transaction")))
        r = box[0]
        assert r.attempt(notes[name] + ", honest", honest)
        r.attempt(notes[name] + ", with an unnamed escrow-form output", bad, single=True)
        S.append(r.out)
    ch = T.chain(p=Params(T=None, W=20, k=20, d=2**32 - 4))
    r = Rec("trigger_beyond_32_bits", ch, "revision 8.4: canary height + d above 2^32-1 is no trigger")
    ch.mine_to(3)
    ch.mine([], canary=True)
    t5, _ = T.e5_theft(ch)
    r.attempt("E5 bundle: canary at 4 + d = 2^32 is no trigger", t5, single=True)
    plain = Tx([TxIn(*T.U), TxIn(*T.CARS.next(T.CAR_B))],
               [TxOut(T.AMT - 1_000, T.DEST_B), TxOut(T.CAR_AMT - 500, e0_standin(T.CAR_B))])
    T.sign_all(plain, [(T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_B))], {0: T.ALICE}, T.CAR_B)
    assert r.attempt("the same coin spent without a bundle (fee 1500)", plain)
    S.append(r.out)
    ch = T.chain()
    r = Rec("malformed_embedded_commitment_tx", ch, "revision 8.4: a malformed embedded transaction maps to ENC.*")
    ch.mine_to(10)
    er_, ea_ = T.pq_rescue(ch)
    ch.mine_to(T.P.T - 1)
    for lbl, m in (("commitment tx truncated by one byte", lambda b: b[:-1]),
                   ("commitment tx with a trailing byte", lambda b: b + b"\x00"),
                   ("commitment tx with a non-canonical input count", lambda b: b[:4] + b"\xfd\x01\x00" + b[5:])):
        r.attempt(lbl, T.with_bundle(er_, [(0, EV_RESCUE, e1_payload(replace(ea_, commit_tx=m(ea_.commit_tx)), (2,)))]),
                  single=True)
    assert r.attempt("the well-formed commitment tx", T.with_bundle(er_, [(0, EV_RESCUE, e1_payload(ea_, (2,)))]))
    S.append(r.out)

    # ---------------------------------------------------------------- carrier selection
    ch = T.chain()
    r = Rec("carrier_selection", ch)
    ch.mine_to(T.P.T)
    tx, _ = T.escrowing(T.U, CLASS_E5, T.DEST_B)
    c2 = T.CARS.next(T.CAR_B)
    tx.vin.append(TxIn(*c2))
    tx.vout[1] = TxOut(2 * T.CAR_AMT - 500, e0_standin(T.CAR_B))
    T.sign_all(tx, [(T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_B)), (T.CAR_AMT, e0_standin(T.CAR_B))], {0: T.ALICE}, T.CAR_B)
    good = T.with_bundle(tx, [(0, EV_NONE, e5_payload(0, T.DEST_B))])
    badsig = good.copy()
    sig = bytearray(badsig.vin[1].witness[0])
    sig[5] ^= 1
    badsig.vin[1].witness = [bytes(sig)] + badsig.vin[1].witness[1:]
    r.attempt("lowest-index carrier's signature invalid: no fallback", badsig, single=True)
    moved = tx.copy()
    moved.vin[2].witness = [moved.vin[2].witness[0], bundle([(0, EV_NONE, e5_payload(0, T.DEST_B))])] + moved.vin[2].witness[2:]
    r.attempt("bundle moved to the second carrier", moved)
    assert r.attempt("bundle on the lowest-index carrier", good)
    S.append(r.out)

    # ---------------------------------------------------------------- malformed challenge encodings
    ch = T.chain()
    r = Rec("malformed_challenge_encodings", ch)
    ch.mine_to(10)
    mr, ma = T.pq_rescue(ch)
    mt, md = T.stolen_after(ch)
    one = u64(T.CAR_AMT) + varbytes(car)
    outs = [TxOut(60_000, T.PQ_DEST), TxOut(39_000, T.SPK)]
    for name, po, tail, single in [("non-canonical count in the prevout list", b"\xfd\x01\x00" + one, b"", True),
                                   ("missing prevout", b"\x00", b"", True),
                                   ("extra prevout", b"\x02" + one + one, b"", True),
                                   ("trailing byte after the anchor proof", b"\x01" + one, b"\x00", True)]:
        item = T.raw_challenge_item(md, mr, po, b"\x01\x02", ma) + tail
        r.attempt(name, Tx([TxIn(mt.txid, 0, witness=[item])], outs), single=single)
    assert r.attempt("well-formed", Tx([TxIn(mt.txid, 0, witness=[T.raw_challenge_item(md, mr, b"\x01" + one, b"\x01\x02", ma)])], outs))
    S.append(r.out)

    # ---------------------------------------------------------------- reorgs
    ch = T.chain()
    r = Rec("reorg: commitment anchor removed", ch)
    ch.mine_to(T.P.T - 1)
    tx, d, a = T.commit_e3(ch)
    T.deep(ch, a)
    n = len(ch.blocks)
    ch.reorg(n - a.height, [Block() if i == a.height else ch.blocks[i] for i in range(a.height, n)])
    r.attempt("E3 spend whose anchor block was replaced", T.e3_spend(tx, d, a), single=True)
    S.append(r.out)

    ch = T.chain()
    r = Rec("reorg: anchor moved above its declared bound", ch)
    ch.mine_to(T.P.T - 1)
    tx, d, a = T.commit_e3(ch)
    ch.reorg(1, [Block(), ch.blocks[a.height]])
    moved_a = replace(a, height=a.height + 1)
    T.deep(ch, moved_a)
    r.attempt("E3 spend with the anchor one block above the bound", T.e3_spend(tx, d, moved_a), single=True)
    S.append(r.out)

    ch = T.chain(coins=((T.U, T.AMT, T.SPK), (T.U2, T.AMT, T.SPK)), p=Params(T=None, W=20, k=20, d=1))
    r = Rec("canary_block_before_trigger", ch, "revision 8.6 §7: with a canary-derived trigger d >= 1, "
            "so the canary block is before T and an ordinary spend in it is valid; T = 105 + 1")
    ch.mine_to(104)
    ch.mine([T.ordinary_spend_u2()], canary=True)
    r.attempt("U spent with no bundle in the block after the canary", T.ordinary_spend(), single=True)
    t5, _ = T.e5_theft(ch)
    assert r.attempt("E5 bundle in the block after the canary", t5)
    S.append(r.out)

    ch = T.chain(p=Params(T=None, W=20, k=20, d=1))
    r = Rec("reorg: canary moves the trigger", ch)
    ch.mine_to(109)
    t5, _ = T.e5_theft(ch)
    r.attempt("E5 bundle with no canary on the chain", t5)
    ch.reorg(10, [Block() for _ in range(5)] + [Block(canary=True)] + [Block() for _ in range(4)])
    assert r.attempt("the same spend after a reorg adds a canary at height 105", t5)
    S.append(r.out)

    ch, tx_a2, d_a2, a_a2, sb2, d_b2 = T.e3_race()
    r = Rec("reorg: escrow output reorged out", ch)
    r.out["funding"] = [{"txid": op[0][::-1].hex(), "vout": op[1], "amount": amt, "spk": spk.hex()}
                        for op, amt, spk in ch.funding]
    r.steps[:0] = [{"block": block_json(b), "height": h} if (b.txs or b.commit_txs or b.canary) else {"empty_blocks": 1}
                   for h, b in enumerate(ch.blocks)]
    ch.reorg(1, [Block()])
    r.attempt("challenge of an E that no longer exists",
              T.challenge(sb2, d_b2, tx_a2, d_a2, a_a2, [TxOut(T.AMT, T.DEST_A)], T.CAR_A), single=True)
    S.append(r.out)

    ch = T.chain()
    r = Rec("reorg: which commitment has the stronger bound", ch)
    ch.mine_to(T.P.T - 1)
    tx_b3, d_b3, a_b3 = T.commit_e3(ch, dest=T.DEST_B, car_key=T.CAR_B)
    tx_a3, d_a3, a_a3 = T.commit_e3(ch, dest=T.DEST_A, car_key=T.CAR_A)
    ch.reorg(2, [Block(), ch.blocks[a_a3.height], ch.blocks[a_b3.height]])
    a_b4 = replace(a_b3, height=a_b3.height + 2)
    T.deep(ch, a_b4)
    r.attempt("Bob's E3 spend, his commitment now above his bound", T.e3_spend(tx_b3, d_b3, a_b4), single=True)
    assert r.attempt("Alice's E3 spend, her commitment at her bound", T.e3_spend(tx_a3, d_a3, a_a3))
    S.append(r.out)

    ch = T.chain()
    r = Rec("8.5.1: an escrow destination with escrow form", ch,
            "revision 8.5.1: D_s may not have escrow form, or the settlement would create an output §4 forbids")
    ch.mine_to(T.P.T - 1)
    t_esc, _ = T.e5_theft(ch, dest=T.ESC_DEST)
    r.attempt("E5 spend whose D_s is OP_3 PUSH32", t_esc, single=True)
    tx_a5, d_a5, a_a5 = T.commit_e3(ch, dest=T.ESC_DEST, car_key=T.CAR_A)
    tx_b5, d_b5, a_b5 = T.commit_e3(ch, dest=T.DEST_B, car_key=T.CAR_B)
    T.deep(ch, a_b5)
    r.attempt("E3 spend whose D_s is OP_3 PUSH32", T.e3_spend(tx_a5, d_a5, a_a5), single=True)
    sb5 = T.e3_spend(tx_b5, d_b5, a_b5)
    assert r.attempt("Bob's E3 spend to an ordinary destination", sb5)
    ch.mine([sb5])
    out5, _ = T.reesc(ch, sb5, d_b5, d_a5)
    r.attempt("E3 challenge whose committed D_s is OP_3 PUSH32",
              T.challenge(sb5, d_b5, tx_a5, d_a5, a_a5, [out5], T.CAR_A), single=True)
    S.append(r.out)

    ch = T.chain()
    r = Rec("8.5.2: whole-transaction evidence reaches no further than the owner signed", ch,
            "revision 8.5.2: a committed transaction's carriers must verify against their declared prevouts, and "
            "U must be signed SIGHASH_ALL in E1, E3 and challenge evidence (Faycal, Delving 3637/27)")
    ch.mine_to(10)
    r6, a6 = T.pq_rescue(ch)
    other6 = [(99_000, T.PQ_DEST)]
    a6h = ch.anchor([commit_leaf(r6, [(T.AMT, T.SPK)] + other6, (0,))])[0]
    t6, d6 = T.stolen_after(ch)
    r.attempt("a holder's second leaf relabels the owner's destination as carrier change",
              T.present(t6, d6, r6, other6, a6h, (0,), [TxOut(39_000, T.SPK), TxOut(T.CAR_AMT - 300, e0_standin(T.CAR_A))]),
              single=True)
    assert r.attempt("the owner's own leaf", T.present(t6, d6, r6, [(T.CAR_AMT, e0_standin(T.CAR_A))], a6, (2,),
                                                       [TxOut(60_000, T.PQ_DEST), TxOut(39_000, T.SPK)]))
    S.append(r.out)

    ch = T.chain(coins=T.TR_COIN)
    r = Rec("8.5.2: a Taproot U in whole-transaction evidence must be signed SIGHASH_ALL", ch,
            "revision 8.5.2: NONE, SINGLE and ANYONECANPAY leave parts of the transaction unsigned")
    ch.mine_to(10)
    tx81, a81 = T.tr_rescue(ch, 0x81)
    tx00, a00 = T.tr_rescue(ch, 0x00)
    own = Tx([TxIn(*T.U)], [TxOut(99_000, T.DEST_A)])
    sign_p2tr(own, 0, T.TR_TWEAKED, [(T.AMT, T.TR_SPK)], 0x02)
    forged = Tx([TxIn(*T.U, witness=list(own.vin[0].witness))], [TxOut(T.AMT, T.ATTACKER)])
    af = ch.anchor([commit_leaf(forged, [(T.AMT, T.TR_SPK)], ())])[0]
    ch.mine_to(T.P.T - 1)
    r.attempt("an E1 rescue whose U is signed ALL|ANYONECANPAY",
              T.with_bundle(tx81, [(0, EV_RESCUE, e1_payload(a81, T.dchange(tx81)))]), single=True)
    tn, dn = T.e5_theft(ch, u_spk=T.TR_SPK, u_key=T.TR_TWEAKED)
    assert r.attempt("a thief's E5 spend of the Taproot U", tn)
    ch.mine([tn])
    r.attempt("a challenge from a holder of the owner's SIGHASH_NONE signature, paying itself",
              T.present(tn, dn, forged, [], af, (), [TxOut(T.AMT, T.ATTACKER)]), single=True)
    S.append(r.out)

    # ---------------------------------------------------------------- E3 thresholds (minimal-core test gaps)
    ch = T.chain()
    r = Rec("E3 threshold: owner's spend at exactly k deep", ch,
            "a <= h - k: rejected one block short, accepted at h = a + k")
    ch.mine_to(T.P.T - 1)
    tx, d, a = T.commit_e3(ch)
    ch.mine_to(a.height + T.P.k - 2)
    r.attempt("E3 spend one block short of k deep", T.e3_spend(tx, d, a), single=True)
    ch.mine()
    assert r.attempt("E3 spend exactly k deep", T.e3_spend(tx, d, a))
    S.append(r.out)

    for offset, label in ((-1, "one block inside the window"), (0, "exactly at bound = e - k"),
                          (1, "one block beyond")):
        ch = T.chain()
        r = Rec(f"E3 threshold: challenge of an E5 escrow {label}", ch,
                "bound <= e - k against a class 0x05 escrow")
        ch.mine_to(T.P.T - 1)
        tx_a, d_a, a_a = T.commit_e3(ch)
        ch.mine_to(d_a.commit_h + T.P.k + offset - 1)
        t, d = T.e5_theft(ch); ch.mine([t])
        c = T.challenge(t, d, tx_a, d_a, a_a, [T.reesc(ch, t, d, d_a)[0]], T.CAR_A)
        ok = r.attempt("owner E3 challenge of the thief's E5 escrow", c, single=offset < 0)
        assert ok == (offset >= 0)
        S.append(r.out)

    ch = T.chain(p=replace(T.P, T=2))
    r = Rec("E3 threshold: heights below k do not wrap", ch, "T = 2 < k: h - k and e - k are negative")
    ch.mine_to(1)
    tx_a, d_a, a_a = T.commit_e3(ch)
    r.attempt("E3 spend with h - k < 0", T.e3_spend(tx_a, d_a, a_a), single=True)
    t, d = T.e5_theft(ch); ch.mine([t])
    r.attempt("E3 challenge of an E5 escrow with e - k < 0",
              T.challenge(t, d, tx_a, d_a, a_a, [T.reesc(ch, t, d, d_a)[0]], T.CAR_A), single=True)
    S.append(r.out)

    ch = T.chain()
    r = Rec("reorg: anchor moved one block later, below k depth at the spend height", ch,
            "the stale spend names the old anchor block; a rebuilt proof is one block short of k")
    ch.mine_to(T.P.T - 1)
    tx, d, a = T.commit_e3(ch, margin=5)
    T.deep(ch, a)
    assert r.attempt("E3 spend exactly k deep on the first chain", T.e3_spend(tx, d, a))
    old = ch.blocks[a.height:]
    ch.reorg(len(old), [Block(), old[0]] + old[1:-1])
    a2 = replace(a, height=a.height + 1)
    r.attempt("the same spend, whose proof names the old anchor block", T.e3_spend(tx, d, a), single=True)
    r.attempt("spend with a proof for the moved anchor, one block short of k", T.e3_spend(tx, d, a2), single=True)
    ch.mine()
    assert r.attempt("spend with a proof for the moved anchor, k deep", T.e3_spend(tx, d, a2))
    S.append(r.out)

    ch = T.chain()
    r = Rec("reorg: E5 escrow moved within k of the owner's bound", ch,
            "challengeable at e = bound + k; unchallengeable after a reorg puts e at bound + k - 1")
    ch.mine_to(T.P.T - 1)
    tx_a, d_a, a_a = T.commit_e3(ch)
    b0 = d_a.commit_h
    ch.mine_to(b0 + T.P.k - 1)
    t, d = T.e5_theft(ch); ch.mine([t])
    assert r.attempt("owner E3 challenge at e = bound + k",
                     T.challenge(t, d, tx_a, d_a, a_a, [T.reesc(ch, t, d, d_a)[0]], T.CAR_A))
    theft_block = ch.blocks[b0 + T.P.k]
    ch.reorg(T.P.k, [Block() for _ in range(T.P.k - 2)] + [theft_block, Block()])
    r.attempt("owner E3 challenge at e = bound + k - 1",
              T.challenge(t, d, tx_a, d_a, a_a, [T.reesc(ch, t, d, d_a)[0]], T.CAR_A), single=True)
    ch.mine_to(T.settle_height(ch, t, d) - 1)
    assert r.attempt("the thief's escrow settles at its settlement height", T.settle(t, d))
    S.append(r.out)

    ch = T.chain()
    r = Rec("reorg: only the latest re-escrow reorged out", ch,
            "the previous re-escrow returns; the owner's lower bound challenges again and settles at the inherited s")
    ch.mine_to(T.P.T - 1)
    tx_a, d_a, a_a = T.commit_e3(ch, dest=T.DEST_A, car_key=T.CAR_A)
    tx_b1, d_b1, a_b1 = T.commit_e3(ch, dest=T.DEST_B, car_key=T.CAR_B)
    tx_b2, d_b2, a_b2 = T.commit_e3(ch, dest=T.DEST_B, car_key=T.CAR_B)
    T.deep(ch, a_b2)
    sb = T.e3_spend(tx_b2, d_b2, a_b2); ch.mine([sb])
    out1, rd1 = T.reesc(ch, sb, d_b2, d_b1)
    c1 = T.challenge(sb, d_b2, tx_b1, d_b1, a_b1, [out1], T.CAR_B); ch.mine([c1])
    out2, rd2 = T.reesc(ch, c1, rd1, d_a)
    c2 = T.challenge(c1, rd1, tx_a, d_a, a_a, [out2], T.CAR_A); ch.mine([c2])
    ch.reorg(1, [Block()])
    assert r.attempt("owner's challenge of the restored re-escrow", c2)
    ch.mine([c2])
    ch.mine_to(rd2.settle_h - 1)
    assert r.attempt("settlement at the inherited settlement height", T.settle(c2, rd2))
    S.append(r.out)

    ch = T.chain()
    r = Rec("successive re-escrows settle only at the inherited height", ch,
            "three re-escrows; settlement one block early is rejected, at s it is accepted")
    ch.mine_to(T.P.T - 1)
    commits = [T.commit_e3(ch, dest=T.DEST_B, car_key=T.CAR_B) for _ in range(3)]
    ch.mine_to(commits[-1][1].commit_h + T.P.k + 1)
    t, d = T.e5_theft(ch); ch.mine([t])
    s0 = T.settle_height(ch, t, d)
    prev, pd = t, d
    for tx_c, d_c, a_c in reversed(commits):
        out, rd = T.reesc(ch, prev, pd, d_c)
        c = T.challenge(prev, pd, tx_c, d_c, a_c, [out], T.CAR_B)
        ch.mine([c])
        prev, pd = c, rd
    ch.mine_to(s0 - 2)
    r.attempt("settlement one block before the inherited height", T.settle(prev, pd), single=True)
    ch.mine()
    assert r.attempt("settlement at the inherited height", T.settle(prev, pd))
    S.append(r.out)

    # ---------------------------------------------------------------- descriptor bounds in escrow evidence
    ch = T.chain()
    r = Rec("descriptor bound: E3 escrow settled with a declared bound of 0", ch,
            "the descriptor is parsed before it is matched to the escrow, so the bound is rejected first")
    ch.mine_to(T.P.T - 1)
    tx, d, a = T.commit_e3(ch)
    T.deep(ch, a)
    sp = T.e3_spend(tx, d, a); ch.mine([sp])
    ch.mine_to(T.settle_height(ch, sp, d) - 1)
    r.attempt("settlement presenting the E3 descriptor with bound 0", T.settle(sp, replace(d, commit_h=0)), single=True)
    assert r.attempt("settlement presenting the escrow's own descriptor", T.settle(sp, d))
    S.append(r.out)

    ch = T.chain()
    r = Rec("descriptor bound: E5 escrow settled with a declared bound of 1", ch,
            "an E5 descriptor declares no bound; one of 1 is rejected when parsed")
    ch.mine_to(T.P.T - 1)
    t, d = T.e5_theft(ch); ch.mine([t])
    ch.mine_to(T.settle_height(ch, t, d) - 1)
    r.attempt("settlement presenting the E5 descriptor with bound 1", T.settle(t, replace(d, commit_h=1)), single=True)
    assert r.attempt("settlement presenting the escrow's own descriptor", T.settle(t, d))
    S.append(r.out)

    # ---------------------------------------------------------------- Taproot script path and the
    # authorizing SHRINCS predicate (docs/MINIMAL_CORE.md draft 3.15, vectors 1 to 27). Signatures
    # are BIP363 SHRINCS in leaf version 0xc2 since revision 8.8 (es8.shrincs_key). Each script vector spends its own P2TR output twice: at
    # T - 1, where it must be valid (the script succeeds), and at T without evidence, where an E0
    # input is valid and an elliptic-curve input fails with EV.MISSING_BUNDLE.
    cases = [(n, sc, st, want) for n, sc, st, want in T.SCRIPT_VECTORS]
    outs = []
    for i, (n, sc, st, want) in enumerate(cases):
        spk, tk, cb = T.sh_output(sc)
        outs.append(((bytes([0x70, i]) * 16, 0), spk, cb))
    ch = T.chain(coins=tuple((op, T.AMT, spk) for op, spk, _ in outs))
    r = Rec("shrincs_predicate_script_vectors", ch,
            "draft 3.15 vectors 1, 3 to 6, 9, 11, 16 to 20 and OP_CHECKSHRINCSADD: each spend at T - 1, "
            "then at T without evidence (E0 valid, elliptic-curve EV.MISSING_BUNDLE)")
    ch.mine_to(T.P.T - 2)
    txs = [T.sh_spend(op, T.AMT, spk, sc, cb, st, [TxOut(T.AMT - 500, T.DEST_A)])
           for (op, spk, cb), (n, sc, st, want) in zip(outs, cases)]
    for tx, (n, sc, st, want) in zip(txs, cases):
        assert r.attempt(f"{n}: before T, the script succeeds", tx)
    ch.mine()
    for tx, (n, sc, st, want) in zip(txs, cases):
        ok = r.attempt(f"{n}: at T without evidence, expected {want}", tx, single=(want == "EC"))
        assert ok == (want == "E0"), n
    S.append(r.out)

    # failing scripts and the key path of a SHRINCS output
    spk, tk, cb = T.sh_output(T.L1)
    ch = T.chain(coins=((T.UT, T.AMT, spk),))
    r = Rec("shrincs_predicate_failures_and_key_path", ch, "draft 3.15 vectors 2, 7 and 10, an explicit hash type 0x00, "
            "and a control block for a leaf the output lacks")
    ch.mine_to(T.P.T - 1)

    def flip(tx, coins, script):
        b = bytearray(T.shr()(tx, coins, script)); b[5] ^= 1
        return bytes(b)
    out = [TxOut(T.AMT - 500, T.DEST_A)]
    # At T each of these breaks two rules: the leaf does not succeed, so the input is not E0 (§1), and as an
    # elliptic-curve input it has no bundle. They are therefore not single-violation attempts.
    for label, stack in (("v02 invalid SHRINCS signature", [flip]),
                         ("v10 malformed SHRINCS signature (one byte short of S)", [lambda tx, c, s: T.shr()(tx, c, s)[:-1]]),
                         ("explicit hash type 0x00", [lambda tx, c, s: T.shr()(tx, c, s) + b"\x00"])):
        assert not r.attempt(label, T.sh_spend(T.UT, T.AMT, spk, T.L1, cb, stack, out))
    assert not r.attempt("control block for a leaf the output does not commit to",
                         T.sh_spend(T.UT, T.AMT, spk, T.L16, cb, [T.shr()], out))
    kp = Tx([TxIn(*T.UT)], list(out))
    sign_p2tr(kp, 0, tk, [(T.AMT, spk)])
    assert not r.attempt("v07 key-path spend of the same output, no evidence", kp, single=True)
    assert r.attempt("v01 the same output through the SHRINCS leaf, no evidence",
                     T.sh_spend(T.UT, T.AMT, spk, T.L1, cb, [T.shr()], out))
    S.append(r.out)

    # vectors 13 to 15: an exposed weak-mode SHRINCS signature reused with other outputs
    for label, sc, owner_st, att_st, o_out, a_out in (
            ("v13 reused SIGHASH_NONE signature", T.L1, [T.shr(0x02)], [0],
             [TxOut(T.AMT - 500, T.DEST_A)], [TxOut(T.AMT - 500, T.DEST_B)]),
            ("v14 reused SIGHASH_SINGLE signature (input 0 commits output 0; output 1 added)", T.L1, [T.shr(0x03)], [0],
             [TxOut(60_000, T.DEST_A)], [TxOut(60_000, T.DEST_A), TxOut(39_500, T.DEST_B)]),
            ("v15 mixed leaf: reused SIGHASH_NONE SHRINCS signature, fresh secp256k1 signature", T.L9,
             [T.shr(0x02), T.k1sig()], [0, T.k1sig()], [TxOut(T.AMT - 500, T.DEST_A)], [TxOut(T.AMT - 500, T.DEST_B)])):
        ch, owner, attack = T.reuse_case(sc, owner_st, att_st, o_out, a_out)
        r = Rec("shrincs_" + label.split()[0] + "_signature_reuse", ch, label)
        ch.mine_to(T.P.T - 2)
        assert r.attempt(f"{label}: the attacker's transaction before T, the script succeeds", attack)
        ch.mine()
        assert not r.attempt(f"{label}: the attacker's transaction at T without evidence", attack, single=True)
        S.append(r.out)

    # vector 12: carrier signatures in a weak mode
    ch = T.chain()
    r = Rec("shrincs_v12_weak_mode_carrier", ch, "draft 3.15 vector 12: a carrier signed SIGHASH_NONE, spent directly "
            "and as the carrier of a committed transaction in a challenge")
    ch.mine_to(10)
    resc, _ = T.rescue(ch)
    coins = [(T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_A))]
    from es8 import carrier_sig
    resc.vin[1].witness[0] = carrier_sig(resc, 1, T.CAR_A, coins, 0x02)   # 8.8: CHAL.CARRIER_SIGHASH
    a_w = ch.anchor([T.leaf(resc)])[0]
    ch.mine_to(T.P.T - 1)
    tx, _ = T.escrowing(T.U, CLASS_E5, T.DEST_B)
    coins_b = [(T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_B))]
    good = T.with_bundle(tx, [(0, EV_NONE, e5_payload(0, T.DEST_B))])
    weak = tx.copy()
    weak.vin[1].witness[0] = carrier_sig(weak, 1, T.CAR_B, coins_b, 0x02)   # 8.8: CARRIER.SIGHASH
    assert not r.attempt("thief E5 spend whose carrier is signed SIGHASH_NONE",
                         T.with_bundle(weak, [(0, EV_NONE, e5_payload(0, T.DEST_B))]), single=True)
    assert r.attempt("thief E5 spend with a SIGHASH_DEFAULT carrier", good)
    ch.mine([good])
    d = T.Descriptor(T.U[0], T.U[1], T.AMT, T.SPK, CLASS_E5, T.DEST_B, 0)
    assert not r.attempt("owner rescue challenge whose committed carrier is signed SIGHASH_NONE",
                         T.challenge(good, d, resc, None, a_w, [TxOut(60_000, T.DEST_A), TxOut(39_000, T.SPK)], T.CAR_A),
                         single=True)
    S.append(r.out)

    # script-path U in direct E1 evidence
    spk, tk, cb = T.sh_output(T.L5)
    ch = T.chain(coins=((T.UT, T.AMT, spk),))
    r = Rec("shrincs_script_path_u_in_direct_e1", ch, "a non-qualifying script-path U with E1 evidence: EV.U_SCRIPT_PATH")
    ch.mine_to(10)
    c = T.CARS.next(T.CAR_A)
    coins = [(T.AMT, spk), (T.CAR_AMT, e0_standin(T.CAR_A))]
    tx = T.sh_spend(T.UT, T.AMT, spk, T.L5, cb, [T.shr()],
                    [TxOut(99_000, T.DEST_A), TxOut(T.CAR_AMT - 300, e0_standin(T.CAR_A))], [TxIn(*c)], coins[1:])
    T.sign_e0(tx, 1, T.CAR_A, coins)
    a = ch.anchor([T.leaf(tx)])[0]
    ch.mine_to(T.P.T - 1)
    assert not r.attempt("rescue with a script-path U", T.with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, T.dchange(tx)))]),
                         single=True)
    S.append(r.out)

    # race vectors 21 to 27
    def race(name, note):
        ch = T.chain(coins=T.R_COIN)
        return ch, Rec(name, ch, note)

    ch, r = race("shrincs_v21_owner_shrincs_spend_first", "the owner's SHRINCS spend is mined first and is settled under ES8")
    ch.mine_to(T.P.T)
    own = T.owner_shrincs_spend()
    assert r.attempt("owner SHRINCS script-path spend, no evidence", own)
    ch.mine([own])
    att, _ = T.attacker_e5(ch)
    assert not r.attempt("attacker key-path E5 spend of the spent U", att, single=True)
    S.append(r.out)

    ch, r = race("shrincs_v22_attacker_key_path_first", "the attacker's key-path spend is mined first; the owner's "
                 "key-path E1 rescue, anchored before T, wins")
    ch.mine_to(10)
    resc, a1 = T.owner_key_path_rescue(ch)
    ch.mine_to(T.P.T)
    att, d = T.attacker_e5(ch)
    assert r.attempt("attacker key-path E5 spend", att)
    ch.mine([att])
    assert r.attempt("owner E1 challenge", T.challenge(att, d, resc, None, a1, [TxOut(99_000, T.DEST_A)], T.CAR_A))
    S.append(r.out)

    for counterfactual in (False, True):
        name = "shrincs_v23_attacker_e3_" + ("counterfactual_escrowed_owner" if counterfactual else "owner_e0")
        ch, r = race(name, "the attacker's key-path E3 commitment, anchored after T with b_a <= e - k; "
                     + ("counterfactual: the owner's spend escrowed at e, which the adopted rule does not do"
                        if counterfactual else "the owner's SHRINCS spend at e is E0, leaving nothing to challenge"))
        ch.mine_to(T.P.T)
        tx_a, d_a, a_a = T.commit_e3(ch, u=T.UT, dest=T.DEST_B, car_key=T.CAR_B, u_spk=T.R_SPK, u_key=T.R_TK)
        ch.mine_to(d_a.commit_h + T.P.k - 1)
        if not counterfactual:
            own = T.owner_shrincs_spend()
            assert r.attempt("owner SHRINCS spend at e = b_a + k", own)
            ch.mine([own])
            assert not r.attempt("attacker's E3 spend of the spent U", T.e3_spend(tx_a, d_a, a_a), single=True)
        else:
            esc, d = T.e5_theft(ch, u=T.UT, dest=T.PQ_DEST, car_key=T.CAR_A, u_spk=T.R_SPK, u_key=T.R_TK)
            assert r.attempt("owner's spend escrowed at e = b_a + k (counterfactual)", esc)
            ch.mine([esc])
            out, rd = T.reesc(ch, esc, d, d_a)
            assert r.attempt("attacker's E3 challenge of the owner's escrow, paying the attacker's re-escrow",
                             T.challenge(esc, d, tx_a, d_a, a_a, [out], T.CAR_B))
        S.append(r.out)

    ch, r = race("shrincs_v24_reorg_to_the_attackers_spend", "the owner's SHRINCS spend is reorganised out for the "
                 "attacker's key-path spend; the owner's E1 rescue, anchored below T in the common ancestor, still wins")
    ch.mine_to(10)
    resc, a1 = T.owner_key_path_rescue(ch)
    ch.mine_to(T.P.T)
    own = T.owner_shrincs_spend()
    ch.mine([own])
    att, d = T.attacker_e5(ch)
    ch.reorg(1, [Block([att])])
    assert r.attempt("owner E1 challenge on the active chain", T.challenge(att, d, resc, None, a1, [TxOut(99_000, T.DEST_A)], T.CAR_A))
    S.append(r.out)

    ch, r = race("shrincs_v25_owner_key_path_e3_in_time", "no E1; the owner's key-path E3 commitment with T <= a <= b_o <= e - k")
    ch.mine_to(T.P.T)
    tx_o, d_o, a_o = T.commit_e3(ch, u=T.UT, dest=T.DEST_A, car_key=T.CAR_A, u_spk=T.R_SPK, u_key=T.R_TK)
    ch.mine_to(d_o.commit_h + T.P.k - 1)
    att, d = T.attacker_e5(ch)
    ch.mine([att])
    out, rd = T.reesc(ch, att, d, d_o)
    assert r.attempt("owner E3 challenge, paying the owner's re-escrow", T.challenge(att, d, tx_o, d_o, a_o, [out], T.CAR_A))
    S.append(r.out)

    ch, r = race("shrincs_v26_owner_e3_too_late", "no E1; the owner's key-path E3 commitment anchored after the escrow, b_o > e - k")
    ch.mine_to(T.P.T)
    att, d = T.attacker_e5(ch)
    ch.mine([att])
    tx_o, d_o, a_o = T.commit_e3(ch, u=T.UT, dest=T.DEST_A, car_key=T.CAR_A, u_spk=T.R_SPK, u_key=T.R_TK)
    out, rd = T.reesc(ch, att, d, d_o)
    assert not r.attempt("owner E3 challenge", T.challenge(att, d, tx_o, d_o, a_o, [out], T.CAR_A), single=True)
    S.append(r.out)

    ch, r = race("shrincs_v27_script_path_u_evidence", "no E1 and no key path; the owner's E3 commitment spends U through "
                 "the SHRINCS leaf, with T <= a <= b_o <= e - k: EV.U_SCRIPT_PATH only, and the attacker's escrow settles")
    ch.mine_to(T.P.T)
    tx_o, d_o, a_o = T.owner_script_path_e3(ch, ch.h + 1)
    ch.mine_to(d_o.commit_h + T.P.k - 1)
    att, d = T.attacker_e5(ch)
    ch.mine([att])
    out, rd = T.reesc(ch, att, d, d_o)
    assert not r.attempt("owner E3 challenge with script-path U evidence", T.challenge(att, d, tx_o, d_o, a_o, [out], T.CAR_A),
                         single=True)
    ch.mine_to(T.settle_height(ch, att, d) - 1)
    assert r.attempt("settlement of the attacker's escrow", T.settle(att, d))
    S.append(r.out)

    return S, walk, walk85, forged_steps, collision_steps


def reason_scenarios():
    """Reason coverage (1 January 2027): one scenario per §17 reason that no earlier vector named,
    each ending in a single-violation attempt built to break only that rule. The generator checks
    that the prototype names the intended reason, so a change of reason fails generation."""
    from es8 import (CLASS_E3, CLASS_R, EV_CHALLENGE, EV_SETTLE, AnchorProof, Descriptor, challenge_payload,
                     e3_payload, escrow_ev, parse_tx, sign_e0)
    S = []

    def case(name, note, reason, label, coins=None, p=None):
        def wrap(build):
            ch = T.chain(**({"coins": coins} if coins else {}), **({"p": p} if p else {}))
            r = Rec("reason_" + name, ch, note)
            tx = build(ch)
            assert not r.attempt(label, tx, single=True), name
            got = r.steps[-1]["reason"]
            assert got == reason, (name, got)
            S.append(r.out)
            return build
        return wrap

    @case("tx_duplicate_input", "a transaction spending one carrier coin twice, before the trigger",
          "TX.DUPLICATE_INPUT", "carrier coin spent twice in one transaction")
    def _(ch):
        ch.mine_to(10)
        c = T.CARS.next(T.CAR_A)
        tx = Tx([TxIn(*c), TxIn(*c)], [TxOut(T.CAR_AMT - 500, T.DEST_A)])
        coins = [(T.CAR_AMT, e0_standin(T.CAR_A))] * 2
        sign_e0(tx, 0, T.CAR_A, coins)
        sign_e0(tx, 1, T.CAR_A, coins)
        return tx

    def rescue_after_t(ch, mutate_anchor):
        ch.mine_to(10)
        tx, a = T.rescue(ch)
        ch.mine_to(T.P.T - 1)
        return T.with_bundle(tx, [(0, EV_RESCUE, e1_payload(mutate_anchor(a), T.dchange(tx)))])

    @case("anchor_witness", "an E1 rescue whose anchor proof gives the commitment transaction with a witness; "
          "its txid is unchanged", "ANCHOR.WITNESS", "rescue whose commitment transaction carries a witness")
    def _(ch):
        def w(a):
            ctx = parse_tx(a.commit_tx)
            ctx.vin[0].witness = [b"\x01"]
            return replace(a, commit_tx=ctx.ser(witness=True))
        return rescue_after_t(ch, w)

    @case("class_e3_before_t", "an E3 commitment anchored below T, spent directly after T as E3",
          "CLASS.E3_BEFORE_T", "direct E3 spend whose commitment is anchored before the trigger")
    def _(ch):
        ch.mine_to(T.P.T - 10)
        tx, d, a = T.commit_e3(ch, bound=T.P.T + 5)          # anchored at T - 9, bound T + 5
        ch.mine_to(T.P.T + 5 + T.P.k)
        return T.e3_spend(tx, d, a)

    def funded_escrow(d):
        return ((T.U, T.AMT, T.SPK), ((b"\x0e" * 32, 0), T.AMT, d.spk()))

    d_cls = Descriptor(T.U[0], T.U[1], T.AMT, T.SPK, 0x07, T.DEST_B, 0)

    @case("desc_class", "an escrow-form coin existing before activation whose program is the hash of a "
          "descriptor with the unknown class 0x07, settled with that descriptor",
          "DESC.CLASS", "settlement with a class 0x07 descriptor", coins=funded_escrow(d_cls))
    def _(ch):
        ch.mine_to(T.P.T + T.P.W)
        return Tx([TxIn(b"\x0e" * 32, 0, witness=[escrow_ev(EV_SETTLE, varbytes(d_cls.ser()))])],
                  [TxOut(T.AMT, T.DEST_B)])

    d_r0 = Descriptor(T.U[0], T.U[1], T.AMT, T.SPK, CLASS_R, T.DEST_B, 0, 150)

    @case("desc_e13_bound", "an escrow-form coin existing before activation whose program is the hash of a "
          "0x13 descriptor with bound 0, settled with that descriptor",
          "DESC.E13_BOUND", "settlement with a 0x13 descriptor that declares no bound", coins=funded_escrow(d_r0))
    def _(ch):
        ch.mine_to(150)
        return Tx([TxIn(b"\x0e" * 32, 0, witness=[escrow_ev(EV_SETTLE, varbytes(d_r0.ser()))])],
                  [TxOut(T.AMT, T.DEST_B)])

    def settled(ch):
        ch.mine_to(T.P.T - 1)
        t, d = T.e5_theft(ch)
        ch.mine([t])
        ch.mine_to(ch.h + T.P.W - 1)
        return t, d

    @case("escrow_witness", "a settlement at its settlement height whose escrow witness has a second item",
          "ESCROW.WITNESS", "settlement with two witness items")
    def _(ch):
        t, d = settled(ch)
        st = T.settle(t, d)
        st.vin[0].witness.append(b"\x00")
        return st

    @case("ev_escrow_version", "a settlement at its settlement height whose evidence version byte is 0x02",
          "EV.ESCROW_VERSION", "settlement evidence with an unknown version")
    def _(ch):
        t, d = settled(ch)
        st = T.settle(t, d)
        w = bytearray(st.vin[0].witness[0]); w[4] = 0x02
        st.vin[0].witness = [bytes(w)]
        return st

    @case("escrow_descriptor", "a settlement at its settlement height with a descriptor whose amount is one "
          "satoshi less", "ESCROW.DESCRIPTOR", "settlement with a descriptor amount that differs from E's")
    def _(ch):
        t, d = settled(ch)
        return T.settle(t, replace(d, amount=T.AMT - 1))

    @case("alloc_escrow_output_mismatch", "an E5 spend whose escrow output holds 500 less than U",
          "ALLOC.ESCROW_OUTPUT_MISMATCH", "E5 spend whose escrow output value differs from U's amount")
    def _(ch):
        ch.mine_to(T.P.T - 1)
        d = Descriptor(T.U[0], 0, T.AMT, T.SPK, T.CLASS_E5, T.DEST_B, 0)
        c = T.CARS.next(T.CAR_B)
        tx = Tx([TxIn(*T.U), TxIn(*c)], [TxOut(T.AMT - 500, d.spk()), TxOut(T.CAR_AMT, e0_standin(T.CAR_B))])
        T.sign_all(tx, [(T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_B))], {0: T.ALICE}, T.CAR_B)
        return T.with_bundle(tx, [(0, EV_NONE, e5_payload(0, T.DEST_B))])

    @case("alloc_reescrow_height_range", "W = 2^32, so an E5 escrow's settlement height does not fit in 32 bits; "
          "an E3 challenge cannot form its 0x13 re-escrow", "ALLOC.REESCROW_HEIGHT_RANGE",
          "E3 challenge of an escrow whose settlement height exceeds 32 bits", p=replace(T.P, W=2 ** 32))
    def _(ch):
        ch.mine_to(T.P.T - 1)
        tx_b, d_b, a_b = T.commit_e3(ch, dest=T.DEST_B, car_key=T.CAR_B)
        ch.mine_to(d_b.commit_h + T.P.k + 1)
        t, d = T.e5_theft(ch)
        ch.mine([t])
        rd = Descriptor(d.txid, d.vout, d.amount, d.prev_spk, CLASS_R, d_b.dest_spk, d_b.commit_h, 0xFFFFFFFF)
        return T.challenge(t, d, tx_b, d_b, a_b, [TxOut(T.AMT, rd.spk())], T.CAR_B)

    def e5_escrow_with_e3(ch, **kw):
        """An E3 commitment for U anchored at T (bound T), then an E5 theft k blocks later."""
        ch.mine_to(T.P.T - 1)
        tx_a, d_a, a_a = T.commit_e3(ch, **kw)
        ch.mine_to(d_a.commit_h + T.P.k)
        t, d = T.e5_theft(ch)
        ch.mine([t])
        return tx_a, d_a, a_a, t, d

    @case("chal_e1_escrow", "E3-form evidence (an escrow output and its descriptor) anchored before the trigger, "
          "presented in a challenge, where it is read as E1", "CHAL.E1_ESCROW",
          "challenge with pre-trigger evidence containing an escrow output")
    def _(ch):
        ch.mine_to(T.P.T - 10)
        tx_a, d_a, a_a = T.commit_e3(ch, bound=T.P.T - 9)
        ch.mine_to(T.P.T)
        t, d = T.e5_theft(ch)
        ch.mine([t])
        return T.challenge(t, d, tx_a, d_a, a_a, [T.reesc(ch, t, d, d_a)[0]], T.CAR_A)

    @case("chal_e3_above_bound", "an E3 commitment declaring bound T, anchored at T + 1, challenging a later E5 "
          "escrow", "CHAL.E3_ABOVE_BOUND", "challenge whose E3 evidence is anchored above its declared bound")
    def _(ch):
        ch.mine_to(T.P.T - 1)
        tx_a, d_a = T.escrowing(T.U, CLASS_E3, T.DEST_A, T.P.T, car_key=T.CAR_A)
        ch.mine()
        a_a = ch.anchor([T.leaf(tx_a)])[0]                  # at T + 1
        ch.mine_to(T.P.T + 1 + T.P.k)
        t, d = T.e5_theft(ch)
        ch.mine([t])
        return T.challenge(t, d, tx_a, d_a, a_a, [T.reesc(ch, t, d, d_a)[0]], T.CAR_A)

    @case("chal_e3_descriptor", "an E3 challenge whose supplied descriptor CD names another destination, so it "
          "does not hash to the committed escrow output", "CHAL.E3_DESCRIPTOR",
          "E3 challenge with a descriptor that does not match the committed escrow output")
    def _(ch):
        tx_a, d_a, a_a, t, d = e5_escrow_with_e3(ch)
        return T.challenge(t, d, tx_a, replace(d_a, dest_spk=T.DEST_B), a_a, [T.reesc(ch, t, d, d_a)[0]], T.CAR_A)

    @case("chal_e3_u_mismatch", "an anchored E3 commitment whose escrow descriptor declares U's amount plus one",
          "CHAL.E3_U_MISMATCH", "E3 challenge whose committed descriptor does not name E's U")
    def _(ch):
        ch.mine_to(T.P.T - 1)
        bad = Descriptor(T.U[0], T.U[1], T.AMT + 1, T.SPK, CLASS_E3, T.DEST_A, ch.h + 1)
        c = T.CARS.next(T.CAR_A)
        tx = Tx([TxIn(*T.U), TxIn(*c)], [TxOut(T.AMT, bad.spk()), TxOut(T.CAR_AMT - 500, e0_standin(T.CAR_A))])
        T.sign_all(tx, [(T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_A))], {0: T.ALICE}, T.CAR_A)
        a = ch.anchor([T.leaf(tx)])[0]
        ch.mine_to(ch.h + T.P.k + 1)
        t, d = T.e5_theft(ch)
        ch.mine([t])
        return T.challenge(t, d, tx, bad, a, [T.reesc(ch, t, d, bad)[0]], T.CAR_A)

    @case("chal_has_bundle", "an E3 challenge whose committed transaction is given with its bundle",
          "CHAL.HAS_BUNDLE", "E3 challenge with the bundle left in the committed transaction")
    def _(ch):
        tx_a, d_a, a_a, t, d = e5_escrow_with_e3(ch)
        bad = tx_a.copy()
        bad.vin[1].witness = [bad.vin[1].witness[0], bundle([(0, EV_NONE, e5_payload(0, T.DEST_A))])]
        return T.challenge(t, d, bad, d_a, a_a, [T.reesc(ch, t, d, d_a)[0]], T.CAR_A)

    @case("chal_other_ec_input", "a pre-trigger anchored transaction spending U and a second P2WPKH coin, presented "
          "as E1 evidence", "CHAL.OTHER_EC_INPUT", "challenge whose committed transaction has a second "
          "elliptic-curve input", coins=((T.U, T.AMT, T.SPK), (T.U2, T.AMT, T.SPK)))
    def _(ch):
        ch.mine_to(10)
        two = Tx([TxIn(*T.U), TxIn(*T.U2)], [TxOut(2 * T.AMT - 1000, T.DEST_A)])
        T.sign_p2wpkh(two, 0, T.ALICE, T.AMT)
        T.sign_p2wpkh(two, 1, T.ALICE, T.AMT)
        a = ch.anchor([T.leaf(two)])[0]
        ch.mine_to(T.P.T - 1)
        t, d = T.e5_theft(ch)
        ch.mine([t])
        w = escrow_ev(EV_CHALLENGE, challenge_payload(d, two, None, [(T.AMT, T.SPK)], a, T.dchange(two)))
        return Tx([TxIn(t.txid, 0, witness=[w])], [TxOut(2 * T.AMT - 1000, T.DEST_A)])

    @case("chal_spends_u", "an E3 commitment for another coin U2 presented against U's escrow",
          "CHAL.SPENDS_U", "challenge whose committed transaction does not spend U",
          coins=((T.U, T.AMT, T.SPK), (T.U2, T.AMT, T.SPK)))
    def _(ch):
        ch.mine_to(T.P.T - 1)
        tx_w, d_w, a_w = T.commit_e3(ch, u=T.U2)
        ch.mine_to(d_w.commit_h + T.P.k)
        t, d = T.e5_theft(ch)
        ch.mine([t])
        return T.challenge(t, d, tx_w, d_w, a_w, [T.reesc(ch, t, d, d_w)[0]], T.CAR_A)

    @case("class_e1_after_t", "a rescue anchored at T, spent directly as E1", "CLASS.E1_AFTER_T",
          "direct E1 spend whose rescue is anchored at the trigger")
    def _(ch):
        ch.mine_to(T.P.T - 1)
        tx, a = T.rescue(ch)
        return T.with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, T.dchange(tx)))])

    @case("class_same_escrow_output", "two E5 entries naming output 0", "CLASS.SAME_ESCROW_OUTPUT",
          "two inputs naming the same escrow output", coins=((T.U, T.AMT, T.SPK), (T.U2, T.AMT, T.SPK)))
    def _(ch):
        ch.mine_to(T.P.T - 1)
        d1 = Descriptor(T.U[0], 0, T.AMT, T.SPK, T.CLASS_E5, T.DEST_B, 0)
        d2 = Descriptor(T.U2[0], 0, T.AMT, T.SPK, T.CLASS_E5, T.DEST_B, 0)
        c = T.CARS.next(T.CAR_B)
        tx = Tx([TxIn(*T.U), TxIn(*T.U2), TxIn(*c)],
                [TxOut(T.AMT, d1.spk()), TxOut(T.AMT, d2.spk()), TxOut(T.CAR_AMT - 500, e0_standin(T.CAR_B))])
        T.sign_all(tx, [(T.AMT, T.SPK), (T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_B))], {0: T.ALICE, 1: T.ALICE},
                   T.CAR_B)
        tx.vin[2].witness[1] = bundle([(0, EV_NONE, e5_payload(0, T.DEST_B)), (1, EV_NONE, e5_payload(0, T.DEST_B))])
        return tx

    def theft_bundle(mutate):
        def build(ch):
            ch.mine_to(T.P.T - 1)
            t, _ = T.e5_theft(ch)
            t.vin[1].witness[1] = mutate(t.vin[1].witness[1])
            return t
        return build

    case("ev_bundle_version", "an E5 spend whose bundle version byte is 0x03", "EV.BUNDLE_VERSION",
         "E5 spend with an unknown bundle version")(theft_bundle(lambda b: b[:4] + b"\x03" + b[5:]))
    case("ev_kind", "an E5 spend whose one entry has evidence kind 0x7f", "EV.KIND",
         "E5 spend with an unknown evidence kind")(theft_bundle(lambda b: b[:7] + b"\x7f" + b[8:]))

    @case("ev_entry_coverage", "an E5 spend whose one entry names the carrier input, not U", "EV.ENTRY_COVERAGE",
          "bundle entry naming the carrier instead of the elliptic-curve input")
    def _(ch):
        ch.mine_to(T.P.T - 1)
        tx, _ = T.escrowing(T.U, T.CLASS_E5, T.DEST_B)
        return T.with_bundle(tx, [(1, EV_NONE, e5_payload(0, T.DEST_B))])

    @case("ev_entry_order", "two E5 entries in decreasing input order", "EV.ENTRY_ORDER",
          "bundle entries in decreasing input order", coins=((T.U, T.AMT, T.SPK), (T.U2, T.AMT, T.SPK)))
    def _(ch):
        ch.mine_to(T.P.T - 1)
        d1 = Descriptor(T.U[0], 0, T.AMT, T.SPK, T.CLASS_E5, T.DEST_B, 0)
        d2 = Descriptor(T.U2[0], 0, T.AMT, T.SPK, T.CLASS_E5, T.DEST_B, 0)
        c = T.CARS.next(T.CAR_B)
        tx = Tx([TxIn(*T.U), TxIn(*T.U2), TxIn(*c)],
                [TxOut(T.AMT, d1.spk()), TxOut(T.AMT, d2.spk()), TxOut(T.CAR_AMT - 500, e0_standin(T.CAR_B))])
        T.sign_all(tx, [(T.AMT, T.SPK), (T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_B))], {0: T.ALICE, 1: T.ALICE},
                   T.CAR_B)
        tx.vin[2].witness[1] = bundle([(1, EV_NONE, e5_payload(1, T.DEST_B)), (0, EV_NONE, e5_payload(0, T.DEST_B))])
        return tx

    return S


def sig_reason_scenarios():
    """Reason coverage for the unchanged script rules (1 January 2027): each scenario funds one coin and
    spends it before the trigger, at height 11, in a transaction whose only fault is the script or
    signature named by the reason. Before T no evidence rule applies, so the script is the only rule broken."""
    from es8 import (p2pk, p2pkh, p2wpkh, p2wsh, sign_e0, sign_p2pk, sign_p2pkh, sign_p2tr, sign_p2wpkh,
                     sign_tapscript)
    S, BAD = [], []
    OUT = [TxOut(T.AMT - 500, T.DEST_A)]
    KEYX = T.KS1X

    def run_case(name, reason, label, spk, build):
        ch = T.chain(coins=((T.UT, T.AMT, spk),))
        r = Rec("reason_" + name, ch, label)
        ch.mine_to(10)
        tx = build()
        ok = r.attempt(label, tx, single=True)
        got = r.steps[-1].get("reason")
        if ok or got != reason:
            BAD.append((name, reason, got))
        S.append(r.out)

    # ---- P2WSH: witness = items + [script]
    def wsh(name, reason, label, script, items, spk_script=None):
        spk = p2wsh(spk_script if spk_script is not None else script)

        def build():
            tx = Tx([TxIn(*T.UT)], list(OUT))
            tx.vin[0].witness = list(items) + ([script] if script is not None else [])
            return tx
        run_case("sig_p2wsh_" + name, reason, label, spk, build)

    P520 = b"\x4d\x09\x02" + b"\x00" * 521                  # PUSHDATA2 of 521 bytes
    C520 = b"\x4d\x08\x02" + b"\x00" * 520 + b"\x75"        # a 520-byte push, dropped
    wsh("witness", "SIG.P2WSH_WITNESS", "P2WSH spend with an empty witness", None, [], spk_script=b"\x51")
    wsh("script", "SIG.P2WSH_SCRIPT", "P2WSH witness script that does not hash to the program", b"\x52",
        [], spk_script=b"\x51")
    wsh("equalverify", "SIG.P2WSH_EQUALVERIFY", "P2WSH script 1 2 EQUALVERIFY 1", b"\x51\x52\x88\x51", [])
    wsh("nulldummy", "SIG.P2WSH_NULLDUMMY", "P2WSH 0-of-0 CHECKMULTISIG with a dummy of 0x01", b"\x00\x00\xae",
        [b"\x01"])
    wsh("bad_opcode", "SIG.P2WSH_BAD_OPCODE", "P2WSH script executing 0xd2, undefined in witness v0", b"\xd2\x51", [])
    wsh("if_argument", "SIG.P2WSH_IF_ARGUMENT", "P2WSH script IF 1 ENDIF on an empty stack", b"\x63\x51\x68", [])
    wsh("unbalanced", "SIG.P2WSH_UNBALANCED_CONDITIONAL", "P2WSH script 1 IF 1 with no ENDIF", b"\x51\x63\x51", [])
    wsh("push_past_end", "SIG.P2WSH_PUSH_PAST_END", "P2WSH script pushing 2 bytes with 1 left", b"\x51\x02\x01", [])
    wsh("push_size", "SIG.P2WSH_PUSH_SIZE", "P2WSH script with a 521-byte push", P520 + b"\x75\x51", [])
    wsh("disabled", "SIG.P2WSH_DISABLED_OPCODE", "P2WSH script with OP_CAT in an unexecuted branch",
        b"\x00\x63\x7e\x68\x51", [])
    wsh("op_count", "SIG.P2WSH_OP_COUNT", "P2WSH script with 202 counted opcodes",
        b"\x51" + b"\x74\x75" * 101, [])
    wsh("script_size", "SIG.P2WSH_SCRIPT_SIZE", "P2WSH script of 10,481 bytes", b"\x51" + C520 * 20, [])
    wsh("underflow", "SIG.P2WSH_UNDERFLOW", "P2WSH script DROP 1 on an empty stack", b"\x75\x51", [])
    wsh("stack_size", "SIG.P2WSH_STACK_SIZE", "P2WSH script OP_1 over 1,000 witness items", b"\x51",
        [b""] * 1000)
    wsh("num_size", "SIG.P2WSH_NUM_SIZE", "P2WSH CHECKMULTISIG whose key count is a 5-byte number",
        b"\x05\x01\x00\x00\x00\x00\xae", [])
    wsh("pubkey_count", "SIG.P2WSH_PUBKEY_COUNT", "P2WSH CHECKMULTISIG with a key count of 21", b"\x01\x15\xae", [])
    wsh("sig_count", "SIG.P2WSH_SIG_COUNT", "P2WSH CHECKMULTISIG with 1 signature over 0 keys",
        b"\x51\x00\xae", [])
    wsh("item_size", "SIG.P2WSH_ITEM_SIZE", "P2WSH witness item of 521 bytes", b"\x75\x51", [b"\x00" * 521])
    wsh("false", "SIG.P2WSH", "P2WSH script OP_0", b"\x00", [])

    # ---- tapscript leaves (leaf version 0xc0): witness = items + [script, control block]
    def tap(name, reason, label, script, items, cb_fn=None, lv=TAPLEAF_TAPSCRIPT):
        # BIP342 cases stay in leaf version 0xc0, as in revision 8.7; SHRINCS cases use 0xc2 (8.8 draft, R7)
        spk, tk, cbs = p2tr_scripts(T.SH_INT, [script], lv)
        cb = cbs[0]

        def build():
            tx = Tx([TxIn(*T.UT)], list(OUT))
            coins = [(T.AMT, spk)]
            tx.vin[0].witness = [f(tx, coins, script) if callable(f) else f for f in items] + \
                [script, cb_fn(cb) if cb_fn else cb]
            return tx
        run_case("sig_tapscript_" + name, reason, label, spk, build)

    KS = lambda tx, coins, script: sign_tapscript(tx, 0, T.KS1, coins, script)
    tap("control", "SIG.TAPROOT_CONTROL", "tapscript spend whose control block is one byte short", b"\x51", [],
        cb_fn=lambda cb: cb[:-1])
    tap("decode", "SIG.TAPSCRIPT_DECODE", "tapscript 1 followed by a push past the end", b"\x51\x02\x01", [])
    tap("size", "SIG.TAPSCRIPT_SIZE", "tapscript DROP 1 over a 521-byte initial stack element", b"\x75\x51",
        [b"\x00" * 521])
    tap("push_size", "SIG.TAPSCRIPT_PUSH_SIZE", "tapscript with a 521-byte push", P520 + b"\x75\x51", [])
    tap("stack", "SIG.TAPSCRIPT_STACK", "tapscript OP_1 over 1,001 initial stack elements", b"\x51", [b""] * 1001)
    tap("if_argument", "SIG.TAPSCRIPT_IF_ARGUMENT", "tapscript IF 1 ENDIF on an empty stack", b"\x63\x51\x68", [])
    tap("minimalif", "SIG.TAPSCRIPT_MINIMALIF", "tapscript IF 1 ENDIF on the argument 0x02", b"\x63\x51\x68",
        [b"\x02"])
    tap("unbalanced", "SIG.TAPSCRIPT_UNBALANCED", "tapscript 1 IF 1 with no ENDIF", b"\x51\x63\x51", [])
    tap("verify", "SIG.TAPSCRIPT_VERIFY", "tapscript 0 VERIFY 1", b"\x00\x69\x51", [])
    tap("equalverify", "SIG.TAPSCRIPT_EQUALVERIFY", "tapscript 1 2 EQUALVERIFY 1", b"\x51\x52\x88\x51", [])
    tap("underflow", "SIG.TAPSCRIPT_UNDERFLOW", "tapscript DROP 1 on an empty stack", b"\x75\x51", [])
    tap("false", "SIG.TAPSCRIPT", "tapscript OP_0", b"\x00", [])
    tap("empty_key", "SIG.TAPSCRIPT_EMPTY_KEY", "tapscript CHECKSIG with an empty key and a non-empty signature",
        b"\x00\xac", [b"\x01" * 64])
    tap("checksig", "SIG.TAPSCRIPT_CHECKSIG", "tapscript CHECKSIG with a non-empty invalid signature",
        b"\x20" + KEYX + b"\xac", [b"\x01" * 64])
    tap("checksigverify", "SIG.TAPSCRIPT_CHECKSIGVERIFY", "tapscript CHECKSIGVERIFY with an empty signature",
        b"\x20" + KEYX + b"\xad\x51", [b""])
    tap("num_size", "SIG.TAPSCRIPT_NUM_SIZE", "tapscript CHECKSIGADD whose number is 5 bytes",
        b"\x20" + KEYX + b"\xba", [b"", b"\x01" * 5])
    tap("return", "SIG.TAPSCRIPT_RETURN", "tapscript OP_RETURN", b"\x6a", [])
    tap("disabled", "SIG.TAPSCRIPT_DISABLED", "tapscript executing OP_CHECKMULTISIG", b"\x00\x00\xae", [])
    tap("verif", "SIG.TAPSCRIPT_VERIF", "tapscript with OP_VERIF in an unexecuted branch", b"\x00\x63\x65\x68\x51", [])
    tap("c2_size", "SIG.TAPSCRIPT_SIZE", "leaf 0xc2 DROP 1 over a 6,001-byte initial stack element",
        b"\x75\x51", [b"\x00" * 6001], lv=TAPLEAF_C2)
    tap("c2_push_size", "SIG.TAPSCRIPT_PUSH_SIZE", "leaf 0xc2 with a 6,001-byte push",
        b"\x4d\x71\x17" + b"\x01" * 6001 + b"\x75\x51", [], lv=TAPLEAF_C2)
    tap("c2_checksigverify", "SIG.TAPSCRIPT_CHECKSIGVERIFY",
        "leaf 0xc2 CHECKSIGVERIFY of a SHRINCS key with an empty signature", T.L1, [b""], lv=TAPLEAF_C2)

    BUDGET = (b"\x76\x20" + KEYX + b"\xad") * 10 + b"\x20" + KEYX + b"\xac"
    tap("budget", "SIG.TAPSCRIPT_BUDGET", "tapscript with eleven valid signature checks of one signature, "
        "exceeding the validation weight budget", BUDGET, [KS])
    spk1, _, cb1 = T.sh_output(b"\x51")

    def wrong_leaf():
        tx = Tx([TxIn(*T.UT)], list(OUT))
        tx.vin[0].witness = [b"\x52", cb1]                # OP_2 with the control block of the OP_1 leaf
        return tx
    run_case("sig_taproot_commitment", "SIG.TAPROOT_COMMITMENT",
             "tapscript spend whose leaf is not the one the control block commits to", spk1, wrong_leaf)
    tap("shrincs_encoding", "SIG.TAPSCRIPT_ENCODING",
        "leaf 0xc2 CHECKSIGVERIFY of a SHRINCS key with a signature one byte short",
        T.L1, [lambda tx, c, sc: T.shr()(tx, c, sc)[:-1]], lv=TAPLEAF_C2)

    def bad_shr(tx, c, sc):
        b = bytearray(T.shr()(tx, c, sc)); b[5] ^= 1
        return bytes(b)
    tap("shrincs", "SIG.TAPSCRIPT_SHRINCS",
        "leaf 0xc2 CHECKSIGVERIFY of a SHRINCS key with one byte of the signature changed",
        T.L1, [bad_shr], lv=TAPLEAF_C2)

    # ---- Taproot key path
    def keypath(name, reason, label, mutate, outs=None, extra=False):
        def build():
            ins = [TxIn(*T.UT)]
            coins = [(T.AMT, T.TR_SPK)]
            tx = Tx(ins, list(outs if outs is not None else OUT))
            mutate(tx, coins)
            return tx
        run_case("sig_taproot_" + name, reason, label, T.TR_SPK, build)

    def kp_ht(ht, tail=b""):
        def m(tx, coins):
            sign_p2tr(tx, 0, T.TR_TWEAKED, coins, 0)
            tx.vin[0].witness = [tx.vin[0].witness[0] + bytes([ht]) if ht is not None else tx.vin[0].witness[0][:63]]
        return m
    keypath("witness", "SIG.TAPROOT_WITNESS", "Taproot key-path spend with an empty witness",
            lambda tx, coins: None)
    def kp_flip(tx, coins):
        sign_p2tr(tx, 0, T.TR_TWEAKED, coins, 0)
        b = bytearray(tx.vin[0].witness[0]); b[5] ^= 1
        tx.vin[0].witness = [bytes(b)]
    keypath("sig", "SIG.TAPROOT", "Taproot key-path signature with one byte changed", kp_flip)
    keypath("encoding", "SIG.TAPROOT_ENCODING", "Taproot key-path signature of 63 bytes", kp_ht(None))
    keypath("hashtype", "SIG.TAPROOT_HASHTYPE", "Taproot key-path signature with hash type 0x04", kp_ht(0x04))

    def single():
        c = T.CARS.next(T.CAR_A)
        tx = Tx([TxIn(*c), TxIn(*T.UT)], list(OUT))
        coins = [(T.CAR_AMT, e0_standin(T.CAR_A)), (T.AMT, T.TR_SPK)]
        tx.vin[1].witness = [b"\x01" * 64 + b"\x03"]       # no output 1, so no SIGHASH_SINGLE message
        sign_e0(tx, 0, T.CAR_A, coins)
        return tx
    run_case("sig_taproot_single", "SIG.TAPROOT_SINGLE",
             "Taproot key-path SIGHASH_SINGLE at input 1 of a transaction with one output", T.TR_SPK, single)

    # ---- P2WPKH, P2PKH, bare P2PK
    K = T.ALICE
    W_SPK = p2wpkh(K.public_key.format())

    def wpkh(name, reason, label, mutate):
        def build():
            tx = Tx([TxIn(*T.UT)], list(OUT))
            sign_p2wpkh(tx, 0, K, T.AMT)
            mutate(tx)
            return tx
        run_case("sig_p2wpkh_" + name, reason, label, W_SPK, build)

    def flip_sig(items):
        b = bytearray(items[0]); b[10] ^= 1
        return [bytes(b)] + items[1:]
    wpkh("witness", "SIG.P2WPKH_WITNESS", "P2WPKH witness with only the signature",
         lambda tx: tx.vin[0].witness.pop())
    wpkh("key", "SIG.P2WPKH_KEY", "P2WPKH witness with another public key",
         lambda tx: tx.vin[0].witness.__setitem__(1, T.KS1.public_key.format()))
    wpkh("sig", "SIG.P2WPKH", "P2WPKH signature with one byte changed",
         lambda tx: setattr(tx.vin[0], "witness", flip_sig(tx.vin[0].witness)))

    H_SPK = p2pkh(K.public_key.format())

    def pkh(name, reason, label, mutate):
        def build():
            tx = Tx([TxIn(*T.UT)], list(OUT))
            sign_p2pkh(tx, 0, K)
            mutate(tx)
            return tx
        run_case("sig_p2pkh_" + name, reason, label, H_SPK, build)

    def resig(tx, key):
        tx.vin[0].script_sig = b""
        sign_p2pkh(tx, 0, key)
    pkh("witness", "SIG.P2PKH_WITNESS", "P2PKH spend that also carries a witness",
        lambda tx: tx.vin[0].witness.append(b"\x01"))
    pkh("key", "SIG.P2PKH_KEY", "P2PKH scriptSig with another key and its valid signature",
        lambda tx: resig(tx, T.KS1))

    def pkh_flip(tx):
        ss = bytearray(tx.vin[0].script_sig); ss[10] ^= 1
        tx.vin[0].script_sig = bytes(ss)
    pkh("sig", "SIG.P2PKH", "P2PKH signature with one byte changed", pkh_flip)

    PK_SPK = p2pk(K.public_key.format())

    def pk(name, reason, label, mutate):
        def build():
            tx = Tx([TxIn(*T.UT)], list(OUT))
            sign_p2pk(tx, 0, K, PK_SPK)
            mutate(tx)
            return tx
        run_case("sig_p2pk_" + name, reason, label, PK_SPK, build)
    pk("witness", "SIG.P2PK_WITNESS", "bare P2PK spend that also carries a witness",
       lambda tx: tx.vin[0].witness.append(b"\x01"))

    def pk_ht(tx):
        ss = bytearray(tx.vin[0].script_sig); ss[-1] = 0x02
        tx.vin[0].script_sig = bytes(ss)
    pk("sighash", "SIG.P2PK_SIGHASH", "bare P2PK signature whose hash type byte is 0x02", pk_ht)
    pk("sig", "SIG.P2PK", "bare P2PK signature with one byte changed", pkh_flip)
    assert not BAD, BAD
    return S


def hashstone_scenarios():
    """Revision 8.8: the Hashstone carrier (ES8 §1, §3, §8) and the deployment gate (R1), as
    replayable scenarios; the same cases as test_es88.py."""
    import test_es88 as H
    from dataclasses import replace as _replace
    from es8 import carrier_sig
    S = []
    E5B = [(0, EV_NONE, e5_payload(0, T.DEST_B))]

    # ---- carrier depth
    specs = [(0, []), (1, [H.SIB1]), (2, [H.SIB1, H.SIB2])]
    built = []
    for depth, sibs in specs:
        spk, script, control = H.custom_carrier(T.CAR_B, sibs)
        built.append(((bytes([0x88, depth]) * 16, 0), spk, script, control))
    ch = T.chain(coins=((T.U, T.AMT, T.SPK),) + tuple((op, T.CAR_AMT, spk) for op, spk, _, _ in built))
    r = Rec("8.8 carrier depth", ch, "ES8 §1: a carrier leaf at Merkle depth 1 or 2 carries the bundle; at depth 0 "
            "(a one-byte control block) Hashstone's rules accept the spend but it is not a carrier")
    ch.mine_to(T.P.T - 1)
    for (op, spk, script, control), (depth, _) in zip(built, specs):
        tx, d, _ = H.e5_spend(op, spk, T.CAR_B, script, control)
        ok = r.attempt(f"E5 spend whose carrier leaf is at depth {depth}", H.put_bundle(tx, d), single=(depth == 0))
        assert ok == (depth > 0)
    S.append(r.out)

    # ---- two carriers and the placeholder
    ch = T.chain()
    r = Rec("8.8 second carrier placeholder", ch, "ES8 §1: every carrier but the lowest-index one has an empty second "
            "element; the committed form removes both (§3)")
    ch.mine_to(T.P.T - 1)
    assert not r.attempt("second carrier's placeholder is 0x00", H.two_carrier_e5(ch, second=b"\x00")[0], single=True)
    assert not r.attempt("second carrier has no placeholder", H.two_carrier_e5(ch, drop_second=True)[0], single=True)
    tx, _ = H.two_carrier_e5(ch)
    assert r.attempt("two carriers, the second with an empty placeholder", tx)
    ch.mine([tx])
    S.append(r.out)

    ch = T.chain()
    r = Rec("8.8 challenge with two committed carriers", ch, "ES8 §3, §8: a rescue with two carriers is anchored; "
            "the challenge verifies both committed carriers from the anchored prevouts")
    ch.mine_to(10)
    resc, a, _ = T.rescue_two_carriers(ch)
    t, d = T.stolen_after(ch)
    other = [(T.CAR_AMT, e0_standin(T.CAR_A)), (T.CAR_AMT, e0_standin(T.CAR_A))]
    w = T.escrow_ev(T.EV_CHALLENGE, T.challenge_payload(d, resc, None, other, a, T.dchange(resc)))
    assert r.attempt("challenge citing the two-carrier rescue", Tx([TxIn(t.txid, 0, witness=[w])], [TxOut(99_000, T.DEST_A)]))
    S.append(r.out)

    # ---- each failure of the carrier form
    ops = {n: (bytes([0x89, i]) * 16, 0) for i, n in enumerate(H.R2_FAILURES)}
    ch = T.chain(coins=((T.U, T.AMT, T.SPK),) + tuple((ops[n], T.CAR_AMT, H.r2_spk(m)) for n, (m, _) in H.R2_FAILURES.items()))
    r = Rec("8.8 carrier form failures", ch, "ES8 §1: a P2MR input spent through another script, another push of the "
            "key or leaf version 0xc0 is not a carrier; the carrier leaf with control byte 0xc2, a path that does "
            "not reach the program, an annex or a fifth item is not a valid carrier")
    ch.mine_to(T.P.T - 1)
    for n, (m, reason) in H.R2_FAILURES.items():
        # in leaf version 0xc0 the input is also not a carrier, so the bundle is missing too: two violations
        assert not r.attempt(f"carrier form: {n}", H.r2_tx(m, ops[n]), single=(n != "leaf version 0xc0"))
        assert r.steps[-1]["reason"] == reason, n
    S.append(r.out)

    # ---- hash types at the spend
    ch = T.chain()
    r = Rec("8.8 carrier hash types", ch, "ES8 §1: only SIGHASH_DEFAULT (S bytes) and SIGHASH_ALL (S + 1 bytes ending 0x01) "
            "authorize a carrier")
    ch.mine_to(T.P.T - 1)
    coins = [(T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_B))]

    def variant(f):
        tx, _ = T.escrowing(T.U, CLASS_E5, T.DEST_B)
        tx.vin[1].witness[0] = f(tx)
        return T.with_bundle(tx, E5B)
    for h in H.BAD_HT:
        assert not r.attempt(f"carrier signed with hash type 0x{h:02x}",
                             variant(lambda tx, h=h: carrier_sig(tx, 1, T.CAR_B, coins, h)), single=True)
    assert not r.attempt("carrier signature with an explicit 0x00 byte",
                         variant(lambda tx: carrier_sig(tx, 1, T.CAR_B, coins) + b"\x00"), single=True)
    assert not r.attempt("empty carrier signature", variant(lambda tx: b""), single=True)

    def s_plus_2(tx):
        sg = carrier_sig(tx, 1, T.CAR_B, coins)
        return sg + b"\x00\x01"
    assert not r.attempt("carrier signature of S + 2 bytes ending 0x01", variant(s_plus_2), single=True)
    all_ = variant(lambda tx: carrier_sig(tx, 1, T.CAR_B, coins, 0x01))
    assert r.attempt("carrier signed SIGHASH_ALL", all_)
    ch.mine([all_])
    S.append(r.out)

    # ---- hash types, leaf and signature in a challenge
    ch = T.chain()
    r = Rec("8.8 challenge carrier checks", ch, "ES8 §8 step 3: after the anchor check each committed carrier's leaf, "
            "hash type and signature are checked, in that order, against its declared prevout")
    ch.mine_to(10)
    resc, _ = T.rescue(ch)
    car_a = [(T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_A))]
    anchored = []
    for label, f in [(f"hash type 0x{h:02x}", lambda v, h=h: carrier_sig(v, 1, T.CAR_A, car_a, h)) for h in H.BAD_HT] + \
                    [("an explicit 0x00 byte", lambda v: carrier_sig(v, 1, T.CAR_A, car_a) + b"\x00"),
                     ("an empty signature", lambda v: b"")]:
        v = resc.copy()
        v.vin[1].witness[0] = f(v)
        anchored.append((label, v, ch.anchor([T.leaf(v)])[0]))
    foreign = [(T.CAR_AMT, e0_standin(T.CAR_B))]
    a_foreign = ch.anchor([es8.commit_leaf(resc, [(T.AMT, T.SPK)] + foreign, ())])[0]
    amount = [(T.CAR_AMT + 1, e0_standin(T.CAR_A))]
    a_amount = ch.anchor([es8.commit_leaf(resc, [(T.AMT, T.SPK)] + amount, ())])[0]
    a_own = ch.anchor([T.leaf(resc)])[0]
    t, d = T.stolen_after(ch)
    for label, v, a in anchored:
        assert not r.attempt(f"challenge whose committed carrier has {label}",
                             H.challenge_of(t, d, v, [(T.CAR_AMT, e0_standin(T.CAR_A))], a), single=True)
    assert not r.attempt("challenge whose committed carrier declares another party's P2MR output",
                         H.challenge_of(t, d, resc, foreign, a_foreign, ()), single=True)
    assert not r.attempt("challenge whose anchored leaf declares the carrier's amount as one sat more",
                         H.challenge_of(t, d, resc, amount, a_amount, ()), single=True)
    assert not r.attempt("challenge declaring a prevout other than the one anchored",
                         H.challenge_of(t, d, resc, amount, a_own), single=True)
    assert r.attempt("challenge citing the rescue as signed and anchored",
                     H.challenge_of(t, d, resc, [(T.CAR_AMT, e0_standin(T.CAR_A))], a_own))
    S.append(r.out)

    # ---- the largest carrier witness
    ch = T.chain()
    r = Rec("8.8 largest carrier witness", ch, "ES8 §14: a 6,000-byte bundle with a stateless SIGHASH_ALL signature "
            "(5,778 bytes) in one carrier is valid within the element limit and the sigops budget")
    ch.mine_to(T.P.T - 1)
    big, _ = H.largest_carrier()
    assert r.attempt("largest carrier witness", big)
    S.append(r.out)

    # ---- the authorizing predicate in leaf version 0xc2
    q = T.PUSH_SK + T.VFY
    cases = [("OP_SWAP twice before OP_CHECKSIGVERIFY", T.PUSH_SK + b"\x7c\x7c" + T.VFY + T.OP_1, [T.shr()], "EC"),
             ("a qualifying check in a skipped branch, then an executed one",
              b"\x00" + T.OP_IF + q + T.OP_ENDIF + q + T.OP_1, [T.shr()], "E0"),
             ("the only qualifying check in a skipped branch", b"\x00" + T.OP_IF + q + T.OP_ENDIF + T.OP_1, [], "EC")]
    outs = []
    for i, (n, sc, st, want) in enumerate(cases):
        spk, tk, cb = T.sh_output(sc)
        outs.append(((bytes([0x8a, i]) * 16, 0), spk, cb))
    fail_sc = q + b"\x00\x69" + T.OP_1
    fspk, _, fcb = T.sh_output(fail_sc)
    fop = (b"\x8b" * 32, 0)
    ch = T.chain(coins=tuple((op, T.AMT, spk) for op, spk, _ in outs) + ((fop, T.AMT, fspk),))
    r = Rec("8.8 predicate execution", ch, "ES8 §1: the key must be the push immediately before the opcode; only an "
            "executed qualifying check sets the record; a leaf that fails after a qualifying check is invalid")
    ch.mine_to(T.P.T - 2)
    txs = [T.sh_spend(op, T.AMT, spk, sc, cb, st, [TxOut(T.AMT - 500, T.DEST_A)])
           for (op, spk, cb), (n, sc, st, want) in zip(outs, cases)]
    for tx, (n, *_rest) in zip(txs, cases):
        assert r.attempt(f"{n}: before T, the script succeeds", tx)
    assert not r.attempt("a qualifying check followed by 0 OP_VERIFY",
                         T.sh_spend(fop, T.AMT, fspk, fail_sc, fcb, [T.shr()], [TxOut(T.AMT - 500, T.DEST_A)]), single=True)
    ch.mine()
    for tx, (n, sc, st, want) in zip(txs, cases):
        ok = r.attempt(f"{n}: at T without evidence, expected {want}", tx, single=(want == "EC"))
        assert ok == (want == "E0"), n
    S.append(r.out)

    # ---- the deployment gate (R1)
    d5 = es8.Descriptor(T.U[0], T.U[1], T.AMT, T.SPK, CLASS_E5, T.DEST_B, 0)
    for name, hs, e8 in (("hashstone inactive", 300, 0), ("ES8 scheduled, hashstone inactive", 300, 250),
                         ("hashstone active, ES8 inactive", 0, 300)):
        ch = T.chain(p=_replace(T.P, hashstone_h=hs, es8_h=e8))
        r = Rec(f"8.8 activation: {name}", ch, "ES8 §1, R1: at heights where ES8 is inactive no ES8 rule applies; "
                "today's rules, or Hashstone's where it is active, decide alone")
        ch.mine_to(T.P.T + 5)
        plain = Tx([TxIn(*T.U)], [TxOut(T.AMT - 500, T.DEST_B)])
        es8.sign_p2wpkh(plain, 0, T.ALICE, T.AMT)
        assert r.attempt("elliptic-curve spend after T with no bundle", plain)
        c = T.CARS.next(T.CAR_B)
        unnamed = Tx([TxIn(*c)], [TxOut(T.CAR_AMT - 500, d5.spk())])
        es8.sign_e0(unnamed, 0, T.CAR_B, [(T.CAR_AMT, e0_standin(T.CAR_B))])
        unnamed.vin[0].witness[1] = b"not a bundle"
        assert r.attempt("unnamed escrow-form output, carrier second element not a bundle", unnamed)
        c = T.CARS.next(T.CAR_B)
        bad = Tx([TxIn(*c)], [TxOut(T.CAR_AMT - 500, e0_standin(T.CAR_B))])
        es8.sign_e0(bad, 0, T.CAR_B, [(T.CAR_AMT, e0_standin(T.CAR_B))])
        b = bytearray(bad.vin[0].witness[0]); b[40] ^= 1
        bad.vin[0].witness[0] = bytes(b)
        ok = r.attempt("carrier with a broken SHRINCS signature", bad, single=True)
        assert ok == (hs > T.P.T + 6)
        over = Tx([TxIn(*T.U)], [TxOut(T.AMT + 1, T.DEST_B)])
        es8.sign_p2wpkh(over, 0, T.ALICE, T.AMT)
        assert not r.attempt("outputs worth one sat more than the input", over, single=True)
        S.append(r.out)

    ch = T.chain(p=_replace(T.P, hashstone_h=150, es8_h=120))
    r = Rec("8.8 activation height", ch, "ES8 §1, R1: ES8 applies from the first height at which both deployments are active")
    ch.mine_to(148)
    plain = Tx([TxIn(*T.U)], [TxOut(T.AMT - 500, T.DEST_B)])
    es8.sign_p2wpkh(plain, 0, T.ALICE, T.AMT)
    assert r.attempt("elliptic-curve spend with no bundle at height 149", plain)
    ch.mine()
    assert not r.attempt("the same spend at height 150", plain, single=True)
    S.append(r.out)
    return S


def bundle_size_scenarios():
    """Revision 8.7: the 6,000-byte bundle limit (ES8 §6). Bundle sizes are set by padding one E5
    destination, a script led by OP_RETURN, which has no escrow form and is valid to create."""
    S = []
    ch = T.chain()
    r = Rec("8.7 bundle size: boundary", ch, "E5 spends of U at T whose bundles are 5,778, 5,779, 6,000 and 6,001 "
            "bytes, and two malformed bundles at the boundary")
    ch.mine_to(T.P.T - 1)
    for n in (5778, 5779, 6000):
        t, _ = T.sized_e5(n)
        assert r.attempt(f"bundle of {n:,} bytes", t)
    t, _ = T.sized_e5(6001)
    assert not r.attempt("bundle of 6,001 bytes", t, single=True)
    assert r.steps[-1]["reason"] == "EV.BUNDLE_SIZE"
    bad = t.copy(); bad.vin[1].witness[1] = b"XSEV" + bad.vin[1].witness[1][4:]
    assert not r.attempt("bundle of 6,001 bytes with a wrong tag (two rules broken)", bad)
    t6, _ = T.sized_e5(6000)
    b = bytearray(t6.vin[1].witness[1]); b[7] = 0x7F
    t6.vin[1].witness[1] = bytes(b)
    assert not r.attempt("bundle of 6,000 bytes whose entry has kind 0x7f", t6, single=True)
    assert r.steps[-1]["reason"] == "EV.KIND"
    S.append(r.out)

    ch = T.chain()
    r = Rec("8.7 bundle size: oversized E1 evidence through a self-escrow", ch,
            "a rescue anchored through a commitment transaction with a 6,000-byte extra output: too large for a "
            "direct E1 spend, used instead to challenge the owner's own E5 escrow")
    ch.mine_to(10)
    c = T.CARS.next(T.CAR_A)
    tx = Tx([TxIn(*T.U), TxIn(*c)],
            [TxOut(60_000, T.DEST_A), TxOut(39_000, T.SPK), TxOut(T.CAR_AMT - 300, e0_standin(T.CAR_A))])
    T.sign_all(tx, [(T.AMT, T.SPK), (T.CAR_AMT, e0_standin(T.CAR_A))], {0: T.ALICE}, T.CAR_A)
    a = T.anchor_through(ch, T.leaf(tx), 6_000)
    ch.mine_to(T.P.T - 1)
    assert not r.attempt("direct E1 spend with the oversized evidence",
                         T.with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, T.dchange(tx)))]), single=True)
    assert r.steps[-1]["reason"] == "EV.BUNDLE_SIZE"
    own, d = T.e5_theft(ch, dest=T.DEST_A, car_key=T.CAR_A)
    assert r.attempt("the owner's E5 spend of U to her own destination", own)
    ch.mine([own])
    assert r.attempt("E1 challenge of that escrow with the same evidence",
                     T.challenge(own, d, tx, None, a, [TxOut(60_000, T.DEST_A), TxOut(39_000, T.SPK)], T.CAR_A))
    S.append(r.out)
    return S


def static_vectors():
    batching = []
    for n in (3, 5, 7):
        leaves = [tagged("ES/vector-leaf", bytes([n, i])) for i in range(n)]
        root = agg_root(leaves)
        paths = []
        for i, lf in enumerate(leaves):
            br = agg_branch(leaves, i)
            assert agg_climb(lf, br, i) == root
            paths.append({"position": i, "leaf": lf.hex(), "inner": [x.hex() for x in br]})
        batching.append({"leaves": n, "root": root.hex(), "op_return_spk": op_return(root).hex(), "paths": paths})
    x, y = tagged("ES/vector-leaf", b"x"), tagged("ES/vector-leaf", b"y")
    dup = [x, y, x]
    two = [tagged("ES/vector-leaf", bytes([i])) for i in range(2)]
    adversarial = {
        "duplicate_leaf": {"leaves": [v.hex() for v in dup], "root": agg_root(dup).hex(),
                           "proofs": [{"position": i, "inner": [b.hex() for b in agg_branch(dup, i)], "valid": True}
                                      for i in (0, 2)]},
        "unused_position_bits": {"leaves": [v.hex() for v in two], "root": agg_root(two).hex(),
                                 "inner": [b.hex() for b in agg_branch(two, 0)], "valid_position": 0,
                                 "invalid_positions": [2, 4, 6], "reason": "ANCHOR.INNER_POSITION"}}
    return batching, adversarial


def run():
    S, w, w85, forged_steps, collision_steps = scenarios()
    S = S + reason_scenarios() + sig_reason_scenarios() + bundle_size_scenarios() + hashstone_scenarios()
    batching, adversarial = static_vectors()

    def desc(d):
        return {"U": {"txid_internal": d.txid.hex(), "vout": d.vout}, "amount": d.amount,
                "prev_spk": d.prev_spk.hex(), "class": d.cls, "dest_spk": d.dest_spk.hex(),
                "declared_bound": d.commit_h, **({"settlement_height": d.settle_h} if d.cls == 0x13 else {}),
                "serialized": d.ser().hex(), "escrow_spk": d.spk().hex()}

    def prevs_of(tx, scenario_funding_and_blocks=None):
        return T.prevs(tx)

    # the leaf preimage of the destination-collision commitment, spelled out
    ch = T.chain()
    ch.mine_to(10)
    car = e0_standin(T.CAR_A)
    c = T.CARS.next(T.CAR_A)
    col = Tx([TxIn(*T.U), TxIn(*c)], [TxOut(5_000, car), TxOut(94_000, T.SPK), TxOut(5_000, car)])
    T.sign_all(col, [(T.AMT, T.SPK), (T.CAR_AMT, car)], {0: T.ALICE}, T.CAR_A)
    leaf_preimage = {"committed_tx": col.ser().hex(), "committed_form": committed_form(col, T.prevs(col)).hex(),
                     "prevouts": [{"amount": v, "spk": s.hex()} for v, s in T.prevs(col)],
                     "change_list": [2], "leaf": commit_leaf(col, T.prevs(col), (2,)).hex()}

    walk_e3 = {"alice_committed_tx": w["tx_a"].ser().hex(), "alice_change_list": list(T.dchange(w["tx_a"])),
               "alice_anchor_height": w["a_a"].height, "alice_declared_bound": w["d_a"].commit_h,
               "bob_e3_spend": w["sb"].ser().hex(), "bob_declared_bound": w["d_b"].commit_h,
               "descriptor_of_E": desc(w["d_b"]), "alice_challenge": w["owner"].ser().hex(),
               "alice_re_escrow_descriptor": desc(w["owner_rd"]),
               "re_escrow_settlement": w["owner_settle"].ser().hex()}
    walk_85 = {"note": "revision 8.5: a thief's self-challenge re-escrows; a lower bound re-escrows again; "
                       "the owner's pre-trigger rescue is final",
               "thief_e5_spend": w85["theft"].ser().hex(), "descriptor_of_E": desc(w85["d"]),
               "thief_self_challenge": w85["sc1"].ser().hex(), "re_escrow_1": desc(w85["rd1"]),
               "thief_second_challenge": w85["sc2"].ser().hex(), "re_escrow_2": desc(w85["rd2"]),
               "owner_rescue_challenge": w85["resc_ch"].ser().hex()}
    walk_e1 = {"rescue_committed_before_T": w["rescue"].ser().hex(), "rescue_change_list": list(T.dchange(w["rescue"])),
               "anchor_height": w["a_r"].height, "rescue_challenge": w["rescue_ch"].ser().hex(),
               "outputs_reproduced": ["60,000 to DEST_A", "39,000 to U's script"], "fee_from_E": 1_000}

    must = [s for s in forged_steps if "attempt" in s] + [s for s in collision_steps if "attempt" in s]
    return {"spec": "ES8 revision 8.8 (draft)",
            "keys": {"U_privkey": "11" * 32, "carrier_A_privkey": "aa" * 32, "carrier_B_privkey": "bb" * 32,
                     "shrincs_p2tr_internal_privkey": "47" * 32, "shrincs_seed_privkey": "58" * 32,
                     "mixed_leaf_secp256k1_privkey": "69" * 32},
            "scenarios": S,
            "must_reproduce": [{"scenario": n, "attempt": s["attempt"], "txid": s["txid"], "expect": s["expect"],
                                **({"reason": s["reason"]} if s["expect"] == "invalid" else {"fee": s["fee"]})}
                               for n, steps in (("forged_carrier_prevouts", forged_steps), ("destination_collision", collision_steps))
                               for s in steps if "attempt" in s],
            "leaf_preimage": leaf_preimage,
            "walkthrough_E3_U_to_E": walk_e3, "walkthrough_E1_rescue_with_fee": walk_e1,
            "walkthrough_85_self_challenge": walk_85,
            "batching": batching, "batching_adversarial": adversarial}


if __name__ == "__main__":
    out = run()
    with open("es8_vectors.json", "w") as f:
        json.dump(out, f, indent=1)
    n = sum(1 for s in out["scenarios"] for st in s["steps"] if "attempt" in st)
    single = sum(1 for s in out["scenarios"] for st in s["steps"] if st.get("single_violation"))
    print(len(out["scenarios"]), "scenarios,", n, "attempts,", single, "single-violation rejections")
