"""Generate the ES8 revision 8.4 test vectors (es8_vectors.json) from fixed keys.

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
from es8 import (CLASS_E5, EV_NONE, EV_RESCUE, Block, Invalid, Params, Tx, TxIn, TxOut, agg_branch,
                 agg_climb, agg_root, bundle, commit_leaf, committed_form, e0_standin, e1_payload,
                 e5_payload, legacy_consensus_accepts, op_return, reason_id, tagged, u64, varbytes)


def block_json(b):
    return {"txs": [t.ser().hex() for t in b.txs], "commit_txs": [t.ser().hex() for t in b.commit_txs],
            "canary": b.canary}


class Rec:
    """Records a scenario as it runs: blocks mined, reorgs, and attempted transactions."""

    def __init__(self, name, ch, note=""):
        self.ch, self.steps = ch, []
        self.out = {"name": name, "note": note,
                    "params": {"T": ch.p.T, "W": ch.p.W, "k": ch.p.k, "d": ch.p.d},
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
                step["pre_fork_rules"] = f"rejected: {e}"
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
    owner = T.challenge(sb, d_b, tx_a, d_a, a_a, [TxOut(T.AMT, T.DEST_A)], T.CAR_A)
    assert r.attempt("owner E3 challenge of E (lower bound)", owner)
    rescue_ch = T.challenge(sb, d_b, rescue, None, a_r, [TxOut(60_000, T.DEST_A), TxOut(39_000, T.SPK)], T.CAR_A)
    assert r.attempt("rescue (E1) challenge of the same E; conflicts with the owner's E3 challenge", rescue_ch)
    ch.mine([owner])
    r.attempt("rescue challenge after the owner's challenge was mined", rescue_ch, single=True)
    S.append(r.out)
    walk = {"tx_a": tx_a, "d_a": d_a, "a_a": a_a, "sb": sb, "d_b": d_b, "a_b": a_b, "owner": owner,
            "rescue": rescue, "a_r": a_r, "rescue_ch": rescue_ch}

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
    badsig.vin[1].witness = [bytes(sig), badsig.vin[1].witness[1]]
    r.attempt("lowest-index carrier's signature invalid: no fallback", badsig, single=True)
    moved = tx.copy()
    moved.vin[2].witness = moved.vin[2].witness[:1] + [bundle([(0, EV_NONE, e5_payload(0, T.DEST_B))])]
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

    ch = T.chain(p=Params(T=None, W=20, k=20, d=0))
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

    return S, walk, forged_steps, collision_steps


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
    S, w, forged_steps, collision_steps = scenarios()
    batching, adversarial = static_vectors()

    def desc(d):
        return {"U": {"txid_internal": d.txid.hex(), "vout": d.vout}, "amount": d.amount,
                "prev_spk": d.prev_spk.hex(), "class": d.cls, "dest_spk": d.dest_spk.hex(),
                "declared_bound": d.commit_h, "serialized": d.ser().hex(), "escrow_spk": d.spk().hex()}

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
               "descriptor_of_E": desc(w["d_b"]), "alice_challenge": w["owner"].ser().hex()}
    walk_e1 = {"rescue_committed_before_T": w["rescue"].ser().hex(), "rescue_change_list": list(T.dchange(w["rescue"])),
               "anchor_height": w["a_r"].height, "rescue_challenge": w["rescue_ch"].ser().hex(),
               "outputs_reproduced": ["60,000 to DEST_A", "39,000 to U's script"], "fee_from_E": 1_000}

    must = [s for s in forged_steps if "attempt" in s] + [s for s in collision_steps if "attempt" in s]
    return {"spec": "ES8 revision 8.4",
            "keys": {"U_privkey": "11" * 32, "carrier_A_privkey": "aa" * 32, "carrier_B_privkey": "bb" * 32},
            "scenarios": S,
            "must_reproduce": [{"scenario": n, "attempt": s["attempt"], "txid": s["txid"], "expect": s["expect"],
                                **({"reason": s["reason"]} if s["expect"] == "invalid" else {"fee": s["fee"]})}
                               for n, steps in (("forged_carrier_prevouts", forged_steps), ("destination_collision", collision_steps))
                               for s in steps if "attempt" in s],
            "leaf_preimage": leaf_preimage,
            "walkthrough_E3_U_to_E": walk_e3, "walkthrough_E1_rescue_with_fee": walk_e1,
            "batching": batching, "batching_adversarial": adversarial}


if __name__ == "__main__":
    out = run()
    with open("es8_vectors.json", "w") as f:
        json.dump(out, f, indent=1)
    n = sum(1 for s in out["scenarios"] for st in s["steps"] if "attempt" in st)
    single = sum(1 for s in out["scenarios"] for st in s["steps"] if st.get("single_violation"))
    print(len(out["scenarios"]), "scenarios,", n, "attempts,", single, "single-violation rejections")
