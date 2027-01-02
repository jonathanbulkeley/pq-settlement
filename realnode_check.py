"""Real-node check: do unmodified Bitcoin Core nodes accept blocks containing ES8 transactions?
Written for revision 7; later revisions add steps, and the last run was for revision 8.5.2.

(Revision 8.4 adds step 6: an unnamed escrow-form output, which the new rules reject
and an unmodified node accepts. Revision 8.5: Alice's E3 challenge pays a 0x13 re-escrow with
E's settlement height, which is then settled at that height; and step 7, an E5 escrow whose
destination has escrow form (8.5.1), which the new rules reject and an unmodified node accepts.
Revision 8.5.2 only refuses transactions (carrier signatures in a challenge, U signed
SIGHASH_ALL in whole-transaction evidence); every accepted step here meets it, and its refusals
are pinned by the vectors. Revision 8.6 adds steps 1b, 1c and 8 to 11: P2TR script-path spends
of SHRINCS leaves. An unmodified node treats the SHRINCS opcodes as OP_SUCCESS, so it accepts
every such leaf; the steps show that the 8.6 rules accept a qualifying leaf without evidence,
escrow a non-qualifying one, and only refuse what that node accepts.)

Runs an unmodified Bitcoin Core v32.1 node (regtest) and, for each step of the scenario:
  1. builds the transaction with es8.py from real coins on that chain,
  2. validates it under the new rules with an es8 Node that mirrors the chain's UTXOs and
     header merkle roots,
  3. mines it with `generateblock`, which applies Core's consensus checks (not relay policy).
It also submits the revision 5 layout (evidence appended to a P2WPKH witness) to show that
the unmodified node rejects it.

Usage: python3 realnode_check.py /path/to/unmodified/bitcoind
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

from secp import PrivateKey

from es8 import (CLASS_E3, CLASS_E5, CLASS_R, EV_COMMIT, EV_NONE, EV_RESCUE, EV_SETTLE, EV_TAG,
                 AnchorProof, Coin, Descriptor, Invalid, Node, Params, Tx, TxIn, TxOut, bundle,
                 challenge_payload, commit_leaf, e0_standin, e1_payload, e3_payload, e5_payload,
                 escrow_ev, merkle_branch, op_return, p2pkh, p2wpkh, sign_e0, sign_p2pkh,
                 sign_p2wpkh, varbytes, EV_CHALLENGE, TAPLEAF_C2, p2tr_scripts, shrincs_key,
                 shrincs363_sig_size, sign_tapscript)

ALICE = PrivateKey(bytes.fromhex("11" * 32))
CAR_A, CAR_B = PrivateKey(bytes.fromhex("aa" * 32)), PrivateKey(bytes.fromhex("bb" * 32))
DEST_A = p2wpkh(PrivateKey(bytes.fromhex("22" * 32)).public_key.format())
DEST_B = p2wpkh(PrivateKey(bytes.fromhex("33" * 32)).public_key.format())
SPK = p2wpkh(ALICE.public_key.format())
PKH = p2pkh(ALICE.public_key.format())
RPCPORT = 18665

# revision 8.6: P2TR outputs with one SHRINCS leaf, the same leaves as test_es8.py; under the 8.8
# draft the leaves are leaf version 0xc2 (Hashstone), which an unmodified node treats as an unknown
# leaf version and accepts, and the carriers are P2MR outputs, an unknown witness version to it
SH_INT = PrivateKey(bytes.fromhex("47" * 32))      # internal key of the P2TR outputs
SH_KEY = PrivateKey(bytes.fromhex("58" * 32))      # seeds the owner's SHRINCS key
PUSH_SK = b"\x30" + shrincs_key(SH_KEY)
L1 = PUSH_SK + b"\xad" + b"\x51"                                     # CHECKSIGVERIFY, qualifies: E0 after T
L5 = PUSH_SK + b"\xac" + b"\x75\x51"                                 # CHECKSIG, result dropped: elliptic-curve
TR_L1, _, (CB_L1,) = p2tr_scripts(SH_INT, [L1], TAPLEAF_C2)
TR_L5, _, (CB_L5,) = p2tr_scripts(SH_INT, [L5], TAPLEAF_C2)
BAD_SHR = b"\xfe" + b"\x00" * (shrincs363_sig_size(0xFE) - 1)         # right length, not a valid signature


class RPC:
    def __init__(self, datadir):
        self.datadir = datadir

    def __call__(self, method, *params):
        cookie = open(os.path.join(self.datadir, "regtest", ".cookie")).read().strip()
        req = urllib.request.Request(
            f"http://127.0.0.1:{RPCPORT}/",
            data=json.dumps({"jsonrpc": "1.0", "id": 1, "method": method, "params": list(params)}).encode(),
            headers={"Authorization": "Basic " + base64.b64encode(cookie.encode()).decode(),
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                out = json.loads(r.read())
        except urllib.error.HTTPError as e:
            out = json.loads(e.read())
        if out.get("error"):
            raise RuntimeError(out["error"]["message"])
        return out["result"]


def desc(rpc, spk):
    return rpc("getdescriptorinfo", f"raw({spk.hex()})")["descriptor"]


def main(bitcoind):
    datadir = tempfile.mkdtemp(prefix="es8rn_")
    proc = subprocess.Popen([bitcoind, "-regtest", f"-datadir={datadir}", "-server", "-listen=0",
                             f"-rpcport={RPCPORT}", "-txindex=0", "-printtoconsole=0"])
    rpc = RPC(datadir)
    results = []
    try:
        for _ in range(60):
            try:
                rpc("getblockcount")
                break
            except Exception:
                time.sleep(1)
        version = rpc("getnetworkinfo")["subversion"]

        # funding: one coinbase per script, then maturity
        scripts = [("U_e3", SPK), ("U_rescue", SPK), ("U_e5", PKH), ("U_dest", SPK)] + \
                  [("tr_bad", TR_L1), ("tr_q", TR_L1), ("tr_nq", TR_L5), ("tr_nq2", TR_L5), ("tr_e1", TR_L5)] + \
                  [(f"carA{i}", e0_standin(CAR_A)) for i in range(6)] + \
                  [(f"carB{i}", e0_standin(CAR_B)) for i in range(6)]
        coins = {}
        for name, spk in scripts:
            bh = rpc("generatetodescriptor", 1, desc(rpc, spk))[0]
            cb = rpc("getblock", bh, 2)["tx"][0]
            coins[name] = ((bytes.fromhex(cb["txid"])[::-1], 0), round(cb["vout"][0]["value"] * 1e8), spk,
                           rpc("getblock", bh)["height"])
        rpc("generatetodescriptor", 100, desc(rpc, b"\x51"))

        tip = rpc("getblockcount")
        p = Params(T=tip + 6, W=4, k=2)
        n = Node(p)
        for name, (op, amt, spk, h) in coins.items():
            n.utxos[op] = Coin(amt, spk, h)

        def sync_headers():
            for h in range(0, rpc("getblockcount") + 1):
                if h not in n.headers:
                    hh = rpc("getblockhash", h)
                    n.headers[h] = (bytes.fromhex(rpc("getblockheader", hh)["merkleroot"])[::-1], False)
            n.height = rpc("getblockcount")

        def mine(label, txs, expect_new_rules=True):
            sync_headers()
            h = n.height + 1
            new = "n/a"
            if expect_new_rules is not None:
                try:
                    for t in txs:
                        n.validate(t, h)
                    new = "accepted"
                except Invalid as e:
                    new = f"rejected: {e}"
            try:
                bh = rpc("generateblock", desc(rpc, b"\x51"), [t.ser().hex() for t in txs])["hash"]
                old = "accepted"
                for t in txs:
                    for i in t.vin:
                        n.utxos.pop((i.txid, i.vout), None)
                    for j, o in enumerate(t.vout):
                        n.utxos[(t.txid, j)] = Coin(o.value, o.spk, h)
            except RuntimeError as e:
                old, bh = f"rejected: {e}", None
            results.append({"step": label, "height": h, "new_rules": new, "unmodified_core": old})
            print(f"{label:58} new rules: {new:10} unmodified Core: {old}")
            sync_headers()
            return bh

        def anchor(leaf, car):
            op, amt, spk, _ = car
            ctx = Tx([TxIn(*op)], [TxOut(0, op_return(leaf)), TxOut(amt - 1_000, spk)])
            key = CAR_A if spk == e0_standin(CAR_A) else CAR_B
            sign_e0(ctx, 0, key, [(amt, spk)])
            bh = mine("commitment transaction (OP_RETURN leaf)", [ctx])
            blk = rpc("getblock", bh)
            txids = [bytes.fromhex(x)[::-1] for x in blk["tx"]]
            pos = txids.index(ctx.txid)
            return AnchorProof(blk["height"], ctx.ser(witness=False), 0, (), 0,
                               merkle_branch(txids, pos), pos)

        def car(name):
            op, amt, spk, h = coins[name]
            return op, amt, spk, h

        def escrowing(u, cls, dest, bound, carname, key=ALICE, fee=1_000):
            uop, uamt, uspk, _ = car(u)
            cop, camt, cspk, _ = car(carname)
            d = Descriptor(uop[0], uop[1], uamt, uspk, cls, dest, bound)
            tx = Tx([TxIn(*uop), TxIn(*cop)], [TxOut(uamt, d.spk()), TxOut(camt - fee, cspk)])
            if uspk == PKH:
                sign_p2pkh(tx, 0, key)
            else:
                sign_p2wpkh(tx, 0, key, uamt)
            ck = CAR_A if cspk == e0_standin(CAR_A) else CAR_B
            sign_e0(tx, 1, ck, [(uamt, uspk), (camt, cspk)])
            return tx, d

        def with_bundle(tx, entries):
            t = tx.copy()
            t.vin[1].witness = [t.vin[1].witness[0], bundle(entries)] + t.vin[1].witness[2:]
            return t

        # 0. revision 5 layout: evidence appended to a P2WPKH witness, before the trigger
        uop, uamt, uspk, _ = car("U_e3")
        bad = Tx([TxIn(*uop)], [TxOut(uamt - 1_000, DEST_B)])
        sign_p2wpkh(bad, 0, ALICE, uamt)
        bad.vin[0].witness.append(EV_TAG + b"\x01\x00" + e5_payload(0, DEST_B))
        mine("revision 5 layout (extra item in a P2WPKH witness)", [bad], expect_new_rules=None)

        # 1. pre-trigger rescue for U_rescue, anchored before T
        rop, ramt, rspk, _ = car("U_rescue")
        cop, camt, cspk, _ = car("carA0")
        rescue = Tx([TxIn(*rop), TxIn(*cop)],
                    [TxOut(ramt - 1_000, DEST_A), TxOut(camt - 300, cspk)])
        sign_p2wpkh(rescue, 0, ALICE, ramt)
        sign_e0(rescue, 1, CAR_A, [(ramt, rspk), (camt, cspk)])
        a_r = anchor(commit_leaf(rescue, [(ramt, rspk), (camt, cspk)], (1,)), car("carA1"))

        def tr_spend(u, script, cb, stack, outs, extra=()):
            """A script-path spend of coin u at input 0; stack: builders for the initial stack."""
            uop, uamt, uspk, _ = car(u)
            ins, prev = [TxIn(*uop)], [(uamt, uspk)]
            for name in extra:
                cop, camt, cspk, _ = car(name)
                ins.append(TxIn(*cop))
                prev.append((camt, cspk))
            tx = Tx(ins, outs)
            tx.vin[0].witness = [f(tx, prev) for f in stack] + [script, cb]
            return tx, prev

        def shr(script):
            return lambda tx, prev: sign_tapscript(tx, 0, SH_KEY, prev, script, 0, shrincs=True,
                                                   leaf_version=TAPLEAF_C2)

        # 1b. revision 8.6: a SHRINCS leaf with a well-formed but invalid signature, before T.
        # The SHRINCS rules apply from activation, so the new rules reject it; an unmodified node
        # reads the opcode as OP_SUCCESS and accepts it, so the rule only tightens.
        uamt = car("tr_bad")[1]
        tb, _ = tr_spend("tr_bad", L1, CB_L1, [lambda tx, prev: BAD_SHR], [TxOut(uamt - 1_000, DEST_B)])
        mine("invalid SHRINCS signature in a P2TR leaf, before T (8.6)", [tb])

        # 1c. revision 8.6: a pre-trigger rescue whose U is spent through a non-qualifying SHRINCS
        # leaf, anchored before T; step 11 broadcasts it after T with its E1 bundle.
        uamt, camt = car("tr_e1")[1], car("carA4")[1]
        r6, prev6 = tr_spend("tr_e1", L5, CB_L5, [shr(L5)],
                             [TxOut(uamt - 1_000, DEST_A), TxOut(camt - 300, e0_standin(CAR_A))], ["carA4"])
        sign_e0(r6, 1, CAR_A, prev6)
        a_r6 = anchor(commit_leaf(r6, prev6, (1,)), car("carA5"))

        # 2. reach the trigger, then commitments by Alice and Bob for U_e3
        while rpc("getblockcount") < p.T - 1:
            rpc("generatetodescriptor", 1, desc(rpc, b"\x51"))
        sync_headers()
        tx_a, d_a = escrowing("U_e3", CLASS_E3, DEST_A, n.height + 1, "carA2")
        a_a = anchor(commit_leaf(tx_a, [car("U_e3")[1:3], car("carA2")[1:3]], (1,)), car("carA3"))
        tx_b, d_b = escrowing("U_e3", CLASS_E3, DEST_B, n.height + 1, "carB0")
        a_b = anchor(commit_leaf(tx_b, [car("U_e3")[1:3], car("carB0")[1:3]], (1,)), car("carB1"))
        while rpc("getblockcount") < a_b.height + p.k - 1:
            rpc("generatetodescriptor", 1, desc(rpc, b"\x51"))

        # 3. Bob's E3 spend of U creates E; Alice's older bound reclaims E
        sb = with_bundle(tx_b, [(0, EV_COMMIT, e3_payload(0, DEST_B, d_b.commit_h, a_b, (1,)))])
        mine("Bob's E3 spend of U (carrier bundle), creating E", [sb])
        # revision 8: a presenter who forges the carrier prevout misses the anchored leaf
        # revision 8.5: the challenge pays a 0x13 re-escrow to Alice's destination, with E's settlement height
        s_e = n.utxos[(sb.txid, 0)].height + p.W
        rd = Descriptor(d_b.txid, d_b.vout, d_b.amount, d_b.prev_spk, CLASS_R, d_a.dest_spk, d_a.commit_h, s_e)
        wf = escrow_ev(EV_CHALLENGE, challenge_payload(d_b, tx_a, d_a, [(car("carA2")[1] * 2, e0_standin(CAR_A))], a_a, (1,)))
        try:
            n.validate(Tx([TxIn(sb.txid, 0, witness=[wf])], [TxOut(d_b.amount, rd.spk())]), n.height + 1)
            fr = "accepted"
        except Invalid as e:
            fr = f"rejected: {e}"
        results.append({"step": "forged carrier prevout in Alice's challenge (not mined)", "new_rules": fr,
                        "unmodified_core": "not submitted"})
        print(f"{'forged carrier prevout in a challenge (not mined)':58} new rules: {fr}")
        w = escrow_ev(EV_CHALLENGE, challenge_payload(d_b, tx_a, d_a, [(car("carA2")[1], e0_standin(CAR_A))], a_a, (1,)))
        ch = Tx([TxIn(sb.txid, 0, witness=[w])], [TxOut(d_b.amount, rd.spk())])
        mine("Alice's E3 challenge spending E, paying a re-escrow (8.5)", [ch])

        # 3b. revision 8.5: the re-escrow settles to Alice at E's settlement height, not before
        while rpc("getblockcount") < s_e - 2:
            rpc("generatetodescriptor", 1, desc(rpc, b"\x51"))
        sr = Tx([TxIn(ch.txid, 0, witness=[escrow_ev(EV_SETTLE, varbytes(rd.ser()))])], [TxOut(rd.amount, rd.dest_spk)])
        sync_headers()
        try:
            n.validate(sr, n.height + 1)
            early = "accepted"
        except Invalid as e:
            early = f"rejected: {e}"
        results.append({"step": "re-escrow settled one block early (not mined)", "new_rules": early,
                        "unmodified_core": "not submitted"})
        print(f"{'re-escrow settled one block early (not mined)':58} new rules: {early}")
        rpc("generatetodescriptor", 1, desc(rpc, b"\x51"))
        mine("settlement of the re-escrow at E's settlement height (8.5)", [sr])

        # 4. E5 theft of a legacy P2PKH coin, then settlement after W
        t5, d5 = escrowing("U_e5", CLASS_E5, DEST_B, 0, "carB2")
        t5 = with_bundle(t5, [(0, EV_NONE, e5_payload(0, DEST_B))])
        mine("E5 theft of a legacy P2PKH coin (scriptSig untouched)", [t5])
        e = n.height
        while rpc("getblockcount") < e + p.W - 1:
            rpc("generatetodescriptor", 1, desc(rpc, b"\x51"))
        st = Tx([TxIn(t5.txid, 0, witness=[escrow_ev(EV_SETTLE, varbytes(d5.ser()))])],
                [TxOut(d5.amount, DEST_B)])
        mine("settlement of the E5 escrow after W", [st])


        # 5. the pre-trigger rescue, broadcast after the trigger with its E1 bundle
        mine("pre-trigger rescue broadcast after T (E1 bundle)",
             [with_bundle(rescue, [(0, EV_RESCUE, e1_payload(a_r, (1,)))])])

        # 6. revision 8.4: an escrow-form output no entry names, in a carrier-only transaction.
        # The new rules reject it; an unmodified node accepts it, so the rule only tightens.
        cop, camt, cspk, _ = car("carB3")
        fake = Descriptor(b"\x07" * 32, 0, 5_000, SPK, CLASS_E5, DEST_B, 0)
        un = Tx([TxIn(*cop)], [TxOut(5_000, fake.spk()), TxOut(camt - 6_000, cspk)])
        sign_e0(un, 0, CAR_B, [(camt, cspk)])
        mine("unnamed escrow-form output, carrier-only (revision 8.4)", [un])

        # 7. revision 8.5.1: an E5 escrow whose destination has escrow form. The new rules reject
        # it (DESC.DEST_ESCROW_FORM); an unmodified node accepts it, so the rule only tightens.
        bad_dest = Descriptor(b"\x08" * 32, 0, 5_000, SPK, CLASS_E5, DEST_B, 0).spk()
        t7, _ = escrowing("U_dest", CLASS_E5, bad_dest, 0, "carB4")
        t7 = with_bundle(t7, [(0, EV_NONE, e5_payload(0, bad_dest))])
        mine("E5 escrow whose destination has escrow form (8.5.1)", [t7])

        # 8. revision 8.6: a qualifying SHRINCS script-path spend after T is E0 and needs no evidence
        uamt = car("tr_q")[1]
        tq, _ = tr_spend("tr_q", L1, CB_L1, [shr(L1)], [TxOut(uamt - 1_000, DEST_A)])
        mine("qualifying SHRINCS script-path spend after T, no evidence (8.6: E0)", [tq])

        # 9. revision 8.6: a non-qualifying script-path spend after T is elliptic-curve. Without a
        # bundle the new rules reject it; an unmodified node accepts it, so the rule only tightens.
        uamt = car("tr_nq")[1]
        tn, _ = tr_spend("tr_nq", L5, CB_L5, [lambda tx, prev: b""], [TxOut(uamt - 1_000, DEST_B)])
        mine("non-qualifying script-path spend after T, no evidence (8.6)", [tn])

        # 10. revision 8.6: the same kind of spend with an E5 bundle goes into escrow
        uop, uamt, uspk, _ = car("tr_nq2")
        camt, cspk = car("carB5")[1], car("carB5")[2]
        d10 = Descriptor(uop[0], uop[1], uamt, uspk, CLASS_E5, DEST_B, 0)
        t10, prev10 = tr_spend("tr_nq2", L5, CB_L5, [lambda tx, prev: b""],
                               [TxOut(uamt, d10.spk()), TxOut(camt - 1_000, cspk)], ["carB5"])
        sign_e0(t10, 1, CAR_B, prev10)
        mine("non-qualifying script-path spend after T, E5 escrow (8.6)",
             [with_bundle(t10, [(0, EV_NONE, e5_payload(0, DEST_B))])])

        # 11. revision 8.6: the step 1c rescue after T. U in whole-transaction evidence must be spent
        # through the key path (EV.U_SCRIPT_PATH), so the new rules reject it; an unmodified node
        # accepts it, so the rule only tightens.
        mine("pre-trigger rescue with a script-path U, after T (8.6)",
             [with_bundle(r6, [(0, EV_RESCUE, e1_payload(a_r6, (1,)))])])
    finally:
        try:
            rpc("stop")
        except Exception:
            pass
        proc.wait(timeout=60)
        shutil.rmtree(datadir, ignore_errors=True)
    out = {"node": version, "results": results}
    with open("realnode_results.json", "w") as f:
        json.dump(out, f, indent=1)
    return out


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: python3 realnode_check.py /path/to/unmodified/bitcoind")
    main(sys.argv[1])
