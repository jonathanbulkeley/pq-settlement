"""Real-node check: do unmodified Bitcoin Core nodes accept blocks containing the ES8 revision 7
transactions?

(Revision 8.4 adds step 6: an unnamed escrow-form output, which the new rules reject
and an unmodified node accepts.)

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

from es8 import (CLASS_E3, CLASS_E5, EV_COMMIT, EV_NONE, EV_RESCUE, EV_SETTLE, EV_TAG,
                 AnchorProof, Coin, Descriptor, Invalid, Node, Params, Tx, TxIn, TxOut, bundle,
                 challenge_payload, commit_leaf, e0_standin, e1_payload, e3_payload, e5_payload,
                 escrow_ev, merkle_branch, op_return, p2pkh, p2wpkh, sign_e0, sign_p2pkh,
                 sign_p2wpkh, varbytes, EV_CHALLENGE)

ALICE = PrivateKey(bytes.fromhex("11" * 32))
CAR_A, CAR_B = PrivateKey(bytes.fromhex("aa" * 32)), PrivateKey(bytes.fromhex("bb" * 32))
DEST_A = p2wpkh(PrivateKey(bytes.fromhex("22" * 32)).public_key.format())
DEST_B = p2wpkh(PrivateKey(bytes.fromhex("33" * 32)).public_key.format())
SPK = p2wpkh(ALICE.public_key.format())
PKH = p2pkh(ALICE.public_key.format())
RPCPORT = 18665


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
        scripts = [("U_e3", SPK), ("U_rescue", SPK), ("U_e5", PKH)] + \
                  [(f"carA{i}", e0_standin(CAR_A)) for i in range(4)] + \
                  [(f"carB{i}", e0_standin(CAR_B)) for i in range(4)]
        coins = {}
        for name, spk in scripts:
            bh = rpc("generatetodescriptor", 1, desc(rpc, spk))[0]
            cb = rpc("getblock", bh, 2)["tx"][0]
            coins[name] = ((bytes.fromhex(cb["txid"])[::-1], 0), round(cb["vout"][0]["value"] * 1e8), spk,
                           rpc("getblock", bh)["height"])
        rpc("generatetodescriptor", 100, desc(rpc, b"\x51"))

        tip = rpc("getblockcount")
        p = Params(T=tip + 3, W=4, k=2)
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
            t.vin[1].witness = t.vin[1].witness[:1] + [bundle(entries)]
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
        wf = escrow_ev(EV_CHALLENGE, challenge_payload(d_b, tx_a, d_a, [(car("carA2")[1] * 2, e0_standin(CAR_A))], a_a, (1,)))
        try:
            n.validate(Tx([TxIn(sb.txid, 0, witness=[wf])], [TxOut(d_b.amount, DEST_A)]), n.height + 1)
            fr = "accepted"
        except Invalid as e:
            fr = f"rejected: {e}"
        results.append({"step": "forged carrier prevout in Alice's challenge (not mined)", "new_rules": fr,
                        "unmodified_core": "not submitted"})
        print(f"{'forged carrier prevout in a challenge (not mined)':58} new rules: {fr}")
        w = escrow_ev(EV_CHALLENGE, challenge_payload(d_b, tx_a, d_a, [(car("carA2")[1], e0_standin(CAR_A))], a_a, (1,)))
        ch = Tx([TxIn(sb.txid, 0, witness=[w])], [TxOut(d_b.amount, DEST_A)])
        mine("Alice's E3 challenge spending E", [ch])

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
