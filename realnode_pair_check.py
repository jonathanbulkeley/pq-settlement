"""DRAFT real-node check for per-pair E1 (ES8 §19): do unmodified Bitcoin Core nodes accept blocks
containing per-pair rescues and per-pair challenges?

An unmodified node does not know ES8's rules and cannot enforce them. This shows old-node
compatibility: every block the new rules accept is also accepted by an unmodified Core, mined with
`generateblock` (Core's consensus checks, not relay policy). Beside it, an es8 Node that mirrors
the chain's UTXOs and header merkle roots validates each transaction under the new rules.

Covered: a batch of P2PK pairs signed SIGHASH_SINGLE|ANYONECANPAY after one owner's early spend
(a carrier filling the gap); a P2PKH pair spent directly; ordinary P2PK and P2PKH spends signed
0x83, mined before T; pair challenges of a P2PK E5 escrow at the window's last height, of a P2PKH
E5 escrow, of an E3 escrow and of a 0x13 re-escrow.

Usage:
  python3 realnode_pair_check.py /path/to/unmodified/bitcoind   # against Core on regtest
  python3 realnode_pair_check.py --simulate                     # dry run of the new-rules side only
Writes realnode_pair_results.json (or realnode_pair_results_simulated.json).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

from secp import PrivateKey

from es8 import (CLASS_E3, CLASS_E5, CLASS_R, EV_CHALLENGE, EV_CHALLENGE_PAIR, EV_COMMIT, EV_NONE,
                 EV_PAIR, AnchorProof, Coin, Descriptor, Invalid, Node, Params, Tx, TxIn, TxOut,
                 agg_branch, agg_root, bundle, challenge_payload, commit_leaf, e0_standin, e3_payload,
                 e5_payload, escrow_ev, legacy_consensus_accepts, merkle_branch, merkle_root, op_return,
                 p2pk, p2pkh, p2wpkh, pair_challenge_payload, pair_leaf, pair_payload, sign_e0, sign_p2pk,
                 sign_p2pkh)
from realnode_check import RPC, RPCPORT, desc

K = {n: PrivateKey(bytes([b]) * 32) for n, b in (("P1", 0x41), ("P2", 0x42), ("P3", 0x43), ("P4", 0x44),
                                                  ("P5", 0x45), ("P6", 0x46), ("H2", 0x47),
                                                  ("H3", 0x48), ("P7", 0x49), ("H4", 0x4a))}
SPKS = {n: (p2pkh(k.public_key.format()) if n.startswith("H") else p2pk(k.public_key.format()))
        for n, k in K.items()}
CAR_A, CAR_B = PrivateKey(bytes.fromhex("aa" * 32)), PrivateKey(bytes.fromhex("bb" * 32))
DEST_A = p2wpkh(PrivateKey(bytes.fromhex("22" * 32)).public_key.format())
DEST_B = p2wpkh(PrivateKey(bytes.fromhex("33" * 32)).public_key.format())
OP_TRUE = b"\x51"


class Core:
    """Unmodified bitcoind on regtest."""

    def __init__(self, bitcoind):
        self.datadir = tempfile.mkdtemp(prefix="es8pair_")
        self.proc = subprocess.Popen([bitcoind, "-regtest", f"-datadir={self.datadir}", "-server",
                                      "-listen=0", f"-rpcport={RPCPORT}", "-txindex=0", "-printtoconsole=0"])
        self.rpc = RPC(self.datadir)
        for _ in range(60):
            try:
                self.rpc("getblockcount")
                break
            except Exception:
                time.sleep(1)
        self.version = self.rpc("getnetworkinfo")["subversion"]

    def fund(self, spk):
        bh = self.rpc("generatetodescriptor", 1, desc(self.rpc, spk))[0]
        cb = self.rpc("getblock", bh, 2)["tx"][0]
        return (bytes.fromhex(cb["txid"])[::-1], 0), round(cb["vout"][0]["value"] * 1e8), self.height()

    def empty(self, n):
        if n > 0:
            self.rpc("generatetodescriptor", n, desc(self.rpc, OP_TRUE))

    def block(self, txs, prevouts):
        bh = self.rpc("generateblock", desc(self.rpc, OP_TRUE), [t.ser().hex() for t in txs])["hash"]
        self.last_block = {"block_hash": bh, "block_hex": self.rpc("getblock", bh, 0)}
        return [bytes.fromhex(x)[::-1] for x in self.rpc("getblock", bh)["tx"]]

    def height(self):
        return self.rpc("getblockcount")

    def headers(self, lo, hi):
        """Raw 80-byte headers for heights lo..hi, so the whole span can be checked as one chain."""
        return {h: self.rpc("getblockheader", self.rpc("getblockhash", h), False) for h in range(lo, hi + 1)}

    def root(self, h):
        return bytes.fromhex(self.rpc("getblockheader", self.rpc("getblockhash", h))["merkleroot"])[::-1]

    def close(self):
        try:
            self.rpc("stop")
        except Exception:
            pass
        self.proc.wait(timeout=60)
        shutil.rmtree(self.datadir, ignore_errors=True)


class Sim:
    """A local stand-in for the dry run: blocks are a coinbase placeholder plus the given
    transactions; "old rules" are es8.legacy_consensus_accepts. Not a substitute for Core."""

    def __init__(self):
        self.blocks, self.version = [[b"\x00" * 32]], "simulated (no Core)"
        self.last_block = {"block_hash": None, "block_hex": None}

    def fund(self, spk):
        cb = Tx([TxIn(len(self.blocks).to_bytes(32, "little"), 0xffffffff)], [TxOut(50 * 10**8, spk)])
        self.blocks.append([cb.txid])
        return (cb.txid, 0), 50 * 10**8, self.height()

    def empty(self, n):
        for _ in range(n):
            self.blocks.append([len(self.blocks).to_bytes(32, "big")])

    def block(self, txs, prevouts):
        for t, pv in zip(txs, prevouts):
            try:
                legacy_consensus_accepts(t, pv)
            except Invalid as e:
                raise RuntimeError(f"pre-fork rules: {e}")
        ids = [len(self.blocks).to_bytes(32, "big")] + [t.txid for t in txs]
        self.blocks.append(ids)
        return ids

    def height(self):
        return len(self.blocks) - 1

    def headers(self, lo, hi):
        return None

    def root(self, h):
        return merkle_root(self.blocks[h])

    def close(self):
        pass


def run(backend):
    be, results = backend, []
    coins = {n: be.fund(s) + (s,) for n, s in SPKS.items()}
    cars = {}
    for key, tag in ((CAR_A, "A"), (CAR_B, "B")):
        for i in range(12):
            op, amt, h = be.fund(e0_standin(key))
            cars[f"{tag}{i}"] = (op, amt, e0_standin(key), key)
    be.empty(100)
    tip = be.height()
    p = Params(T=tip + 8, W=30, k=2)
    n = Node(p)
    for name, (op, amt, h, spk) in coins.items():
        n.utxos[op] = Coin(amt, spk, h)
    for op, amt, spk, key in cars.values():
        n.utxos[op] = Coin(amt, spk, 1)
    free_cars = {"A": [f"A{i}" for i in range(12)], "B": [f"B{i}" for i in range(12)]}

    def take(tag):
        return cars[free_cars[tag].pop(0)]

    def sync():
        for h in range(0, be.height() + 1):
            if h not in n.headers:
                n.headers[h] = (be.root(h), False)
        n.height = be.height()

    def mine(label, txs, new_rules=True):
        sync()
        h = n.height + 1
        new = "n/a"
        if new_rules:
            try:
                for t in txs:
                    n.validate(t, h)
                new = "accepted"
            except Invalid as e:
                new = f"rejected: {e}"
        pv = [[(n.utxos[(i.txid, i.vout)].amount, n.utxos[(i.txid, i.vout)].spk)
               if (i.txid, i.vout) in n.utxos else (0, b"") for i in t.vin] for t in txs]
        be.last_block = {"block_hash": None, "block_hex": None}
        try:
            ids = be.block(txs, pv)
            old = "accepted"
            for t in txs:
                for i in t.vin:
                    n.utxos.pop((i.txid, i.vout), None)
                for j, o in enumerate(t.vout):
                    n.utxos[(t.txid, j)] = Coin(o.value, o.spk, h)
        except RuntimeError as e:
            old, ids = f"rejected: {e}", None
        results.append({"step": label, "height": h, "new_rules": new, "unmodified_core": old,
                        "txids": [t.txid[::-1].hex() for t in txs],
                        "tx_hex": [t.ser().hex() for t in txs], **be.last_block})
        print(f"{label:62} new rules: {new:10} unmodified Core: {old}")
        sync()
        return ids

    def anchor(leaves, label):
        op, amt, spk, key = take("A")
        root = agg_root(leaves)
        ctx = Tx([TxIn(*op)], [TxOut(0, op_return(root)), TxOut(amt - 1_000, spk)])
        sign_e0(ctx, 0, key, [(amt, spk)])
        ids = mine(label, [ctx])
        h = n.height
        pos = ids.index(ctx.txid)
        br = merkle_branch(ids, pos)
        return [AnchorProof(h, ctx.ser(witness=False), 0, agg_branch(leaves, k) if len(leaves) > 1 else (),
                            k, br, pos) for k in range(len(leaves))]

    def sign_u(tx, j, name, ht=1):
        if name.startswith("H"):
            sign_p2pkh(tx, j, K[name], hash_type=ht)
        else:
            sign_p2pk(tx, j, K[name], SPKS[name], hash_type=ht)

    def amt(name):
        return coins[name][1]

    def with_bundle(tx, cidx, entries):
        t = tx.copy()
        t.vin[cidx].witness = t.vin[cidx].witness[:1] + [bundle(entries)]
        return t

    # ---- before T: owners sign SINGLE|ANYONECANPAY pairs, anchored under one root
    batch_tpl = Tx([TxIn(*coins[x][0]) for x in ("P1", "P2", "P3")],
                   [TxOut(amt(x) - 1_000, DEST_A) for x in ("P1", "P2", "P3")])
    for j, x in enumerate(("P1", "P2", "P3")):
        sign_u(batch_tpl, j, x, 0x83)
    solo = {}
    for x in ("P4", "H2", "P5", "P6", "H3"):
        t = Tx([TxIn(*coins[x][0])], [TxOut(amt(x) - 1_000, DEST_A)])
        sign_u(t, 0, x, 0x83)
        solo[x] = t
    leaves = [pair_leaf(batch_tpl, j, (amt(x), SPKS[x])) for j, x in enumerate(("P1", "P2", "P3"))] + \
             [pair_leaf(solo[x], 0, (amt(x), SPKS[x])) for x in ("P4", "H2", "P5", "P6", "H3")]
    proofs = anchor(leaves, "commitment transaction: 8 pair leaves under one root")
    pf = dict(zip(("P1", "P2", "P3", "P4", "H2", "P5", "P6", "H3"), proofs))

    early = Tx([TxIn(*coins["P2"][0])], [TxOut(amt("P2") - 500, DEST_B)])
    sign_u(early, 0, "P2")
    mine("owner 2 spends P2 early, before T (ordinary, SIGHASH_ALL)", [early])

    for x, label in (("P7", "ordinary P2PK spend signed 0x83, before T"), ("H4", "ordinary P2PKH spend signed 0x83, before T")):
        o83 = Tx([TxIn(*coins[x][0])], [TxOut(amt(x) - 500, DEST_B)])
        sign_u(o83, 0, x, 0x83)
        mine(label, [o83])

    be.empty(p.T - 1 - be.height())
    sync()

    # ---- after T: the batch of pairs 1 and 3, a carrier filling position 1
    f_op, f_amt, f_spk, f_key = take("A")
    b_op, b_amt, b_spk, b_key = take("A")
    batch = Tx([TxIn(*coins["P1"][0], script_sig=batch_tpl.vin[0].script_sig), TxIn(*f_op),
                TxIn(*coins["P3"][0], script_sig=batch_tpl.vin[2].script_sig), TxIn(*b_op)],
               [batch_tpl.vout[0], TxOut(f_amt, f_spk), batch_tpl.vout[2], TxOut(b_amt - 1_000, b_spk)])
    pv = [(amt("P1"), SPKS["P1"]), (f_amt, f_spk), (amt("P3"), SPKS["P3"]), (b_amt, b_spk)]
    sign_e0(batch, 1, f_key, pv)
    sign_e0(batch, 3, b_key, pv)
    batch = with_bundle(batch, 1, [(0, EV_PAIR, pair_payload(pf["P1"])), (2, EV_PAIR, pair_payload(pf["P3"]))])
    mine("batch of P2PK pairs 1 and 3 after owner 2's early spend (0x04)", [batch])

    # ---- a P2PKH pair spent directly
    c_op, c_amt, c_spk, c_key = take("A")
    h3 = Tx([TxIn(*coins["H3"][0], script_sig=solo["H3"].vin[0].script_sig), TxIn(*c_op)],
            [solo["H3"].vout[0], TxOut(c_amt - 1_000, c_spk)])
    sign_e0(h3, 1, c_key, [(amt("H3"), SPKS["H3"]), (c_amt, c_spk)])
    mine("P2PKH pair spent directly (0x04)", [with_bundle(h3, 1, [(0, EV_PAIR, pair_payload(pf["H3"]))])])

    # ---- E5 thefts of P4 (P2PK) and H2 (P2PKH), then pair challenges
    def e5(name):
        op, a_, spk, key = take("B")
        d = Descriptor(coins[name][0][0], coins[name][0][1], amt(name), SPKS[name], CLASS_E5, DEST_B, 0)
        t = Tx([TxIn(*coins[name][0]), TxIn(*op)], [TxOut(amt(name), d.spk()), TxOut(a_ - 1_000, spk)])
        sign_u(t, 0, name)
        sign_e0(t, 1, key, [(amt(name), SPKS[name]), (a_, spk)])
        return with_bundle(t, 1, [(0, EV_NONE, e5_payload(0, DEST_B))]), d

    def pair_ch(esc, idx, d, tpl, j, proof):
        w = escrow_ev(EV_CHALLENGE_PAIR, pair_challenge_payload(d, tpl, j, proof))
        return Tx([TxIn(esc.txid, idx, witness=[w])], [tpl.vout[j]])

    t4, d4 = e5("P4")
    mine("thief's E5 escrow of P4 (P2PK)", [t4])
    e4 = n.height
    th, dh = e5("H2")
    mine("thief's E5 escrow of H2 (P2PKH)", [th])
    mine("pair challenge of the P2PKH E5 escrow (0x12)", [pair_ch(th, 0, dh, solo["H2"], 0, pf["H2"])])

    # ---- E3 escrow of P5, and a 0x13 re-escrow of P6
    def e3_commit(name, bound, label):
        op, a_, spk, key = take("B")
        d = Descriptor(coins[name][0][0], coins[name][0][1], amt(name), SPKS[name], CLASS_E3, DEST_B, bound)
        t = Tx([TxIn(*coins[name][0]), TxIn(*op)], [TxOut(amt(name), d.spk()), TxOut(a_ - 1_000, spk)])
        sign_u(t, 0, name)
        sign_e0(t, 1, key, [(amt(name), SPKS[name]), (a_, spk)])
        leaf = commit_leaf(t, [(amt(name), SPKS[name]), (a_, spk)], (1,))
        return t, d, anchor([leaf], label)[0], (a_, spk)

    sync()
    t5, d5, a5, _ = e3_commit("P5", n.height + 1, "thief's E3 commitment for P5")
    sync()
    t6a, d6a, a6a, c6a = e3_commit("P6", n.height + 1, "thief's first E3 commitment for P6 (lower bound)")
    sync()
    t6b, d6b, a6b, _ = e3_commit("P6", n.height + 1, "thief's second E3 commitment for P6")
    be.empty(max(0, a6b.height + p.k - 1 - be.height()))
    s5 = with_bundle(t5, 1, [(0, EV_COMMIT, e3_payload(0, DEST_B, d5.commit_h, a5, (1,)))])
    mine("thief's E3 spend of P5, creating an E3 escrow", [s5])
    mine("pair challenge of the E3 escrow of P5 (0x12)", [pair_ch(s5, 0, d5, solo["P5"], 0, pf["P5"])])
    s6 = with_bundle(t6b, 1, [(0, EV_COMMIT, e3_payload(0, DEST_B, d6b.commit_h, a6b, (1,)))])
    mine("thief's E3 spend of P6 (second commitment)", [s6])
    s_h = n.height + p.W
    rd = Descriptor(d6b.txid, d6b.vout, d6b.amount, d6b.prev_spk, CLASS_R, d6a.dest_spk, d6a.commit_h, s_h)
    w = escrow_ev(EV_CHALLENGE, challenge_payload(d6b, t6a, d6a, [c6a], a6a, (1,)))
    c6 = Tx([TxIn(s6.txid, 0, witness=[w])], [TxOut(d6b.amount, rd.spk())])
    mine("thief's older E3 challenge of its own escrow: a 0x13 re-escrow", [c6])
    mine("pair challenge of the 0x13 re-escrow of P6 (0x12)", [pair_ch(c6, 0, rd, solo["P6"], 0, pf["P6"])])

    # ---- the P4 challenge at the window's last height, s - 1
    be.empty(max(0, e4 + p.W - 2 - be.height()))
    sync()
    assert n.height + 1 == e4 + p.W - 1, "the P4 challenge must be mined at s - 1"
    mine("pair challenge of the P2PK E5 escrow at its last height s - 1 (0x12)",
         [pair_ch(t4, 0, d4, solo["P4"], 0, pf["P4"])])
    return results


def main(argv):
    if len(argv) < 2:
        sys.exit("usage: python3 realnode_pair_check.py /path/to/unmodified/bitcoind | --simulate")
    simulated = argv[1] == "--simulate"
    be = Sim() if simulated else Core(argv[1])
    try:
        results = run(be)
        lo = min(r["height"] for r in results) - 1
        headers = be.headers(lo, be.height())
    finally:
        be.close()
    out = {"node": be.version, "results": results,
           "headers": None if headers is None else {str(h): x for h, x in headers.items()}}
    name = "realnode_pair_results_simulated.json" if simulated else "realnode_pair_results.json"
    with open(name, "w") as f:
        json.dump(out, f, indent=1)
    both = [r for r in results if r["new_rules"] == "accepted" and r["unmodified_core"] == "accepted"]
    skipped = [r for r in results if r["new_rules"] == "n/a"]
    rejected = [r for r in results if r not in both and r not in skipped]
    print(f"{len(both)}/{len(results)} steps accepted by both; {len(rejected)} rejected by either; {len(skipped)} not checked under the new rules"
          + (f"; rejected: {[r['step'] for r in rejected]}" if rejected else "")
          + (f"; not checked: {[r['step'] for r in skipped]}" if skipped else ""))
    print(f"per-step txids, raw transactions, block hashes and raw blocks"
          + ("" if headers is None else f", and {len(headers)} raw headers for heights {lo}..{lo + len(headers) - 1}") + f": {name}")
    return out


if __name__ == "__main__":
    main(sys.argv)
