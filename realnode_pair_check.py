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

v2.5 and v2.5.1 add: ordinary spends with a high S, which consensus accepts and the new rules
accept too (P2PK and P2PKH from v2.5; P2WPKH and a P2WSH 2-of-2 from v2.5.1, the claim that
v2.5.1 rests on); a direct pair with a high S, which the new rules refuse (PAIR.HIGH_S) and an
unmodified node accepts; and an assembler's whole-transaction leaf around an owner's 0x83 pair,
with a genuinely signed carrier, whose challenge the new rules refuse (EV.U_SIGHASH, revision
8.5.2) and an unmodified node accepts. Each step records what the new rules are expected to do.

After the review of the real-node run: the same leaf shape with U signed SIGHASH_ALL and the
committed carrier's signature zeroed, whose challenge the new rules refuse only for the carrier
signature (CHAL.CARRIER_SIGNATURE, revision 8.5.2) and an unmodified node accepts. A twin leaf with
a genuine carrier signature is anchored in the same block, and its challenge is validated under
the new rules (not mined) as the positive control. The script exits 1 if any step's new-rules
outcome differs from the expected one, a refusal included whose reason identifier is not the
expected one, or if the positive control is not accepted.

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
                 p2pk, p2pkh, p2wpkh, p2wsh, pair_challenge_payload, pair_leaf, pair_payload, sign_e0, sign_p2pk,
                 sign_p2pkh, sign_p2wpkh, sign_p2wsh_sig, der_rs, SECP_N, reason_id)
from realnode_check import RPC, RPCPORT, desc

K = {n: PrivateKey(bytes([b]) * 32) for n, b in (("P1", 0x41), ("P2", 0x42), ("P3", 0x43), ("P4", 0x44),
                                                  ("P5", 0x45), ("P6", 0x46), ("H2", 0x47),
                                                  ("H3", 0x48), ("P7", 0x49), ("H4", 0x4a),
                                                  ("P8", 0x4c), ("H5", 0x4d), ("P9", 0x4e), ("PA", 0x4f),
                                                  ("PB", 0x54))}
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


# v2.5.1: segwit v0 coins spent with a high S
KW, KM1, KM2, KPQ = (PrivateKey(bytes([b]) * 32) for b in (0x50, 0x51, 0x52, 0x53))
MS = b"\x52" + b"\x21" + KM1.public_key.format() + b"\x21" + KM2.public_key.format() + b"\x52\xae"   # 2-of-2
SEG = {"W1": p2wpkh(KW.public_key.format()), "M1": p2wsh(MS)}


def high_s(der_sig_with_type: bytes) -> bytes:
    """The same signature with S replaced by n - S (still valid under consensus)."""
    r, s_ = der_rs(der_sig_with_type[:-1])
    s_ = SECP_N - s_

    def enc(v):
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        return b"\x02" + bytes([len(b) + (b[0] >= 0x80)]) + (b"\x00" if b[0] >= 0x80 else b"") + b
    body = enc(r) + enc(s_)
    out = b"\x30" + bytes([len(body)]) + body + der_sig_with_type[-1:]
    assert der_rs(out[:-1])[1] > SECP_N // 2
    return out


def high_s_scriptsig(ss: bytes) -> bytes:
    sig = ss[1:1 + ss[0]]
    hi = high_s(sig)
    return bytes([len(hi)]) + hi + ss[1 + ss[0]:]


def run(backend):
    be, results = backend, []
    coins = {n: be.fund(s) + (s,) for n, s in list(SPKS.items()) + list(SEG.items())}
    cars = {}
    for key, tag in ((CAR_A, "A"), (CAR_B, "B")):
        for i in range(12):
            op, amt, h = be.fund(e0_standin(key))
            cars[f"{tag}{i}"] = (op, amt, e0_standin(key), key)
    be.empty(100)
    tip = be.height()
    p = Params(T=tip + 14, W=30, k=2)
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

    def mine(label, txs, new_rules=True, expect="accepted"):
        sync()
        h = n.height + 1
        new, why = "n/a", None
        if new_rules:
            try:
                for t in txs:
                    n.validate(t, h)
                new = "accepted"
            except Invalid as e:
                new, why = f"rejected: {e}", reason_id(e)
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
        results.append({"step": label, "height": h, "new_rules": new, "new_rules_reason": why,
                        "new_rules_expected": expect,
                        "unmodified_core": old,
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
    for x in ("P4", "H2", "P5", "P6", "H3", "P9"):
        t = Tx([TxIn(*coins[x][0])], [TxOut(amt(x) - 1_000, DEST_A)])
        sign_u(t, 0, x, 0x83)
        solo[x] = t
    solo["P9"].vin[0].script_sig = high_s_scriptsig(solo["P9"].vin[0].script_sig)   # v2.5: a high-S pair
    names = ("P1", "P2", "P3", "P4", "H2", "P5", "P6", "H3", "P9")
    leaves = [pair_leaf(batch_tpl, j, (amt(x), SPKS[x])) for j, x in enumerate(("P1", "P2", "P3"))] + \
             [pair_leaf(solo[x], 0, (amt(x), SPKS[x])) for x in names[3:]]
    proofs = anchor(leaves, f"commitment transaction: {len(leaves)} pair leaves under one root")
    pf = dict(zip(names, proofs))

    # v2.5 / 8.5.2: an assembler holding owner PA's 0x83 pair builds a whole-transaction leaf around
    # it: PA's output (to PA's post-quantum key) declared as carrier change, PA's amount to itself.
    # The carrier is genuinely signed over its declared prevout, so only U's hash type is wrong.
    owner_pq = e0_standin(KPQ)
    attacker = p2wpkh(PrivateKey(b"\xaa" * 32).public_key.format())
    tpa = Tx([TxIn(*coins["PA"][0])], [TxOut(amt("PA") - 1_000, owner_pq)])
    sign_u(tpa, 0, "PA", 0x83)
    asm = Tx([TxIn(*coins["PA"][0], script_sig=tpa.vin[0].script_sig), TxIn(b"\x99" * 32, 0, witness=[b""])],
             [tpa.vout[0], TxOut(amt("PA"), attacker)])
    asm_other = [(amt("PA"), owner_pq)]
    sign_e0(asm, 1, KPQ, [(amt("PA"), SPKS["PA"])] + asm_other)
    asm_a = anchor([commit_leaf(asm, [(amt("PA"), SPKS["PA"])] + asm_other, (0,))],
                   "commitment transaction: the assembler's whole-transaction leaf")[0]

    # 8.5.2: the same shape for PB with U signed SIGHASH_ALL (so U's hash type is right) and the
    # committed carrier's signature zeroed; and its twin with a genuine carrier signature
    pb_other = [(amt("PB"), owner_pq)]
    pb_prev = [(amt("PB"), SPKS["PB"])] + pb_other

    def pb_leaf_tx(genuine):
        t = Tx([TxIn(*coins["PB"][0]), TxIn(b"\x98" * 32, 0, witness=[b""])],
               [TxOut(amt("PB") - 1_000, owner_pq), TxOut(amt("PB"), attacker)])
        sign_u(t, 0, "PB", 1)
        if genuine:
            sign_e0(t, 1, KPQ, pb_prev)
        else:
            t.vin[1].witness = [b"\x00" * 64]
        return t
    pb_bad, pb_good = pb_leaf_tx(False), pb_leaf_tx(True)
    pb_a_bad, pb_a_good = anchor([commit_leaf(pb_bad, pb_prev, (0,)), commit_leaf(pb_good, pb_prev, (0,))],
                                 "commitment transaction: a leaf with a zeroed carrier signature, and its twin")

    early = Tx([TxIn(*coins["P2"][0])], [TxOut(amt("P2") - 500, DEST_B)])
    sign_u(early, 0, "P2")
    mine("owner 2 spends P2 early, before T (ordinary, SIGHASH_ALL)", [early])

    for x, label in (("P7", "ordinary P2PK spend signed 0x83, before T"), ("H4", "ordinary P2PKH spend signed 0x83, before T")):
        o83 = Tx([TxIn(*coins[x][0])], [TxOut(amt(x) - 500, DEST_B)])
        sign_u(o83, 0, x, 0x83)
        mine(label, [o83])

    # v2.5 and v2.5.1: ordinary spends with a high S, which consensus accepts
    o8 = Tx([TxIn(*coins["P8"][0])], [TxOut(amt("P8") - 500, DEST_B)])
    sign_u(o8, 0, "P8")
    o8.vin[0].script_sig = high_s_scriptsig(o8.vin[0].script_sig)
    mine("ordinary P2PK spend with a high S (v2.5)", [o8])
    o5 = Tx([TxIn(*coins["H5"][0])], [TxOut(amt("H5") - 500, DEST_B)])
    sign_u(o5, 0, "H5")
    o5.vin[0].script_sig = high_s_scriptsig(o5.vin[0].script_sig)
    mine("ordinary P2PKH spend with a high S (v2.5)", [o5])
    ow = Tx([TxIn(*coins["W1"][0])], [TxOut(amt("W1") - 500, DEST_B)])
    sign_p2wpkh(ow, 0, KW, amt("W1"))
    ow.vin[0].witness[0] = high_s(ow.vin[0].witness[0])
    mine("ordinary P2WPKH spend with a high S (v2.5.1)", [ow])
    om = Tx([TxIn(*coins["M1"][0])], [TxOut(amt("M1") - 500, DEST_B)])
    om.vin[0].witness = [b""] + [high_s(sign_p2wsh_sig(om, 0, k, MS, amt("M1"))) for k in (KM1, KM2)] + [MS]
    mine("ordinary P2WSH 2-of-2 spend, both signatures with a high S (v2.5.1)", [om])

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

    # ---- v2.5: a direct pair with a high S is refused by the new rules; consensus accepts it
    c_op, c_amt, c_spk, c_key = take("A")
    h9 = Tx([TxIn(*coins["P9"][0], script_sig=solo["P9"].vin[0].script_sig), TxIn(*c_op)],
            [solo["P9"].vout[0], TxOut(c_amt - 1_000, c_spk)])
    sign_e0(h9, 1, c_key, [(amt("P9"), SPKS["P9"]), (c_amt, c_spk)])
    mine("direct pair whose signature has a high S (0x04, v2.5)",
         [with_bundle(h9, 1, [(0, EV_PAIR, pair_payload(pf["P9"]))])], expect="rejected (PAIR.HIGH_S)")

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

    # ---- 8.5.2: the assembler's challenge of a thief's E5 escrow of PA, through its own leaf
    tpa_e, dpa = e5("PA")
    mine("thief's E5 escrow of PA (P2PK)", [tpa_e])
    wa = escrow_ev(EV_CHALLENGE, challenge_payload(dpa, asm, None, asm_other, asm_a, (0,)))
    mine("assembler's challenge through its whole-transaction leaf, U signed 0x83 (8.5.2)",
         [Tx([TxIn(tpa_e.txid, 0, witness=[wa])], [TxOut(amt("PA"), attacker)])], expect="rejected (EV.U_SIGHASH)")

    # ---- 8.5.2: a challenge through the leaf whose committed carrier signature is zeroed
    tpb_e, dpb = e5("PB")
    mine("thief's E5 escrow of PB (P2PK)", [tpb_e])

    def pb_challenge(leaf_tx, a):
        w = escrow_ev(EV_CHALLENGE, challenge_payload(dpb, leaf_tx, None, pb_other, a, (0,)))
        return Tx([TxIn(tpb_e.txid, 0, witness=[w])], [TxOut(amt("PB"), attacker)])
    sync()
    try:
        n.validate(pb_challenge(pb_good, pb_a_good), n.height + 1)
        control = "accepted"
    except Invalid as e:
        control = f"rejected: {e}"
    print(f"{'  positive control (not mined): the twin with a genuine carrier signature':62} new rules: {control}")
    mine("challenge through a leaf whose committed carrier signature is zeroed, U signed ALL (8.5.2)",
         [pb_challenge(pb_bad, pb_a_bad)], expect="rejected (CHAL.CARRIER_SIGNATURE)")
    results[-1]["positive_control_genuine_carrier"] = control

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
    def as_expected(r):
        """Core accepted, and the new rules gave exactly the expected outcome: accepted, or refused
        with the expected reason identifier; a positive control on the step must be accepted."""
        if r["unmodified_core"] != "accepted":
            return False
        if r.get("positive_control_genuine_carrier", "accepted") != "accepted":
            return False
        if r["new_rules_expected"] == "accepted":
            return r["new_rules"] == "accepted"
        return r["new_rules_expected"] == f"rejected ({r['new_rules_reason']})"
    skipped = [r for r in results if r["new_rules"] == "n/a"]
    both = [r for r in results if r not in skipped and as_expected(r) and r["new_rules"] == "accepted"]
    tight = [r for r in results if r not in skipped and as_expected(r) and r["new_rules"] != "accepted"]
    unexpected = [r for r in results if r not in skipped and not as_expected(r)]
    print(f"{len(both)}/{len(results)} steps accepted by both; {len(tight)} refused by the new rules as expected and accepted by "
          f"unmodified Core (the rules only tighten); {len(skipped)} not checked under the new rules; "
          f"{len(unexpected)} unexpected" + (f": {[r['step'] for r in unexpected]}" if unexpected else ""))
    if unexpected:
        print("FAILED: a step's new-rules outcome differs from the expected one")
    print(f"per-step txids, raw transactions, block hashes and raw blocks"
          + ("" if headers is None else f", and {len(headers)} raw headers for heights {lo}..{lo + len(headers) - 1}") + f": {name}")
    return out, bool(unexpected)


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv)[1] else 0)
