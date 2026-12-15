"""ES8 byte-level prototype, revision 6: real serialized transactions for evidence-graded
settlement, with the evidence carried in a carrier (post-quantum) input so that every block
stays valid under the rules of nodes that have not upgraded.

Scope (stated so nothing is over-claimed):
  * Inputs spending U: P2WPKH, P2WSH, Taproot key path, legacy P2PKH and bare P2PK, each validated with
    its unchanged witness or scriptSig and unchanged signature hash.
  * Evidence: one bundle, the second witness item of a carrier input (a stand-in for the
    post-quantum output type, witness v4), with one entry per post-trigger elliptic-curve input.
  * Escrow outputs E (witness v3), challenges and settlement carry their evidence in E's own
    witness.
  * Not yet: E2, Taproot script path, segwit v0 sighash modes other than ALL, and a second
    independent implementation.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Optional

from secp import PrivateKey, PublicKey, PublicKeyXOnly, ecdsa_sign

# ------------------------------------------------------------------------- primitives


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def dsha256(b: bytes) -> bytes:
    return sha256(sha256(b))


def hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", sha256(b)).digest()


def tagged(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode())
    return sha256(t + t + msg)


def u32(n: int) -> bytes:
    return struct.pack("<I", n)


def u64(n: int) -> bytes:
    return struct.pack("<Q", n)


def compact(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + u32(n)
    return b"\xff" + u64(n)


def varbytes(b: bytes) -> bytes:
    return compact(len(b)) + b


class Invalid(Exception):
    pass


class Reader:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise Invalid("truncated")
        r = self.b[self.i:self.i + n]
        self.i += n
        return r

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def compact(self) -> int:
        f = self.take(1)[0]
        if f < 0xfd:
            return f
        if f == 0xfd:
            n = struct.unpack("<H", self.take(2))[0]
            lo = 0xfd
        elif f == 0xfe:
            n, lo = self.u32(), 0x10000
        else:
            n, lo = self.u64(), 0x100000000
        if n < lo:
            raise Invalid("non-canonical compact size")
        return n

    def var(self) -> bytes:
        return self.take(self.compact())

    def end(self):
        if self.i != len(self.b):
            raise Invalid("trailing bytes")


# ------------------------------------------------------------------------- transactions

@dataclass
class TxIn:
    txid: bytes            # 32 bytes, internal byte order
    vout: int
    script_sig: bytes = b""
    sequence: int = 0xfffffffd
    witness: list = field(default_factory=list)


@dataclass
class TxOut:
    value: int
    spk: bytes


@dataclass
class Tx:
    vin: list
    vout: list
    version: int = 2
    locktime: int = 0

    def ser(self, witness: bool = True) -> bytes:
        has_w = witness and any(i.witness for i in self.vin)
        b = u32(self.version)
        if has_w:
            b += b"\x00\x01"
        b += compact(len(self.vin))
        for i in self.vin:
            b += i.txid + u32(i.vout) + varbytes(i.script_sig) + u32(i.sequence)
        b += compact(len(self.vout))
        for o in self.vout:
            b += u64(o.value) + varbytes(o.spk)
        if has_w:
            for i in self.vin:
                b += compact(len(i.witness)) + b"".join(varbytes(x) for x in i.witness)
        return b + u32(self.locktime)

    @property
    def txid(self) -> bytes:
        return dsha256(self.ser(witness=False))

    def copy(self) -> "Tx":
        return Tx([TxIn(i.txid, i.vout, i.script_sig, i.sequence, list(i.witness)) for i in self.vin],
                  [TxOut(o.value, o.spk) for o in self.vout], self.version, self.locktime)


def parse_tx(b: bytes) -> Tx:
    r = Reader(b)
    version = r.u32()
    seg = False
    if r.b[r.i:r.i + 2] == b"\x00\x01":
        r.take(2)
        seg = True
    vin = []
    for _ in range(r.compact()):
        vin.append(TxIn(r.take(32), r.u32(), r.var(), r.u32()))
    vout = [TxOut(r.u64(), r.var()) for _ in range(r.compact())]
    if seg:
        for i in vin:
            i.witness = [r.var() for _ in range(r.compact())]
    tx = Tx(vin, vout, version, r.u32())
    r.end()
    return tx


# ------------------------------------------------------------------------- scripts

def p2wpkh(pub: bytes) -> bytes:
    return b"\x00\x14" + hash160(pub)


def is_p2wpkh(spk: bytes) -> bool:
    return len(spk) == 22 and spk[:2] == b"\x00\x14"


ESCROW_PREFIX = b"\x53\x20"          # OP_3 PUSH32: witness v3 program, 32 bytes


def is_escrow(spk: bytes) -> bool:
    return len(spk) == 34 and spk[:2] == ESCROW_PREFIX


def op_return(data: bytes) -> bytes:
    return b"\x6a" + bytes([len(data)]) + data

# ------------------------------------------------------------------------- ES8 structures

CLASS_E3, CLASS_E5, CLASS_R = 0x03, 0x05, 0x13   # 0x13: re-escrow (revision 8.5)


@dataclass(frozen=True)
class Descriptor:
    """ES8 §4. Serialized: txid(32) vout(4) amount(8) prev_spk(var) class(1) dest_spk(var)
    commit_h(4), and for class 0x13 only settle_h(4). commit_h is 0 for E5 and the declared bound
    for E3 and re-escrows; settle_h is the settlement height a re-escrow inherited (revision 8.5)."""
    txid: bytes
    vout: int
    amount: int
    prev_spk: bytes
    cls: int
    dest_spk: bytes
    commit_h: int
    settle_h: int = 0

    def ser(self) -> bytes:
        return (self.txid + u32(self.vout) + u64(self.amount) + varbytes(self.prev_spk)
                + bytes([self.cls]) + varbytes(self.dest_spk) + u32(self.commit_h)
                + (u32(self.settle_h) if self.cls == CLASS_R else b""))

    @staticmethod
    def parse(b: bytes) -> "Descriptor":
        r = Reader(b)
        d = Descriptor(r.take(32), r.u32(), r.u64(), r.var(), r.take(1)[0], r.var(), r.u32())
        if d.cls == CLASS_R:
            d = Descriptor(d.txid, d.vout, d.amount, d.prev_spk, d.cls, d.dest_spk, d.commit_h,
                           r.u32())
        r.end()
        if d.cls not in (CLASS_E3, CLASS_E5, CLASS_R):
            raise Invalid("descriptor: unknown class")
        if d.cls == CLASS_R and d.commit_h == 0:
            raise Invalid("descriptor: a re-escrow must declare a bound")
        if d.cls == CLASS_E5 and d.commit_h != 0:
            raise Invalid("descriptor: an E5 escrow declares no commitment bound")
        if d.cls == CLASS_E3 and d.commit_h == 0:
            raise Invalid("descriptor: an E3 escrow must declare a bound")
        return d

    def spk(self) -> bytes:
        return ESCROW_PREFIX + tagged("ES/escrow", self.ser())


# ------------------------------------------------------------------------- anchors (batched)

@dataclass(frozen=True)
class AnchorProof:
    """ES8 §5. Serialized: height(4) commit_tx(var, non-witness) vout(4)
    inner_count(compact) inner(32 each) inner_position(4)
    branch_count(compact) branch(32 each) position(4).
    The output at vout is OP_RETURN <32-byte aggregate root>. The inner path takes the leaf to
    that root (empty when the output carries the leaf itself), so one OP_RETURN can anchor many
    commitments. The outer path takes the commitment tx's txid to the header's merkle root."""
    height: int
    commit_tx: bytes
    vout: int
    inner: tuple
    inner_position: int
    branch: tuple
    position: int

    def ser(self) -> bytes:
        return (u32(self.height) + varbytes(self.commit_tx) + u32(self.vout)
                + compact(len(self.inner)) + b"".join(self.inner) + u32(self.inner_position)
                + compact(len(self.branch)) + b"".join(self.branch) + u32(self.position))

    @staticmethod
    def read(r: "Reader") -> "AnchorProof":
        h, tx, vout = r.u32(), r.var(), r.u32()
        inner = tuple(r.take(32) for _ in range(r.compact()))
        ipos = r.u32()
        branch = tuple(r.take(32) for _ in range(r.compact()))
        return AnchorProof(h, tx, vout, inner, ipos, branch, r.u32())


def agg_node(a: bytes, b: bytes) -> bytes:
    return tagged("ES/agg", a + b)


def agg_root(leaves: list) -> bytes:
    layer = list(leaves)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [agg_node(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def agg_branch(leaves: list, pos: int) -> tuple:
    layer, br = list(leaves), []
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        br.append(layer[pos ^ 1])
        layer = [agg_node(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
        pos //= 2
    return tuple(br)


def agg_climb(leaf: bytes, br: tuple, pos: int) -> bytes:
    h = leaf
    for s in br:
        h = agg_node(s, h) if pos & 1 else agg_node(h, s)
        pos //= 2
    if pos != 0:
        raise Invalid("anchor: inner position out of range")
    return h


# ------------------------------------------------------------------------- evidence

EV_TAG = b"ESEV"
BUNDLE_VERSION = 0x02          # evidence bundle in the carrier input's witness
ESCROW_EV_VERSION = 0x01       # challenge / settlement evidence in an escrow input's witness
EV_NONE, EV_RESCUE, EV_COMMIT = 0x00, 0x01, 0x03
EV_CHALLENGE, EV_SETTLE = 0x10, 0x11
EV_PAIR, EV_CHALLENGE_PAIR = 0x04, 0x12   # draft: per-pair E1, directly and as a challenge
EV_RELEASE = 0x06                          # draft, held: bounded release (Faycal's rule); not 0x05, to avoid confusion with class 0x05


def bundle(entries: list) -> bytes:
    """entries: [(input_index, kind, payload)], sorted by input_index."""
    b = EV_TAG + bytes([BUNDLE_VERSION]) + compact(len(entries))
    for idx, kind, payload in entries:
        b += compact(idx) + bytes([kind]) + varbytes(payload)
    return b


def e5_payload(out_index: int, dest: bytes) -> bytes:
    return u32(out_index) + varbytes(dest)


def change_list(change) -> bytes:
    """ES8 §3: the committed transaction's carrier-change output indices, strictly increasing."""
    return compact(len(change)) + b"".join(compact(i) for i in change)


def read_change(r: "Reader") -> tuple:
    return tuple(r.compact() for _ in range(r.compact()))


def e3_payload(out_index: int, dest: bytes, bound: int, a: AnchorProof, change=()) -> bytes:
    return u32(out_index) + varbytes(dest) + u32(bound) + change_list(change) + a.ser()


def e1_payload(a: AnchorProof, change=()) -> bytes:
    return change_list(change) + a.ser()


def pair_payload(a: AnchorProof) -> bytes:
    return a.ser()


def is_legacy(spk: bytes) -> bool:
    return is_p2pk(spk) or is_p2pkh(spk)


# A ceiling on a pair's position (ES8 §19 step 2): n positions need n inputs (>= 41 non-witness bytes)
# and n outputs (>= 9), plus version, locktime and two 3-byte counts: >= 14 + 50n bytes, x4 WU, within
# 4,000,000 WU, so n <= 19,999 and i <= 19,998. The exact maximum in a valid block is lower.
MAX_PAIR_INDEX = (4_000_000 // 4 - 14) // 50 - 1


def single_acp_sighash(version: int, txid: bytes, vout: int, script_code: bytes, sequence: int,
                       idx: int, value: int, spk: bytes, locktime: int) -> bytes:
    """Draft: the legacy SIGHASH_SINGLE|ANYONECANPAY (0x83) hash of input `idx`, from the fields it
    covers, without building a transaction: nVersion, the one input (outpoint, script code,
    sequence), idx + 1 outputs of which the first idx are blank (value -1, empty script), nLockTime
    and the hash type. Equal to legacy_sighash for 0x83 (test_single_acp_sighash_equals_the_general_one)."""
    b = (u32(version) + compact(1) + txid + u32(vout) + varbytes(strip_codesep(script_code)) + u32(sequence)
         + compact(idx + 1) + (u64(0xffffffffffffffff) + compact(0)) * idx + u64(value) + varbytes(spk)
         + u32(locktime) + struct.pack("<i", 0x83))
    return dsha256(b)


def pair_leaf_fields(idx: int, txid: bytes, vout: int, sequence: int, amount: int, prev_spk: bytes,
                     script_sig: bytes, witness: list, value: int, spk: bytes) -> bytes:
    wit = compact(len(witness)) + b"".join(varbytes(w) for w in witness)
    return tagged("ES/pair", u32(idx) + txid + u32(vout) + u32(sequence) + u64(amount)
                  + varbytes(prev_spk) + varbytes(script_sig) + wit + u64(value) + varbytes(spk))


def pair_leaf(tx: "Tx", idx: int, prevout: tuple) -> bytes:
    """Draft (per-pair E1): the leaf binds one input, as signed, to the output at the same
    position: the position, the outpoint and sequence, the prevout, the input's scriptSig and
    witness, and that output. Signed SIGHASH_SINGLE|ANYONECANPAY, each owner's pair stands alone,
    so one owner's early spend removes only that pair from a batch."""
    i = tx.vin[idx]
    if idx >= len(tx.vout):
        raise Invalid("pair rescue: no output at the input's position")
    o = tx.vout[idx]
    return pair_leaf_fields(idx, i.txid, i.vout, i.sequence, prevout[0], prevout[1], i.script_sig,
                            i.witness, o.value, o.spk)


def pair_scriptsig(ss: bytes, prev_spk: bytes):
    """Draft v2.3: the scriptSig of per-pair evidence, read as data in both uses (a direct 0x04
    entry and a 0x12 challenge). It must be direct pushes only (a length byte up to 0x4b): one, the
    signature, for P2PK; two, the signature then the key, for P2PKH. The signature's hash type must
    be SINGLE|ANYONECANPAY. A pair is therefore valid evidence in both places or in neither."""
    r = Reader(ss)

    def push():
        n = r.take(1)[0]
        if n > 0x4b:
            raise Invalid("pair evidence: scriptSig must be direct pushes")
        return r.take(n)
    sig = push()
    pub = push() if is_p2pkh(prev_spk) else prev_spk[1:-1]
    r.end()
    if is_p2pkh(prev_spk) and hash160(pub) != prev_spk[3:23]:
        raise Invalid("p2pkh: wrong key or sighash type")
    if sig[-1:] != b"\x83":
        raise Invalid("pair evidence: signature must be SINGLE|ANYONECANPAY")
    rs = der_rs(sig[:-1])                 # v2.5: low S, so a challenge and a direct spend agree
    if rs is not None and rs[1] > SECP_N // 2:
        raise Invalid("pair evidence: signature must have low S")
    return sig, pub


def pair_challenge_payload(d: "Descriptor", tx: "Tx", idx: int, a: AnchorProof) -> bytes:
    """Draft: E's descriptor, then the pair as signed (position, version, locktime, sequence,
    scriptSig, witness, the output at the position), then the anchor proof."""
    i, o = tx.vin[idx], tx.vout[idx]
    return (varbytes(d.ser()) + u32(idx) + u32(tx.version) + u32(tx.locktime) + u32(i.sequence)
            + varbytes(i.script_sig) + compact(len(i.witness)) + b"".join(varbytes(w) for w in i.witness)
            + u64(o.value) + varbytes(o.spk) + a.ser())


def parse_bundle(item: bytes) -> dict:
    """ES8 §6: tag, version 2, entry count, entries with strictly increasing input indices,
    each a known kind with a length-prefixed payload read exactly to its end."""
    if len(item) < 6 or item[:4] != EV_TAG:
        raise Invalid("evidence: missing or wrong tag")
    if item[4] != BUNDLE_VERSION:
        raise Invalid("evidence: unknown bundle version")
    r = Reader(item[5:])
    out, last = {}, -1
    for _ in range(r.compact()):
        idx, kind = r.compact(), r.take(1)[0]
        if idx <= last:
            raise Invalid("evidence: entries must be in strictly increasing input order")
        last = idx
        pr = Reader(r.var())
        if kind == EV_NONE:
            p = (pr.u32(), pr.var())
        elif kind == EV_COMMIT:
            p = (pr.u32(), pr.var(), pr.u32(), read_change(pr), AnchorProof.read(pr))
        elif kind == EV_RESCUE:
            p = (read_change(pr), AnchorProof.read(pr))
        elif kind == EV_PAIR:
            p = (AnchorProof.read(pr),)
        elif kind == EV_RELEASE:
            p = ()
        else:
            raise Invalid("evidence: unknown kind")
        pr.end()
        out[idx] = (kind, p)
    r.end()
    return out


def escrow_ev(kind: int, payload: bytes) -> bytes:
    return EV_TAG + bytes([ESCROW_EV_VERSION, kind]) + payload


def challenge_payload(d: "Descriptor", committed: "Tx", cdesc: Optional["Descriptor"],
                      other_prevouts: list, a: AnchorProof, change=()) -> bytes:
    """E's descriptor, the committed tx (without its bundle), the committed tx's own escrow
    descriptor (empty for E1), the prevouts of the committed tx's inputs other than U, the
    carrier-change list, and the anchor proof. The prevouts and the change list are bound by
    the anchored leaf, so a presenter cannot alter them."""
    po = compact(len(other_prevouts)) + b"".join(u64(v) + varbytes(s) for v, s in other_prevouts)
    return (varbytes(d.ser()) + varbytes(committed.ser()) + varbytes(cdesc.ser() if cdesc else b"")
            + po + change_list(change) + a.ser())


def parse_escrow_ev(item: bytes):
    if len(item) < 6 or item[:4] != EV_TAG:
        raise Invalid("evidence: missing or wrong tag")
    if item[4] != ESCROW_EV_VERSION:
        raise Invalid("evidence: unknown version")
    kind, r = item[5], Reader(item[6:])
    if kind == EV_CHALLENGE:
        d, ctx, cd = Descriptor.parse(r.var()), r.var(), r.var()
        po = [(r.u64(), r.var()) for _ in range(r.compact())]
        p = (d, ctx, cd, po, read_change(r), AnchorProof.read(r))
    elif kind == EV_SETTLE:
        p = (Descriptor.parse(r.var()),)
    elif kind == EV_CHALLENGE_PAIR:
        d, idx, ver, lt, seq, ss = Descriptor.parse(r.var()), r.u32(), r.u32(), r.u32(), r.u32(), r.var()
        wit = [r.var() for _ in range(r.compact())]
        p = (d, idx, ver, lt, seq, ss, wit, r.u64(), r.var(), AnchorProof.read(r))
    else:
        raise Invalid("evidence: unknown kind")
    r.end()
    return kind, p


# ------------------------------------------------------------------------- carrier and committed form

E0_PREFIX = b"\x54\x20"        # stand-in for the post-quantum output type (witness v4)


def is_e0(spk: bytes) -> bool:
    return len(spk) == 34 and spk[:2] == E0_PREFIX


def committed_form(tx: "Tx", prevouts: Optional[list] = None) -> bytes:
    """ES8 §3: the complete signed transaction, serialized with witness, after removing the
    evidence bundle: the second witness item of the carrier input. When prevouts are not
    given, a two-item witness whose second item starts with the tag is taken as the bundle."""
    t = tx.copy()
    for j, i in enumerate(t.vin):
        is_carrier = is_e0(prevouts[j][1]) if prevouts else True
        if is_carrier and len(i.witness) == 2 and i.witness[1][:4] == EV_TAG:
            i.witness = i.witness[:1]
            break                                  # one bundle, on the lowest-index carrier
    return t.ser(witness=True)


def commit_leaf(tx: "Tx", prevouts: list, change=()) -> bytes:
    """ES8 §3 (revision 8): the leaf binds the committed form, every input's prevout (amount,
    scriptPubKey) in input order, and the carrier-change list. The owner fixes all three when
    anchoring; a presenter cannot substitute prevouts or reclassify outputs."""
    if len(prevouts) != len(tx.vin):
        raise Invalid("leaf: one prevout per input")
    po = compact(len(prevouts)) + b"".join(u64(v) + varbytes(s) for v, s in prevouts)
    return tagged("ES/commit", committed_form(tx, prevouts) + po + change_list(change))


def check_change(tx: "Tx", prevouts: list, change, carriers: list):
    """ES8 §9: listed outputs are carrier change; each must pay a carrier's scriptPubKey, the
    list is strictly increasing and in range, and its total may not exceed the carriers' value.
    Every unlisted output is funded by U, whatever its script."""
    last = -1
    spks = {prevouts[j][1] for j in carriers}
    for i in change:
        if i <= last or i >= len(tx.vout):
            raise Invalid("change list: indices must be strictly increasing and in range")
        last = i
        if tx.vout[i].spk not in spks:
            raise Invalid("change list: a change output must pay a carrier's script")
    if sum(tx.vout[i].value for i in change) > sum(prevouts[j][0] for j in carriers):
        raise Invalid("carrier change exceeds the carriers' value: invalid evidence")


def bip143_sighash_code(tx: Tx, idx: int, script_code: bytes, amount: int) -> bytes:
    """Unchanged BIP143, SIGHASH_ALL (the only segwit v0 mode this prototype accepts). The
    witness, and so the evidence, is not covered; the escrow output, including its declared
    bound, is."""
    prevouts = b"".join(i.txid + u32(i.vout) for i in tx.vin)
    seqs = b"".join(u32(i.sequence) for i in tx.vin)
    outs = b"".join(u64(o.value) + varbytes(o.spk) for o in tx.vout)
    i = tx.vin[idx]
    pre = (u32(tx.version) + dsha256(prevouts) + dsha256(seqs) + i.txid + u32(i.vout)
           + varbytes(script_code) + u64(amount) + u32(i.sequence) + dsha256(outs)
           + u32(tx.locktime) + u32(1))
    return dsha256(pre)


def bip143_sighash(tx: Tx, idx: int, pubkey_hash: bytes, amount: int) -> bytes:
    return bip143_sighash_code(tx, idx, b"\x76\xa9\x14" + pubkey_hash + b"\x88\xac", amount)


# ---- BIP341 (Taproot key path), all hash types; checked against the BIP341 wallet vectors

def bip341_sighash(tx: Tx, idx: int, prevouts: list, hash_type: int, annex: Optional[bytes] = None) -> bytes:
    """prevouts: [(amount, scriptPubKey)] for every input of tx. Key-path spend (ext_flag 0)."""
    if hash_type not in (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83):
        raise Invalid("taproot: invalid hash type")
    out_type = 0x01 if hash_type == 0x00 else hash_type & 0x03
    acp = bool(hash_type & 0x80)
    m = bytes([0x00, hash_type]) + u32(tx.version) + u32(tx.locktime)
    if not acp:
        m += sha256(b"".join(i.txid + u32(i.vout) for i in tx.vin))
        m += sha256(b"".join(u64(a) for a, _ in prevouts))
        m += sha256(b"".join(varbytes(s) for _, s in prevouts))
        m += sha256(b"".join(u32(i.sequence) for i in tx.vin))
    if out_type == 0x01:
        m += sha256(b"".join(u64(o.value) + varbytes(o.spk) for o in tx.vout))
    m += bytes([1 if annex is not None else 0])
    if acp:
        i = tx.vin[idx]
        a, s = prevouts[idx]
        m += i.txid + u32(i.vout) + u64(a) + varbytes(s) + u32(i.sequence)
    else:
        m += u32(idx)
    if annex is not None:
        m += sha256(varbytes(annex))
    if out_type == 0x03:
        if idx >= len(tx.vout):
            raise Invalid("taproot: SIGHASH_SINGLE without matching output")
        o = tx.vout[idx]
        m += sha256(u64(o.value) + varbytes(o.spk))
    return tagged("TapSighash", m)


SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def taproot_tweak(priv: PrivateKey, merkle_root: bytes = b"") -> tuple:
    """BIP341 key-path tweak. Returns (tweaked private key, 32-byte output key)."""
    d = priv.to_int()
    P = priv.public_key.format(compressed=True)
    if P[0] == 3:
        d = SECP_N - d
    px = P[1:]
    t = int.from_bytes(tagged("TapTweak", px + merkle_root), "big")
    tk = PrivateKey.from_int((d + t) % SECP_N)
    return tk, tk.public_key.format(compressed=True)[1:]


def p2tr(output_key: bytes) -> bytes:
    return b"\x51\x20" + output_key


def sign_p2tr(tx: Tx, idx: int, tweaked: PrivateKey, prevouts: list, hash_type: int = 0,
              annex: Optional[bytes] = None):
    sig = tweaked.sign_schnorr(bip341_sighash(tx, idx, prevouts, hash_type, annex), b"\x00" * 32)
    w = [sig if hash_type == 0 else sig + bytes([hash_type])]
    if annex is not None:
        w.append(annex)
    tx.vin[idx].witness = w


def verify_schnorr(xonly: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        return PublicKeyXOnly(xonly).verify(sig, msg)
    except Exception:
        return False


def verify_p2tr_keypath(tx: Tx, idx: int, witness: list, prevouts: list):
    """BIP341 key path: strip an annex (last item starting 0x50 when there are >= 2 items),
    then exactly one signature must remain."""
    w = list(witness)
    annex = None
    if len(w) >= 2 and w[-1][:1] == b"\x50":
        annex = w.pop()
    if len(w) != 1:
        raise Invalid("taproot: key path needs exactly one signature")
    sig = w[0]
    if len(sig) == 64:
        ht = 0x00
    elif len(sig) == 65 and sig[64] != 0x00:
        ht, sig = sig[64], sig[:64]
    else:
        raise Invalid("taproot: bad signature encoding")
    msg = bip341_sighash(tx, idx, prevouts, ht, annex)
    if not verify_schnorr(prevouts[idx][1][2:], sig, msg):
        raise Invalid("taproot: bad signature")


# ---- P2WSH with a minimal interpreter (pushes, small ints, DEPTH, DROP, EQUAL[VERIFY],
#      CHECKSIG, CHECKMULTISIG), enough to show that evidence never reaches the script

def p2wsh(script: bytes) -> bytes:
    return b"\x00\x20" + sha256(script)


def _num(n: int) -> bytes:
    return b"" if n == 0 else bytes([n]) if n < 0x80 else (n).to_bytes(2, "little")


def run_p2wsh(tx: Tx, idx: int, witness: list, spk: bytes, amount: int):
    if not witness:
        raise Invalid("p2wsh: empty witness")
    script, stack = witness[-1], list(witness[:-1])
    if sha256(script) != spk[2:]:
        raise Invalid("p2wsh: witness script does not match")

    def checksig(sig, pub):
        if not sig or sig[-1] != 0x01:
            return False
        digest = bip143_sighash_code(tx, idx, script, amount)
        try:
            return PublicKey(pub).verify(der_low_s(sig[:-1]), digest, hasher=None)   # v2.5.1
        except Exception:
            return False

    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if 0x01 <= op <= 0x4b:
            stack.append(script[i:i + op])
            i += op
        elif op == 0x00:
            stack.append(b"")
        elif 0x51 <= op <= 0x60:
            stack.append(bytes([op - 0x50]))
        elif op == 0x74:                                   # OP_DEPTH
            stack.append(_num(len(stack)))
        elif op == 0x75:                                   # OP_DROP
            stack.pop()
        elif op in (0x87, 0x88):                           # OP_EQUAL / OP_EQUALVERIFY
            a, b = stack.pop(), stack.pop()
            if op == 0x88:
                if a != b:
                    raise Invalid("p2wsh: EQUALVERIFY failed")
            else:
                stack.append(b"\x01" if a == b else b"")
        elif op == 0xac:                                   # OP_CHECKSIG
            pub, sig = stack.pop(), stack.pop()
            stack.append(b"\x01" if checksig(sig, pub) else b"")
        elif op == 0xae:                                   # OP_CHECKMULTISIG
            n = stack.pop()[0]
            pubs = [stack.pop() for _ in range(n)][::-1]
            m = stack.pop()[0]
            sigs = [stack.pop() for _ in range(m)][::-1]
            if stack.pop() != b"":
                raise Invalid("p2wsh: NULLDUMMY")
            ok, k = True, 0
            for sg in sigs:
                while k < len(pubs) and not checksig(sg, pubs[k]):
                    k += 1
                if k == len(pubs):
                    ok = False
                    break
                k += 1
            stack.append(b"\x01" if ok else b"")
        else:
            raise Invalid("p2wsh: opcode not in prototype")
    if len(stack) != 1 or stack[0] in (b"", b"\x00"):
        raise Invalid("p2wsh: script failed or stack not clean")


def sign_p2wsh_sig(tx: Tx, idx: int, key: PrivateKey, script: bytes, amount: int) -> bytes:
    return ecdsa_sign(key, bip143_sighash_code(tx, idx, script, amount)) + b"\x01"


# ---- E0 stand-in: a witness v4 program checked with a BIP340 signature over the BIP341
#      message. A placeholder for the post-quantum scheme, so sponsor inputs can be built;
#      it is not a proposal for that scheme.

def e0_standin(key: PrivateKey) -> bytes:
    return E0_PREFIX + key.public_key.format(compressed=True)[1:]


def sign_e0(tx: Tx, idx: int, key: PrivateKey, prevouts: list):
    k = key if key.public_key.format()[0] == 2 else PrivateKey.from_int(SECP_N - key.to_int())
    tx.vin[idx].witness = [k.sign_schnorr(bip341_sighash(tx, idx, prevouts, 0), b"\x00" * 32)]


def sign_p2wpkh(tx: Tx, idx: int, key: PrivateKey, amount: int, nonce: Optional[bytes] = None):
    pub = key.public_key.format()
    digest = bip143_sighash(tx, idx, hash160(pub), amount)
    # nonce: RFC6979 extra entropy, giving a second, equally valid signature
    sig = ecdsa_sign(key, digest, nonce or None) + b"\x01"
    tx.vin[idx].witness = [sig, pub] + tx.vin[idx].witness[2:]


def verify_p2wpkh(tx: Tx, idx: int, witness: list, spk: bytes, amount: int):
    if len(witness) != 2:
        raise Invalid("p2wpkh: witness must be <sig> <pubkey>")
    sig, pub = witness
    if hash160(pub) != spk[2:] or sig[-1:] != b"\x01":
        raise Invalid("p2wpkh: wrong key or sighash type")
    digest = bip143_sighash(tx, idx, spk[2:], amount)
    try:
        ok = PublicKey(pub).verify(der_low_s(sig[:-1]), digest, hasher=None)   # v2.5.1
    except Exception:
        ok = False
    if not ok:
        raise Invalid("p2wpkh: bad signature")



# ---- legacy P2PKH (SIGHASH_ALL), checked against Core's sighash.json

def p2pkh(pub: bytes) -> bytes:
    return b"\x76\xa9\x14" + hash160(pub) + b"\x88\xac"


def is_p2pkh(spk: bytes) -> bool:
    return len(spk) == 25 and spk[:3] == b"\x76\xa9\x14" and spk[23:] == b"\x88\xac"


def legacy_sighash(tx: "Tx", idx: int, script_code: bytes, hash_type: int) -> bytes:
    """The original signature hash, all hash types (as Core's SignatureHash for
    SigVersion::BASE). OP_CODESEPARATOR is removed from the script code."""
    code = strip_codesep(script_code)
    base, acp = hash_type & 0x1f, bool(hash_type & 0x80)
    if base == 0x03 and idx >= len(tx.vout):
        return (1).to_bytes(32, "little")
    return _legacy_sighash_body(tx, idx, code, hash_type, base, acp)


def strip_codesep(script_code: bytes) -> bytes:
    code, i = b"", 0
    while i < len(script_code):
        op = script_code[i]
        n = 1
        if 0x01 <= op <= 0x4b:
            n += op
        elif op == 0x4c:
            n += 1 + script_code[i + 1]
        elif op == 0x4d:
            n += 2 + int.from_bytes(script_code[i + 1:i + 3], "little")
        elif op == 0x4e:
            n += 4 + int.from_bytes(script_code[i + 1:i + 5], "little")
        if op != 0xab:
            code += script_code[i:i + n]
        i += n
    return code


def _legacy_sighash_body(tx: "Tx", idx: int, code: bytes, hash_type: int, base: int, acp: bool) -> bytes:
    b = u32(tx.version)
    ins = [tx.vin[idx]] if acp else tx.vin
    b += compact(len(ins))
    for j, x in enumerate(ins):
        me = acp or j == idx
        seq = x.sequence if (me or base not in (0x02, 0x03)) else 0
        b += x.txid + u32(x.vout) + varbytes(code if me else b"") + u32(seq)
    if base == 0x02:
        b += compact(0)
    elif base == 0x03:
        b += compact(idx + 1)
        for _ in range(idx):
            b += u64(0xffffffffffffffff) + varbytes(b"")
        o = tx.vout[idx]
        b += u64(o.value) + varbytes(o.spk)
    else:
        b += compact(len(tx.vout)) + b"".join(u64(o.value) + varbytes(o.spk) for o in tx.vout)
    b += u32(tx.locktime) + struct.pack("<i", hash_type if hash_type < 2**31 else hash_type - 2**32)
    return dsha256(b)


def push(data: bytes) -> bytes:
    return bytes([len(data)]) + data


LEGACY_HT = (b"\x01", b"\x83")   # draft: SIGHASH_ALL, and SINGLE|ANYONECANPAY for per-pair rescues;
                                 # compared as the last-byte slice, so an empty signature stays Invalid


def sign_p2pkh(tx: "Tx", idx: int, key: PrivateKey, hash_type: int = 1):
    pub = key.public_key.format()
    sig = ecdsa_sign(key, legacy_sighash(tx, idx, p2pkh(pub), hash_type)) + bytes([hash_type])
    tx.vin[idx].script_sig = push(sig) + push(pub)


def script_push(r: "Reader") -> bytes:
    """Draft v2.3: one data push of a legacy scriptSig, as Bitcoin's interpreter reads it: a direct
    push (0x00-0x4b), OP_PUSHDATA1, OP_PUSHDATA2 or OP_PUSHDATA4. Bitcoin's consensus rules accept
    these in a P2PK or P2PKH scriptSig; minimal pushes are only relay policy. Any other opcode is
    outside the prototype's subset (§18)."""
    op = r.take(1)[0]
    if op <= 0x4b:
        return r.take(op)
    if op in (0x4c, 0x4d, 0x4e):
        return r.take(int.from_bytes(r.take({0x4c: 1, 0x4d: 2, 0x4e: 4}[op]), "little"))
    raise Invalid("prototype: scriptSig opcode outside the push subset")


def der_rs(sig: bytes):
    """Strict DER (BIP66) r and s, or None if the encoding is not strict DER."""
    from secp import _parse_der
    try:
        return _parse_der(sig)
    except Exception:
        return None


def der_low_s(sig: bytes) -> bytes:
    """§19 v2.5: Bitcoin's consensus accepts a high S in any ECDSA input (LOW_S is relay policy);
    libsecp256k1 does not, so normalise S before verifying, as Core does. Used by every ECDSA
    verifier: P2PK and P2PKH (v2.5), P2WPKH and P2WSH CHECKSIG (v2.5.1). Not strict DER: unchanged."""
    rs = der_rs(sig)
    if rs is None or rs[1] <= SECP_N // 2:
        return sig

    def enc(v):
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        return b"\x02" + bytes([len(b) + (b[0] >= 0x80)]) + (b"\x00" if b[0] >= 0x80 else b"") + b
    body = enc(rs[0]) + enc(SECP_N - rs[1])
    return b"\x30" + bytes([len(body)]) + body


def verify_p2pkh(tx: "Tx", idx: int, spk: bytes, witness: list):
    if witness:
        raise Invalid("p2pkh: unexpected witness")
    r = Reader(tx.vin[idx].script_sig)
    sig = script_push(r)
    pub = script_push(r)
    r.end()
    if hash160(pub) != spk[3:23] or sig[-1:] not in LEGACY_HT:
        raise Invalid("p2pkh: wrong key or sighash type")
    try:
        ok = PublicKey(pub).verify(der_low_s(sig[:-1]), legacy_sighash(tx, idx, spk, sig[-1]), hasher=None)
    except Exception:
        ok = False
    if not ok:
        raise Invalid("p2pkh: bad signature")


# ---- bare P2PK (SIGHASH_ALL): <33- or 65-byte pubkey> OP_CHECKSIG; scriptSig is one push

def p2pk(pub: bytes) -> bytes:
    return push(pub) + b"\xac"


def is_p2pk(spk: bytes) -> bool:
    return ((len(spk) == 35 and spk[0] == 0x21 and spk[34] == 0xac)
            or (len(spk) == 67 and spk[0] == 0x41 and spk[66] == 0xac))


def sign_p2pk(tx: "Tx", idx: int, key: PrivateKey, spk: bytes, hash_type: int = 1):
    sig = ecdsa_sign(key, legacy_sighash(tx, idx, spk, hash_type)) + bytes([hash_type])
    tx.vin[idx].script_sig = push(sig)


def verify_p2pk(tx: "Tx", idx: int, spk: bytes, witness: list):
    if witness:
        raise Invalid("p2pk: unexpected witness")
    r = Reader(tx.vin[idx].script_sig)
    sig = script_push(r)
    r.end()
    if sig[-1:] not in LEGACY_HT:
        raise Invalid("p2pk: wrong sighash type")
    try:
        ok = PublicKey(spk[1:-1]).verify(der_low_s(sig[:-1]), legacy_sighash(tx, idx, spk, sig[-1]), hasher=None)
    except Exception:
        ok = False
    if not ok:
        raise Invalid("p2pk: bad signature")


def verify_input(tx: "Tx", idx: int, witness: list, prevouts: list):
    """Dispatch on the spent output's type; the input's own witness and script are untouched."""
    amount, spk = prevouts[idx]
    if is_p2wpkh(spk):
        verify_p2wpkh(tx, idx, witness, spk, amount)
    elif len(spk) == 34 and spk[:2] == b"\x00\x20":
        run_p2wsh(tx, idx, witness, spk, amount)
    elif len(spk) == 34 and spk[:2] == b"\x51\x20":
        verify_p2tr_keypath(tx, idx, witness, prevouts)
    elif is_p2pkh(spk):
        verify_p2pkh(tx, idx, spk, witness)
    elif is_p2pk(spk):
        verify_p2pk(tx, idx, spk, witness)
    else:
        raise Invalid("prototype: unsupported input type")


def u_hash_type(tx: "Tx", idx: int, spk: bytes) -> int:
    """Revision 8.5.2: the hash type of U's signature, read from its witness or scriptSig. Called
    only after U's signature has verified, so the encoding is already known to be valid."""
    if len(spk) == 34 and spk[:2] == b"\x51\x20":
        w = list(tx.vin[idx].witness)
        if len(w) >= 2 and w[-1][:1] == b"\x50":
            w.pop()
        return 0x01 if len(w[0]) == 64 else w[0][64]          # 64 bytes is SIGHASH_DEFAULT (ALL)
    if is_p2pk(spk) or is_p2pkh(spk):
        return script_push(Reader(tx.vin[idx].script_sig))[-1]   # §19 v2.3: OP_PUSHDATA as Bitcoin reads it
    if is_p2wpkh(spk):
        return tx.vin[idx].witness[0][-1]
    return 0x01                                                # P2WSH: CHECKSIG accepts ALL only


def require_u_all(tx: "Tx", idx: int, spk: bytes):
    """Revision 8.5.2: in whole-transaction evidence (E1 0x01, E3 0x02, challenge 0x10) U must be
    signed SIGHASH_ALL. Any other type leaves outputs or inputs unsigned, which a holder of the
    owner's signature before T could fill in and anchor."""
    if u_hash_type(tx, idx, spk) != 0x01:
        raise Invalid("whole-transaction evidence: U must be signed SIGHASH_ALL")


def is_ec(spk: bytes) -> bool:
    return is_p2wpkh(spk) or is_p2pkh(spk) or is_p2pk(spk) or (len(spk) == 34 and spk[:2] in (b"\x00\x20", b"\x51\x20"))


# ------------------------------------------------------------------------- pre-fork rules

def legacy_consensus_accepts(tx: "Tx", prevouts: list) -> None:
    """The rules a node without this soft fork applies to each input (BIP141/BIP341 as in
    Core's VerifyWitnessProgram and VerifyScript): known types must verify exactly as today;
    unknown witness versions (escrow v3, carrier v4) accept any witness. Raises Invalid."""
    for idx, i in enumerate(tx.vin):
        amount, spk = prevouts[idx]
        if is_p2pkh(spk) or is_p2pk(spk) or is_p2wpkh(spk) or (len(spk) == 34 and spk[:2] in (b"\x00\x20", b"\x51\x20")):
            verify_input(tx, idx, i.witness, prevouts)
        elif len(spk) == 34 and 0x52 <= spk[0] <= 0x60 and spk[1] == 0x20:
            continue                                     # unknown witness version: anything goes
        else:
            raise Invalid("legacy rules: output type not modelled")



def merkle_root(txids: list) -> bytes:
    layer = list(txids)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [dsha256(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def merkle_branch(txids: list, pos: int) -> tuple:
    layer, branch = list(txids), []
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        branch.append(layer[pos ^ 1])
        layer = [dsha256(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
        pos //= 2
    return tuple(branch)


def branch_root(leaf: bytes, branch: tuple, pos: int) -> bytes:
    """ES8 §5 outer path (revision 8.3): bit i of pos set means the i-th sibling is on the left.
    As for the inner path, pos must be fully consumed by the path."""
    h = leaf
    for s in branch:
        h = dsha256(s + h) if pos & 1 else dsha256(h + s)
        pos //= 2
    if pos != 0:
        raise Invalid("anchor: outer position out of range")
    return h


# ------------------------------------------------------------------------- rejection reasons
# ES8 §17. Stable identifiers for every rejection, so that two implementations can compare not
# only accept/reject but which rule fired. Where a transaction breaks more than one rule, the
# order of checks may legitimately differ; vectors marked single_violation break exactly one.

REASONS = {
    "truncated": "ENC.TRUNCATED",
    "non-canonical compact size": "ENC.NONCANONICAL",
    "trailing bytes": "ENC.TRAILING",
    "descriptor: unknown class": "DESC.CLASS",
    "descriptor: an E5 escrow declares no commitment bound": "DESC.E5_BOUND",
    "descriptor: an E3 escrow must declare a bound": "DESC.E3_BOUND",
    "descriptor: a re-escrow must declare a bound": "DESC.E13_BOUND",
    "anchor: inner position out of range": "ANCHOR.INNER_POSITION",
    "anchor: outer position out of range": "ANCHOR.OUTER_POSITION",
    "anchor: no header at that height": "ANCHOR.NO_HEADER",
    "anchor: commitment tx must be given without witness": "ANCHOR.WITNESS",
    "anchor: output does not carry the commitment": "ANCHOR.LEAF_MISMATCH",
    "anchor: merkle path does not reach the header": "ANCHOR.MERKLE",
    "evidence: missing or wrong tag": "EV.TAG",
    "evidence: unknown bundle version": "EV.BUNDLE_VERSION",
    "evidence: entries must be in strictly increasing input order": "EV.ENTRY_ORDER",
    "evidence: unknown kind": "EV.KIND",
    "evidence: unknown version": "EV.ESCROW_VERSION",
    "evidence: the bundle must be on the lowest-index carrier": "EV.NOT_LOWEST_CARRIER",
    "post-trigger elliptic-curve input without evidence bundle": "EV.MISSING_BUNDLE",
    "evidence: bundle must have one entry per elliptic-curve input": "EV.ENTRY_COVERAGE",
    "evidence: bundle not allowed before the trigger or without EC inputs": "EV.BUNDLE_NOT_ALLOWED",
    "leaf: one prevout per input": "LEAF.PREVOUT_COUNT",
    "change list: indices must be strictly increasing and in range": "CHANGE.ORDER_RANGE",
    "change list: a change output must pay a carrier's script": "CHANGE.NOT_CARRIER",
    "carrier change exceeds the carriers' value: invalid evidence": "CHANGE.CAP",
    "taproot: invalid hash type": "SIG.TAPROOT_HASHTYPE",
    "taproot: SIGHASH_SINGLE without matching output": "SIG.TAPROOT_SINGLE",
    "taproot: key path needs exactly one signature": "SIG.TAPROOT_WITNESS",
    "taproot: bad signature encoding": "SIG.TAPROOT_ENCODING",
    "taproot: bad signature": "SIG.TAPROOT",
    "p2wsh: empty witness": "SIG.P2WSH_WITNESS",
    "p2wsh: witness script does not match": "SIG.P2WSH_SCRIPT",
    "p2wsh: EQUALVERIFY failed": "SIG.P2WSH_EQUALVERIFY",
    "p2wsh: NULLDUMMY": "SIG.P2WSH_NULLDUMMY",
    "p2wsh: opcode not in prototype": "PROTO.P2WSH_OPCODE",
    "p2wsh: script failed or stack not clean": "SIG.P2WSH",
    "p2wpkh: witness must be <sig> <pubkey>": "SIG.P2WPKH_WITNESS",
    "p2wpkh: wrong key or sighash type": "SIG.P2WPKH_KEY",
    "p2wpkh: bad signature": "SIG.P2WPKH",
    "p2pk: unexpected witness": "SIG.P2PK_WITNESS",
    "p2pk: wrong sighash type": "SIG.P2PK_SIGHASH",
    "p2pk: bad signature": "SIG.P2PK",
    "p2pkh: unexpected witness": "SIG.P2PKH_WITNESS",
    "p2pkh: wrong key or sighash type": "SIG.P2PKH_KEY",
    "p2pkh: bad signature": "SIG.P2PKH",
    "prototype: unsupported input type": "PROTO.INPUT_TYPE",
    "prototype: scriptSig opcode outside the push subset": "PROTO.SCRIPTSIG_OPCODE",
    "legacy rules: output type not modelled": "PROTO.OUTPUT_TYPE",
    "duplicate input": "TX.DUPLICATE_INPUT",
    "missing or spent input": "TX.MISSING_INPUT",
    "carrier: witness must be <sig> or <sig> <bundle>": "CARRIER.WITNESS",
    "carrier: bad signature": "CARRIER.SIGNATURE",
    "committed tx: a carrier's signature does not verify against its declared prevout": "CHAL.CARRIER_SIGNATURE",
    "whole-transaction evidence: U must be signed SIGHASH_ALL": "EV.U_SIGHASH",
    "escrow spend: witness must be exactly the evidence item": "ESCROW.WITNESS",
    "escrow spend: descriptor does not match the escrow output": "ESCROW.DESCRIPTOR",
    "settlement before W": "ESCROW.EARLY_SETTLEMENT",
    "challenge after the window": "ESCROW.LATE_CHALLENGE",
    "rescue anchored after the trigger": "CLASS.E1_AFTER_T",
    "protected coin: only a rescue or a bounded release may spend it": "DRAFT.RL_PROTECTED",
    "bounded release: input is not a protected coin": "DRAFT.RL_NOT_PROTECTED",
    "bounded release: successor spent in its own period": "DRAFT.RL_SAME_PERIOD",
    "bounded release: nothing released": "DRAFT.RL_NOTHING",
    "bounded release: loss exceeds the cap": "DRAFT.RL_OVER_CAP",
    "bounded release: successor position names an escrow output": "DRAFT.RL_SUCC_ESCROW",
    "pair rescue: no output at the input's position": "PAIR.NO_OUTPUT",
    "pair rescue: P2PK or P2PKH inputs only": "PAIR.SCRIPT_TYPE",
    "pair challenge anchored at or after the trigger": "PAIR.CHALLENGE_AFTER_T",
    "pair challenge: position beyond any possible transaction": "PAIR.INDEX_RANGE",
    "pair challenge: a P2PK or P2PKH input has no witness": "PAIR.WITNESS",
    "pair evidence: signature must be SINGLE|ANYONECANPAY": "PAIR.SIGHASH",
    "pair evidence: scriptSig must be direct pushes": "PAIR.SCRIPTSIG",
    "block: per-pair challenges exceed the blank-output budget": "PAIR.BLOCK_BUDGET",
    "pair evidence: signature must have low S": "PAIR.HIGH_S",
    "pair: its signed output exceeds U's amount": "PAIR.OUTPUT_EXCEEDS",
    "E3 commitment anchored before the trigger (use E1)": "CLASS.E3_BEFORE_T",
    "E3 commitment anchored above the declared bound": "CLASS.E3_ABOVE_BOUND",
    "E3 commitment younger than k": "CLASS.E3_YOUNGER_THAN_K",
    "two inputs name the same escrow output": "CLASS.SAME_ESCROW_OUTPUT",
    "ES3: escrow output does not match its input": "ALLOC.ESCROW_OUTPUT_MISMATCH",
    "ES3: escrow output without an escrowed input": "ALLOC.UNNAMED_ESCROW_OUTPUT",
    "output fixed by evidence is missing": "ALLOC.MISSING_OUTPUT",
    "ES4: outputs exceed value from non-escrowed inputs": "ALLOC.ES4",
    "O4: committed tx must spend the original outpoint U exactly once": "CHAL.SPENDS_U",
    "O4: prevouts must be given for every committed input other than U": "CHAL.PREVOUT_COUNT",
    "O4: committed tx's only elliptic-curve input must be U": "CHAL.OTHER_EC_INPUT",
    "committed tx must be given without its evidence": "CHAL.HAS_BUNDLE",
    "E3 evidence must declare one commitment bound": "CHAL.E3_DESCRIPTOR",
    "escrow destination may not have escrow form": "DESC.DEST_ESCROW_FORM",
    "E3 evidence anchored above its declared bound": "CHAL.E3_ABOVE_BOUND",
    "E3 challenge must be strictly older than the escrow's commitment": "CHAL.E3_NOT_OLDER",
    "E3 challenge commitment not k blocks older than the escrow": "CHAL.E3_NOT_K_OLDER",
    "E1 evidence: no escrow outputs or descriptor allowed": "CHAL.E1_ESCROW",
    "committed outputs exceed the escrowed value": "CHAL.OUTPUTS_EXCEED",
    "E3 evidence: committed escrow does not name E's U": "CHAL.E3_U_MISMATCH",
    "E3 evidence: committed escrow output is not worth U's amount": "CHAL.E3_ESCROW_VALUE",
    "re-escrow: settlement height does not fit in 32 bits": "ALLOC.REESCROW_HEIGHT_RANGE",
}


def reason_id(e: Exception) -> str:
    return REASONS.get(str(e), "UNMAPPED")


# ------------------------------------------------------------------------- node


# ------------------------------------------------------------------------- node

@dataclass(frozen=True)
class Params:
    T: Optional[int] = 100     # fixed trigger height; None = first canary header + d
    W: int = 20
    k: int = 20
    d: int = 0
    pair_blank_budget: int = 80_000   # §19 v2.5: blank outputs hashed by 0x12 challenges, per block
    N: Optional[int] = None    # draft, held: bounded release on (Faycal's rule) when set. N sets the per-period
                               # cap ceil(V/N); a coin can empty in fewer than N periods when it rounds up
    P: int = 144               # draft, held: blocks per period, aligned to T

    def __post_init__(self):
        if self.N is not None and (type(self.N) is not int or self.N < 1):
            raise ValueError("Params.N must be a positive integer, or None to turn the release off")
        if type(self.P) is not int or self.P < 1:
            raise ValueError("Params.P must be a positive integer")


@dataclass
class Coin:
    amount: int
    spk: bytes
    height: int
    cap: Optional[int] = None  # draft, held: a bounded-release successor's inherited cap


@dataclass
class Block:
    txs: list = field(default_factory=list)
    commit_txs: list = field(default_factory=list)    # carry commitments; inputs not modelled
    canary: bool = False

    @property
    def root(self) -> bytes:
        all_txs = list(self.commit_txs) + list(self.txs)
        return merkle_root([t.txid for t in all_txs]) if all_txs else b"\x00" * 32


class SoftForkViolation(Exception):
    """A transaction the new rules accept but nodes without the fork would reject."""


class Node:
    """Consensus state is the UTXO set and headers (merkle root, canary flag), nothing else."""
    __slots__ = ("p", "utxos", "headers", "height", "check_legacy", "_blanks", "caps")

    def __init__(self, p: Params = Params(), check_legacy: bool = True):
        self.p, self.utxos, self.headers, self.height = p, {}, {}, -1
        self.check_legacy, self._blanks = check_legacy, 0
        self.caps = {}

    def protected(self, coin: "Coin", T: Optional[int]) -> Optional[int]:
        """Draft, held (bounded release): a coin's cap if the rule covers it, else None. An original
        is an elliptic-curve coin confirmed before T; its cap ceil(V/N) follows from its own amount,
        which cannot have changed, so nothing is marked at activation. A successor carries the cap
        it inherited."""
        if self.p.N is None or T is None:
            return None
        if coin.cap is not None:
            return coin.cap
        if coin.height < T and is_ec(coin.spk):
            return -(-coin.amount // self.p.N)
        return None

    def trigger(self) -> Optional[int]:
        if self.p.T is not None:
            return self.p.T
        for h in sorted(self.headers):
            if self.headers[h][1]:
                t = h + self.p.d                # plain integers: no wraparound (revision 8.4)
                return t if t <= 0xFFFFFFFF else None
        return None

    def check_anchor(self, a: AnchorProof, leaf: bytes):
        hdr = self.headers.get(a.height)
        if hdr is None:
            raise Invalid("anchor: no header at that height")
        ctx = parse_tx(a.commit_tx)
        if any(i.witness for i in ctx.vin):
            raise Invalid("anchor: commitment tx must be given without witness")
        root = agg_climb(leaf, a.inner, a.inner_position)
        if a.vout >= len(ctx.vout) or ctx.vout[a.vout].spk != op_return(root):
            raise Invalid("anchor: output does not carry the commitment")
        if branch_root(ctx.txid, a.branch, a.position) != hdr[0]:
            raise Invalid("anchor: merkle path does not reach the header")

    def validate(self, tx: Tx, h: int) -> int:
        self._blanks = 0                  # §19 v2.5: blank outputs this transaction's 0x12 challenges hash
        p, T = self.p, self.trigger()
        after_T = T is not None and h >= T
        seen, prevouts = set(), []
        for i in tx.vin:
            op = (i.txid, i.vout)
            if op in seen:
                raise Invalid("duplicate input")
            seen.add(op)
            coin = self.utxos.get(op)
            if coin is None:
                raise Invalid("missing or spent input")
            prevouts.append((coin.amount, coin.spk))

        # carrier inputs and the evidence bundle: only the lowest-index post-quantum input may
        # carry the bundle (ES8 §6); every other post-quantum input's witness is its signature
        entries, bundles = {}, 0
        e0_idx = [j for j, (_, s) in enumerate(prevouts) if is_e0(s)]
        for idx in e0_idx:
            i = tx.vin[idx]
            if len(i.witness) not in (1, 2):
                raise Invalid("carrier: witness must be <sig> or <sig> <bundle>")
            if not verify_schnorr(prevouts[idx][1][2:], i.witness[0],
                                  bip341_sighash(tx, idx, prevouts, 0)):
                raise Invalid("carrier: bad signature")
            if len(i.witness) == 2:
                if idx != e0_idx[0]:
                    raise Invalid("evidence: the bundle must be on the lowest-index carrier")
                bundles += 1
                entries = parse_bundle(i.witness[1])
        ec_idx = [j for j, (_, s) in enumerate(prevouts) if is_ec(s)]
        if after_T and ec_idx:
            if not bundles:
                raise Invalid("post-trigger elliptic-curve input without evidence bundle")
            if sorted(entries) != ec_idx:
                raise Invalid("evidence: bundle must have one entry per elliptic-curve input")
        elif bundles:
            raise Invalid("evidence: bundle not allowed before the trigger or without EC inputs")

        free_in, required, escrow_need, pair_out, succ = 0, [], {}, [], {}
        for idx, i in enumerate(tx.vin):
            amount, spk = prevouts[idx]
            coin = self.utxos[(i.txid, i.vout)]
            if is_escrow(spk):
                if len(i.witness) != 1:
                    raise Invalid("escrow spend: witness must be exactly the evidence item")
                kind, pl = parse_escrow_ev(i.witness[0])
                d = pl[0]
                if d.spk() != spk or d.amount != amount:
                    raise Invalid("escrow spend: descriptor does not match the escrow output")
                e = coin.height
                s = d.settle_h if d.cls == CLASS_R else e + p.W    # revision 8.5 (ES8 §7)
                if kind == EV_SETTLE:
                    if h < s:
                        raise Invalid("settlement before W")
                    required.append((d.amount, d.dest_spk))
                elif kind == EV_CHALLENGE_PAIR:
                    if s <= h:  # pair
                        raise Invalid("challenge after the window")
                    required += self._challenge_pair(d, *pl[1:], T)
                else:
                    if h >= s:
                        raise Invalid("challenge after the window")
                    required += self._challenge(d, pl[1], pl[2], pl[3], pl[4], pl[5], e, T, s)
                continue
            if is_e0(spk):
                free_in += amount
                continue
            if not is_ec(spk):
                raise Invalid("prototype: unsupported input type")
            verify_input(tx, idx, i.witness, prevouts)       # untouched witness / scriptSig
            if not after_T:
                free_in += amount
                continue
            kind, pl = entries[idx]
            q = self.protected(coin, T)
            if q is not None and kind in (EV_NONE, EV_COMMIT):
                raise Invalid("protected coin: only a rescue or a bounded release may spend it")
            if kind == EV_RELEASE:
                if q is None:
                    raise Invalid("bounded release: input is not a protected coin")
                born = -1 if coin.height < T else (coin.height - T) // p.P
                if born >= (h - T) // p.P:
                    raise Invalid("bounded release: successor spent in its own period")
                c = tx.vout[idx].value if idx < len(tx.vout) and tx.vout[idx].spk == spk else 0
                loss = amount - c
                if loss <= 0:
                    raise Invalid("bounded release: nothing released")
                if loss > q:
                    raise Invalid("bounded release: loss exceeds the cap")
                if c:
                    succ[idx] = q
                free_in += loss
                continue
            if kind == EV_PAIR:
                if not is_legacy(spk):
                    raise Invalid("pair rescue: P2PK or P2PKH inputs only")
                pair_scriptsig(i.script_sig, spk)          # v2.3: the challenge's form, here too
                a = pl[0]
                self.check_anchor(a, pair_leaf(tx, idx, prevouts[idx]))
                if a.height >= T:  # pair
                    raise Invalid("rescue anchored after the trigger")
                dv, dspk = tx.vout[idx].value, tx.vout[idx].spk      # v2.4: as in a challenge
                if is_escrow(dspk):
                    raise Invalid("E1 evidence: no escrow outputs or descriptor allowed")
                if dv > amount:
                    raise Invalid("pair: its signed output exceeds U's amount")
                pair_out.append(idx)          # U funds output i alone; U's surplus is fee
                continue
            if kind in (EV_RESCUE, EV_COMMIT):
                require_u_all(tx, idx, spk)                   # 8.5.2
            if kind == EV_RESCUE:
                change, a = pl
                check_change(tx, prevouts, change, e0_idx)
                self.check_anchor(a, commit_leaf(tx, prevouts, change))
                if a.height >= T:
                    raise Invalid("rescue anchored after the trigger")
                free_in += amount
            else:
                out_index, dest = pl[0], pl[1]
                if is_escrow(dest):                        # 8.5.1: a settlement could not name it (§4)
                    raise Invalid("escrow destination may not have escrow form")
                if kind == EV_COMMIT:
                    bound, change, a = pl[2], pl[3], pl[4]
                    check_change(tx, prevouts, change, e0_idx)
                    self.check_anchor(a, commit_leaf(tx, prevouts, change))
                    if a.height < T:
                        raise Invalid("E3 commitment anchored before the trigger (use E1)")
                    if a.height > bound:
                        raise Invalid("E3 commitment anchored above the declared bound")
                    if a.height > h - p.k:
                        raise Invalid("E3 commitment younger than k")
                    d = Descriptor(i.txid, i.vout, amount, spk, CLASS_E3, dest, bound)
                else:
                    d = Descriptor(i.txid, i.vout, amount, spk, CLASS_E5, dest, 0)
                if out_index in escrow_need:
                    raise Invalid("two inputs name the same escrow output")
                escrow_need[out_index] = (d.amount, d.spk())

        rest = list(range(len(tx.vout)))
        for oi in succ:
            if oi in escrow_need:
                raise Invalid("bounded release: successor position names an escrow output")
            rest.remove(oi)
        for oi, (amt, s) in escrow_need.items():
            if oi >= len(tx.vout) or (tx.vout[oi].value, tx.vout[oi].spk) != (amt, s):
                raise Invalid("ES3: escrow output does not match its input")
            rest.remove(oi)
        for oi in pair_out:              # v2.4: a direct pair's output is funded by its own U. No entry
            rest.remove(oi)              # names it too: a pair's output never has escrow form, a named one does
        for amt, s in required:          # includes 0x13 re-escrow pairs (revision 8.5)
            hit = next((oi for oi in rest if (tx.vout[oi].value, tx.vout[oi].spk) == (amt, s)), None)
            if hit is None:
                raise Invalid("output fixed by evidence is missing")
            rest.remove(hit)
        for oi in rest:                  # any escrow-form output left after matching (ES8 §4, §9)
            if is_escrow(tx.vout[oi].spk):
                raise Invalid("ES3: escrow output without an escrowed input")
        free_out = sum(tx.vout[oi].value for oi in rest)
        escrow_in = sum(a for a, s in prevouts if is_escrow(s))
        if free_out > free_in or sum(a for a, _ in required) > escrow_in:
            raise Invalid("ES4: outputs exceed value from non-escrowed inputs")

        if self.check_legacy:
            try:
                legacy_consensus_accepts(tx, prevouts)
            except Invalid as ex:
                raise SoftForkViolation(f"rejected by pre-fork rules: {ex}")
        self.caps = succ
        return sum(a for a, _ in prevouts) - sum(o.value for o in tx.vout)

    def _challenge(self, d: Descriptor, ctx_b: bytes, cdesc_b: bytes, other: list,
                   change: tuple, a: AnchorProof, e: int, T: Optional[int], s: int):
        p = self.p
        c = parse_tx(ctx_b)
        u = [j for j, i in enumerate(c.vin) if (i.txid, i.vout) == (d.txid, d.vout)]
        if len(u) != 1:
            raise Invalid("O4: committed tx must spend the original outpoint U exactly once")
        uj = u[0]
        if len(other) != len(c.vin) - 1:
            raise Invalid("O4: prevouts must be given for every committed input other than U")
        cprev, it = [], iter(other)
        for j in range(len(c.vin)):
            cprev.append((d.amount, d.prev_spk) if j == uj else next(it))
        if any(not is_e0(s) for j, (_, s) in enumerate(cprev) if j != uj):
            raise Invalid("O4: committed tx's only elliptic-curve input must be U")
        # revision 8.5: the committed form strips every carrier to <sig>, so each carrier input of
        # a committed tx must have exactly one witness item (no bundle in any position)
        if any(len(c.vin[j].witness) != 1 for j in range(len(c.vin)) if j != uj):
            raise Invalid("committed tx must be given without its evidence")
        verify_input(c, uj, c.vin[uj].witness, cprev)        # U's signature, U's prevout
        require_u_all(c, uj, d.prev_spk)                      # 8.5.2
        check_change(c, cprev, change, [j for j in range(len(c.vin)) if j != uj])
        self.check_anchor(a, commit_leaf(c, cprev, change))   # binds prevouts and change list
        for j in range(len(c.vin)):     # 8.5.2: each carrier's signature, read as data over the declared
            if j != uj and not verify_schnorr(cprev[j][1][2:], c.vin[j].witness[0],       # prevouts, after
                                              bip341_sighash(c, j, cprev, 0)):            # the anchor check
                raise Invalid("committed tx: a carrier's signature does not verify against its declared prevout")
        outs = [(o.value, o.spk) for k, o in enumerate(c.vout) if k not in change]
        esc = [k for k, (_, s) in enumerate(outs) if is_escrow(s)]
        if T is None or a.height >= T:                         # E3 evidence
            if not cdesc_b:
                raise Invalid("E3 evidence must declare one commitment bound")
            cd = Descriptor.parse(cdesc_b)
            if len(esc) != 1 or cd.cls != CLASS_E3 or outs[esc[0]][1] != cd.spk():   # §8 step 1
                raise Invalid("E3 evidence must declare one commitment bound")
            if is_escrow(cd.dest_spk):                                             # step 1, 8.5.1
                raise Invalid("escrow destination may not have escrow form")
            if a.height > cd.commit_h:                                             # step 2
                raise Invalid("E3 evidence anchored above its declared bound")
            if (cd.txid, cd.vout, cd.amount, cd.prev_spk) != (d.txid, d.vout, d.amount, d.prev_spk):
                raise Invalid("E3 evidence: committed escrow does not name E's U")  # step 3
            if d.cls in (CLASS_E3, CLASS_R):                                       # step 4
                if cd.commit_h >= d.commit_h:
                    raise Invalid("E3 challenge must be strictly older than the escrow's commitment")
            elif cd.commit_h > e - p.k:
                raise Invalid("E3 challenge commitment not k blocks older than the escrow")
            if outs[esc[0]][0] != d.amount:                                        # step 5
                raise Invalid("E3 evidence: committed escrow output is not worth U's amount")
            if s > 0xFFFFFFFF:                                                     # step 6
                raise Invalid("re-escrow: settlement height does not fit in 32 bits")
            rd = Descriptor(d.txid, d.vout, d.amount, d.prev_spk, CLASS_R,           # step 7
                            cd.dest_spk, cd.commit_h, s)
            outs[esc[0]] = (d.amount, rd.spk())
        else:
            if cdesc_b or esc:
                raise Invalid("E1 evidence: no escrow outputs or descriptor allowed")
        if sum(v for v, _ in outs) > d.amount:
            raise Invalid("committed outputs exceed the escrowed value")
        return outs

    def _challenge_pair(self, d: Descriptor, idx: int, ver: int, lt: int, seq: int, ss: bytes,
                        wit: list, ov: int, ospk: bytes, a: AnchorProof, T: Optional[int]):
        """Draft (v2.1): per-pair E1 against any escrow of U, with E1's semantics. The position is
        bounded before anything else; U's signature must be SINGLE|ANYONECANPAY and is verified on
        a hash computed from the pair's own fields (no transaction is built); the pair's leaf must
        be anchored below T. The pair's output is then the output this evidence fixes."""
        if not is_legacy(d.prev_spk):
            raise Invalid("pair rescue: P2PK or P2PKH inputs only")
        if idx > MAX_PAIR_INDEX:
            raise Invalid("pair challenge: position beyond any possible transaction")
        self._blanks += idx               # v2.5: counted against the block's budget (apply_block)
        if wit:
            raise Invalid("pair challenge: a P2PK or P2PKH input has no witness")
        sig, pub = pair_scriptsig(ss, d.prev_spk)
        msg = single_acp_sighash(ver, d.txid, d.vout, d.prev_spk, seq, idx, ov, ospk, lt)
        try:
            ok = PublicKey(pub).verify(sig[:-1], msg, hasher=None)
        except Exception:
            ok = False
        if not ok:
            raise Invalid("p2pk: bad signature" if is_p2pk(d.prev_spk) else "p2pkh: bad signature")
        self.check_anchor(a, pair_leaf_fields(idx, d.txid, d.vout, seq, d.amount, d.prev_spk, ss, wit, ov, ospk))
        if T is None or a.height >= T:
            raise Invalid("pair challenge anchored at or after the trigger")
        if is_escrow(ospk):
            raise Invalid("E1 evidence: no escrow outputs or descriptor allowed")
        if ov > d.amount:
            raise Invalid("committed outputs exceed the escrowed value")
        return [(ov, ospk)]

    def apply_block(self, b: Block):
        h = self.height + 1
        saved = (dict(self.utxos), dict(self.headers))
        self.headers[h] = (b.root, b.canary)
        try:
            blanks = 0
            for t in b.txs:
                self.validate(t, h)
                blanks += self._blanks
                if blanks > self.p.pair_blank_budget:   # §19 v2.5
                    raise Invalid("block: per-pair challenges exceed the blank-output budget")
                caps = self.caps
                for i in t.vin:
                    del self.utxos[(i.txid, i.vout)]
                for j, o in enumerate(t.vout):
                    self.utxos[(t.txid, j)] = Coin(o.value, o.spk, h, caps.get(j))
        except Exception:
            self.utxos, self.headers = saved
            raise
        self.height = h


def commitment_tx(root: bytes, nonce: int = 0) -> Tx:
    """A minimal transaction carrying one aggregate root (its inputs are not modelled)."""
    return Tx([TxIn(nonce.to_bytes(32, "little"), 0)], [TxOut(0, op_return(root))])


class Chain:
    """Test harness: keeps blocks so reorgs can be replayed; the Node holds consensus state."""

    def __init__(self, p: Params = Params(), funding=()):
        self.p, self.funding, self.blocks = p, list(funding), []
        self.node = self._fresh()

    def _fresh(self) -> Node:
        n = Node(self.p)
        for op, amt, spk in self.funding:
            n.utxos[op] = Coin(amt, spk, 0)
        return n

    @property
    def h(self) -> int:
        return self.node.height

    def mine(self, txs=(), commit_txs=(), canary=False) -> Block:
        b = Block(list(txs), list(commit_txs), canary)
        self.node.apply_block(b)
        self.blocks.append(b)
        return b

    def mine_to(self, h: int):
        while self.node.height < h:
            self.mine()

    def anchor(self, leaves: list, nonce: int = 0, canary: bool = False) -> list:
        """Mine one block whose single commitment tx anchors all `leaves` under one root."""
        root = agg_root(leaves)
        ctx = commitment_tx(root, nonce + 10_000 * (self.h + 1))
        filler = [commitment_tx(b"\x00" * 32, nonce + 10_000 * (self.h + 1) + 1 + j) for j in range(2)]
        block = [ctx] + filler
        self.mine([], block, canary)
        txids = [t.txid for t in block]
        br = merkle_branch(txids, 0)
        return [AnchorProof(self.h, ctx.ser(witness=False), 0,
                            agg_branch(leaves, k) if len(leaves) > 1 else (), k, br, 0)
                for k in range(len(leaves))]

    def reorg(self, depth: int, new_blocks: list):
        keep = self.blocks[:len(self.blocks) - depth]
        self.node, self.blocks = self._fresh(), []
        for b in keep + list(new_blocks):
            self.node.apply_block(b)
            self.blocks.append(b)
