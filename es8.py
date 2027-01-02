"""ES8 byte-level prototype (revision 8.7 with the revision 8.8 draft's carrier, draft; first written for revision 6): real serialized transactions for evidence-graded
settlement, with the evidence carried in a carrier (post-quantum) input so that every block
stays valid under the rules of nodes that have not upgraded.

Scope (stated so nothing is over-claimed):
  * Inputs spending U: P2WPKH, P2WSH, Taproot key path, legacy P2PKH and bare P2PK, each validated with
    its unchanged witness or scriptSig and unchanged signature hash.
  * Evidence: one bundle, the second witness element of the lowest-index carrier, a P2MR input
    (BIP360 0.13.0, witness v2) spent through the fixed carrier leaf in leaf version 0xc2
    (Hashstone, bitcoin-hashstone/bips 8d59a4c3; revision 8.8 draft, R2 to R5), with one entry per
    post-trigger elliptic-curve input.
  * Escrow outputs E (witness v3), challenges and settlement carry their evidence in E's own
    witness.
  * Tapscript in leaf versions 0xc0 and 0xc2: a minimal interpreter, the authorizing SHRINCS
    predicate (8.8 draft, R6), and BIP363 SHRINCS and P-521 signatures through vendored references
    (vendor/).
  * Not yet: E2, segwit v0 sighash modes other than ALL.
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
MAX_BUNDLE = 6000              # revision 8.7: the carrier's initial-stack element limit (ES8 §6, §14)
EV_NONE, EV_RESCUE, EV_COMMIT = 0x00, 0x01, 0x03
EV_CHALLENGE, EV_SETTLE = 0x10, 0x11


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
        else:
            raise Invalid("evidence: unknown kind")
        pr.end()
        out[idx] = (kind, p)
    r.end()
    return out


def escrow_ev(kind: int, payload: bytes) -> bytes:
    return EV_TAG + bytes([ESCROW_EV_VERSION, kind]) + payload


def challenge_payload(d: "Descriptor", committed: "Tx", cdesc: Optional["Descriptor"],
                      other_prevouts: list, a: AnchorProof, change=(), raw: bool = False) -> bytes:
    """E's descriptor, the committed tx in its committed form (R2a: each carrier's second witness
    element removed), the committed tx's own escrow descriptor (empty for E1), the prevouts of the
    committed tx's inputs other than U, the carrier-change list, and the anchor proof. The prevouts
    and the change list are bound by the anchored leaf, so a presenter cannot alter them. raw=True
    serializes the committed tx exactly as given, for tests of malformed evidence."""
    po = compact(len(other_prevouts)) + b"".join(u64(v) + varbytes(s) for v, s in other_prevouts)
    ctx = committed.ser() if raw else committed_form(committed)
    return (varbytes(d.ser()) + varbytes(ctx) + varbytes(cdesc.ser() if cdesc else b"")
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
    else:
        raise Invalid("evidence: unknown kind")
    r.end()
    return kind, p


# ------------------------------------------------------------------------- carrier and committed form

# Revision 8.8 draft (docs/ES8_8.8_DRAFT.md): a carrier is a P2MR input (Hashstone, BIP360) spent
# through the fixed carrier leaf 0x75 0x30 <48-byte SHRINCS key> 0xac at leaf version 0xc2 (R2). The
# output type, not the leaf, makes an input post-quantum (E0): every P2MR input is E0, and only those
# spent through the carrier leaf are carriers. The carrier stand-in of revisions 8.3 to 8.7 (a witness
# v4 program with a BIP340 signature) is gone.


def is_e0(spk: bytes) -> bool:
    """An output of the post-quantum type: P2MR (revision 8.8 draft)."""
    return len(spk) == 34 and spk[:2] == b"\x52\x20"


def _carrier_parts(witness: list) -> Optional[tuple]:
    """If this witness spends the carrier leaf (its leaf script, the element before the control
    block, is the carrier leaf and its control block names leaf version 0xc2), return
    (witness without an annex, annex or None). Otherwise None: the input is not a carrier."""
    w = list(witness)
    annex = None
    if len(w) >= 3 and w[-1][:1] == b"\x50":
        annex = w.pop()
    if len(w) < 2:
        return None
    script, control = w[-2], w[-1]
    if not (is_carrier_leaf(script) and control[:1] and control[0] & 0xFE == TAPLEAF_C2):
        return None
    return w, annex


def is_carrier_leaf(script: bytes) -> bool:
    return len(script) == 51 and script[:2] == b"\x75\x30" and script[50] == 0xAC


def carrier_inputs(tx: "Tx", prevouts: Optional[list]) -> list:
    """Indices of the inputs spent through the carrier leaf (R2). Without prevouts (a committed form
    read on its own), every input whose witness is a carrier's is counted."""
    return [j for j, i in enumerate(tx.vin)
            if (prevouts is None or is_e0(prevouts[j][1])) and _carrier_parts(i.witness) is not None]


def carrier_leaf_reaches(script: bytes, control: bytes, spk: bytes) -> bool:
    """R2: the script is the carrier leaf, the control block is 0xc3 followed by 32·m bytes with
    1 <= m <= 128, and the Merkle root it gives is the P2MR program of spk."""
    if not (is_carrier_leaf(script) and is_e0(spk)):
        return False
    if len(control) < 33 or (len(control) - 1) % 32 or len(control) > 1 + 32 * 128 or control[0] != 0xC3:
        return False
    k = tapleaf_hash(script, TAPLEAF_C2)
    for j in range(1, len(control), 32):
        k = tapbranch(k, control[j:j + 32])
    return k == spk[2:]


def carrier_hash_type(sig: bytes) -> Optional[int]:
    """R3 and R5 step 1: 0x00 for S bytes, 0x01 for S + 1 bytes ending 0x01, None otherwise
    (including an empty signature). S is fixed by the indicator byte under BIP363."""
    if not sig:
        return None
    size = shrincs363_sig_size(sig[0])
    if len(sig) == size:
        return 0x00
    if len(sig) == size + 1 and sig[size] == 0x01:
        return 0x01
    return None


def committed_form(tx: "Tx", prevouts: Optional[list] = None) -> bytes:
    """ES8 §3 as revised by the 8.8 draft (R2a): the complete signed transaction, serialized with
    witness, after removing the second witness element of every carrier: the bundle or empty element
    of the lowest-index carrier and the empty placeholder of every other. A witness already in the
    committed form (three elements) is left as it is."""
    t = tx.copy()
    for j in carrier_inputs(t, prevouts):
        w = t.vin[j].witness
        if len(w) == 4:
            t.vin[j].witness = [w[0]] + w[2:]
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

def bip341_sighash(tx: Tx, idx: int, prevouts: list, hash_type: int, annex: Optional[bytes] = None,
                   ext: Optional[tuple] = None) -> bytes:
    """prevouts: [(amount, scriptPubKey)] for every input of tx. Key-path spend (ext_flag 0), or with
    ext = (tapleaf_hash, key_version, codesep_pos) the BIP342 script-path message (ext_flag 1)."""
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
    m += bytes([(2 if ext is not None else 0) + (1 if annex is not None else 0)])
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
    if ext is not None:
        leaf_hash, key_version, codesep = ext
        m += leaf_hash + bytes([key_version]) + u32(codesep)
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


def split_annex(witness: list) -> tuple:
    """BIP341: with two or more items, a last item starting 0x50 is the annex."""
    w = list(witness)
    annex = None
    if len(w) >= 2 and w[-1][:1] == b"\x50":
        annex = w.pop()
    return w, annex


def is_script_path(witness: list) -> bool:
    """BIP341: after removing the annex, two or more items is a script-path spend."""
    return len(split_annex(witness)[0]) >= 2


def verify_p2tr(tx: Tx, idx: int, witness: list, prevouts: list, hashstone: bool = True) -> bool:
    """Taproot, either path. Returns True only for a script-path spend that satisfies the
    authorizing SHRINCS predicate in a leaf of version 0xc2 (revision 8.8 draft, R6). hashstone=False
    applies the rules before Hashstone, under which a 0xc2 leaf is an undefined leaf version."""
    if is_script_path(witness):
        return verify_p2tr_scriptpath(tx, idx, witness, prevouts, hashstone)
    verify_p2tr_keypath(tx, idx, witness, prevouts)
    return False


def verify_p2tr_keypath(tx: Tx, idx: int, witness: list, prevouts: list):
    """BIP341 key path: strip an annex (last item starting 0x50 when there are >= 2 items),
    then exactly one signature must remain."""
    w, annex = split_annex(witness)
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


# ---- Taproot script path (BIP341 control block, BIP342 tapscript) and Hashstone's leaf version 0xc2.
#      A minimal tapscript interpreter: pushes, small integers, IF/NOTIF/ELSE/ENDIF (MINIMALIF),
#      VERIFY, the stack, size, numeric and hash opcodes Hashstone's vectors use, EQUAL[VERIFY], NOP,
#      and CHECKSIG, CHECKSIGVERIFY and CHECKSIGADD: BIP340 in leaf version 0xc0, and in leaf version
#      0xc2 by key length (32 secp256k1, 48 SHRINCS under BIP363, 66 P-521). Any other opcode is
#      PROTO.TAPSCRIPT_OPCODE. Revisions 8.6 and 8.7 pinned the OP_CHECKSHRINCS draft's three opcodes
#      in leaf version 0xc0; Hashstone removed them, and revision 8.8 (draft) follows it.

TAPLEAF_TAPSCRIPT = 0xC0
OP_CHECKSIG, OP_CHECKSIGVERIFY = 0xAC, 0xAD
SHRINCS_CTX = b"bitcoin/tapscript"


def _load_vendor(name: str):
    import importlib.util
    import pathlib
    path = pathlib.Path(__file__).resolve().with_name("vendor") / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---- Revision 8.8 (draft): Hashstone. Leaf version 0xc2 (bitcoin-hashstone/bips 8d59a4c3,
#      bip-tapscript-c2.md): OP_CHECKSIG, OP_CHECKSIGVERIFY and OP_CHECKSIGADD select the scheme by
#      key length (32 secp256k1, 48 SHRINCS under BIP363 at 19e39029f7, 66 P-521 Schnorr), every
#      stack element and push may be 6,000 bytes, and checks are charged 50, 250 or 1,000, or 201.
#      P2MR (BIP360 0.13.0, same commit): witness version 2, a script tree with no key path.
#      Both references are vendored unmodified (vendor/PROVENANCE.md).
TAPLEAF_C2 = 0xC2
SHRINCS363 = _load_vendor("shrincs_bip363_19e39029")
P521 = _load_vendor("p521_schnorr_8d59a4c3")
P2MR_PREFIX = b"\x52\x20"            # OP_2 PUSH32: witness v2 program (BIP360)


def shrincs363_sig_size(indicator: int) -> int:
    """The signature length S under BIP363 at 19e39029f7 (leaf 0xc2 draft, signature check step 5)."""
    if indicator == 255:
        return 5777
    d = 255 - indicator
    return 1 + 16 + (min(d, 32) + 7) // 8 + 2 + 512 + 16 * d


def is_p2mr(spk: bytes) -> bool:
    return len(spk) == 34 and spk[:2] == P2MR_PREFIX


TAPSCRIPT_SUCCESS = ({80, 98} | set(range(126, 130)) | set(range(131, 135)) | {137, 138, 141, 142}
                     | set(range(149, 154)) | set(range(187, 255)))


def tapleaf_hash(script: bytes, version: int = TAPLEAF_TAPSCRIPT) -> bytes:
    return tagged("TapLeaf", bytes([version]) + varbytes(script))


def tapbranch(a: bytes, b: bytes) -> bytes:
    return tagged("TapBranch", min(a, b) + max(a, b))


CARRIER_SIBLING = tapleaf_hash(b"\x6a", TAPLEAF_TAPSCRIPT)   # OP_RETURN: the carrier leaf's unspendable sibling


def taptree(scripts: list, leaf_version: int = TAPLEAF_TAPSCRIPT) -> tuple:
    """A balanced tree of tapscript leaves. Returns (merkle root, [path for each leaf])."""
    nodes = [(tapleaf_hash(s, leaf_version), [i]) for i, s in enumerate(scripts)]
    paths = [b"" for _ in scripts]
    while len(nodes) > 1:
        nxt = []
        for k in range(0, len(nodes) - 1, 2):
            (ha, la), (hb, lb) = nodes[k], nodes[k + 1]
            for i in la:
                paths[i] += hb
            for i in lb:
                paths[i] += ha
            nxt.append((tapbranch(ha, hb), la + lb))
        if len(nodes) % 2:
            nxt.append(nodes[-1])
        nodes = nxt
    return nodes[0][0], paths


def p2tr_scripts(internal: PrivateKey, scripts: list, leaf_version: int = TAPLEAF_TAPSCRIPT) -> tuple:
    """A P2TR output with an internal key and tapscript leaves, all of one leaf version. Returns
    (scriptPubKey, tweaked private key for the key path, [control block for each leaf])."""
    root, paths = taptree(scripts, leaf_version)
    tk, q = taproot_tweak(internal, root)
    parity = 1 if tk.public_key.format(compressed=True)[0] == 3 else 0
    px = internal.public_key.format(compressed=True)[1:]
    return p2tr(q), tk, [bytes([leaf_version | parity]) + px + p for p in paths]


def shrincs_key(key: PrivateKey) -> bytes:
    """The 48-byte BIP363 test key derived from this secp256k1 key (shrincs363_keypair)."""
    return shrincs363_keypair(key)[1]


def _even(key: PrivateKey) -> PrivateKey:
    return key if key.public_key.format()[0] == 2 else PrivateKey.from_int(SECP_N - key.to_int())


def tapscript_sighash(tx: Tx, idx: int, prevouts: list, hash_type: int, script: bytes,
                      key_version: int, annex: Optional[bytes] = None, codesep: int = 0xFFFFFFFF,
                      leaf_version: int = TAPLEAF_TAPSCRIPT) -> bytes:
    return bip341_sighash(tx, idx, prevouts, hash_type, annex,
                          (tapleaf_hash(script, leaf_version), key_version, codesep))


def sign_tapscript(tx: Tx, idx: int, key: PrivateKey, prevouts: list, script: bytes, hash_type: int = 0,
                   shrincs: bool = False, annex: Optional[bytes] = None, stateless: bool = False,
                   leaf_version: int = TAPLEAF_TAPSCRIPT) -> bytes:
    """A BIP340 signature (key_version 0x00) or, in leaf version 0xc2, a BIP363 SHRINCS signature
    (0x03) for one leaf. SHRINCS test signatures are deterministic: stateful ones use state 0 of the
    key's tree, which a real signer would never reuse; stateless ones use deterministic signing."""
    msg = tapscript_sighash(tx, idx, prevouts, hash_type, script, 0x03 if shrincs else 0x00, annex,
                            0xFFFFFFFF, leaf_version)
    if shrincs:
        sig = SHRINCS363.shrincs_sign(msg, SHRINCS_CTX, shrincs363_keypair(key)[0], None if stateless else 0, None)
        assert isinstance(sig, bytes)
    else:
        sig = _even(key).sign_schnorr(msg, b"\x00" * 32)
    return sig if hash_type == 0 else sig + bytes([hash_type])


def parse_tapscript(script: bytes, success_ops=frozenset()) -> tuple:
    """Parsed instructions [(opcode, payload or None)], and whether an OP_SUCCESSx was reached.
    BIP342 decodes in order: an OP_SUCCESSx makes the script succeed, but only if every push
    before it decoded; a push running past the end fails."""
    out, i = [], 0
    while i < len(script):
        op = script[i]
        i += 1
        if op in success_ops:
            return out, True
        if 0x01 <= op <= 0x4B:
            n = op
        elif op in (0x4C, 0x4D, 0x4E):
            w = {0x4C: 1, 0x4D: 2, 0x4E: 4}[op]
            if i + w > len(script):
                raise Invalid("tapscript: push past the end of the script")
            n = int.from_bytes(script[i:i + w], "little")
            i += w
        else:
            out.append((op, None))
            continue
        if i + n > len(script):
            raise Invalid("tapscript: push past the end of the script")
        out.append((op, script[i:i + n]))
        i += n
    return out, False


def _cast_bool(b: bytes) -> bool:
    for k, x in enumerate(b):
        if x:
            return not (k == len(b) - 1 and x == 0x80)
    return False


def _need(st: list, k: int) -> None:
    if len(st) < k:
        raise IndexError


def _num4(b: bytes) -> int:
    if len(b) > 4:
        raise Invalid("tapscript: numeric operand longer than 4 bytes")
    return _scriptnum_value(b)


def _op_pick(st: list, roll: bool) -> None:
    _need(st, 2)
    n = _num4(st.pop())
    if n < 0 or n >= len(st):
        raise IndexError
    v = st[-n - 1]
    if roll:
        del st[-n - 1]
    st.append(v)


def _op_ifdup(st):
    _need(st, 1)
    if _cast_bool(st[-1]):
        st.append(st[-1])


def _op_nip(st):
    _need(st, 2)
    del st[-2]


def _op_rot(st):
    _need(st, 3)
    st.append(st.pop(-3))


def _op_tuck(st):
    _need(st, 2)
    st.insert(-2, st[-1])


def _op_2rot(st):
    _need(st, 6)
    a, b = st.pop(-6), st.pop(-5)
    st.extend([a, b])


def _op_2swap(st):
    _need(st, 4)
    st[-4:] = st[-2:] + st[-4:-2]


def _op_size(st):
    _need(st, 1)
    st.append(_scriptnum(len(st[-1])))


def _op_numequal(st):
    _need(st, 2)
    b, a = _num4(st.pop()), _num4(st.pop())
    st.append(b"\x01" if a == b else b"")


def _op_sha256(st):
    _need(st, 1)
    st.append(sha256(st.pop()))


def _op_hash(st, f):
    _need(st, 1)
    st.append(f(st.pop()))


def _op_3dup(st):
    _need(st, 3)
    st.extend(st[-3:])


def _op_over(st):
    _need(st, 2)
    st.append(st[-2])


def _op_2over(st):
    _need(st, 4)
    st.extend(st[-4:-2])


# Opcodes added for the reference implementation's vectors (pq_script_assets.json), with Bitcoin
# Core's semantics: OP_3DUP, OP_2OVER, OP_2ROT, OP_2SWAP, OP_IFDUP, OP_NIP, OP_OVER, OP_PICK,
# OP_ROLL, OP_ROT, OP_TUCK, OP_SIZE, OP_NUMEQUAL, OP_SHA256.
_STACK_OPS = {0x6F: _op_3dup, 0x70: _op_2over, 0x71: _op_2rot, 0x72: _op_2swap, 0x73: _op_ifdup,
              0x77: _op_nip, 0x78: _op_over, 0x79: lambda st: _op_pick(st, False),
              0x7A: lambda st: _op_pick(st, True), 0x7B: _op_rot, 0x7D: _op_tuck, 0x82: _op_size,
              0x9C: _op_numequal, 0xA8: _op_sha256,
              0x74: lambda st: st.append(_scriptnum(len(st))),            # OP_DEPTH
              0xA6: lambda st: _op_hash(st, lambda b: hashlib.new("ripemd160", b).digest()),
              0xA7: lambda st: _op_hash(st, lambda b: hashlib.sha1(b).digest()),
              0xA9: lambda st: _op_hash(st, hash160),
              0xAA: lambda st: _op_hash(st, lambda b: sha256(sha256(b)))}


def _sig_and_type(sig: bytes, size: int) -> tuple:
    """BIP342 encoding: exactly `size` bytes is SIGHASH_DEFAULT; one more byte is the hash type,
    which may not be 0x00. Anything else fails."""
    if len(sig) == size:
        return sig, 0x00
    if len(sig) == size + 1 and sig[size] != 0x00:
        return sig[:size], sig[size]
    raise Invalid("tapscript: bad signature encoding")


def _c2_charge(pk: bytes, sig: bytes) -> tuple:
    """Steps 1 to 4 of the 0xc2 signature check (bip-tapscript-c2.md): (charge, scheme). Charge 0
    means unsatisfied (empty signature, nothing charged); scheme "unknown" is satisfied without
    verification. An empty key fails the script."""
    if not pk:
        raise Invalid("tapscript: empty public key")
    if not sig:
        return 0, None
    if len(pk) == 32:
        return 50, "secp256k1"
    if len(pk) == 48:
        return (1000 if sig[0] == 255 else 250), "shrincs"
    if len(pk) == 66:
        return 201, "p521"
    return 50, "unknown"


def _c2_verify(tx, idx, prevouts, script, annex, codesep, scheme: str, pk: bytes, sig: bytes) -> int:
    """Steps 5 to 9: split the signature, build the message, verify. Returns the hash type; a
    malformed or invalid signature fails the script."""
    size, kv = {"secp256k1": (64, 0x00), "p521": (132, 0x04)}.get(scheme, (None, 0x03))
    if scheme == "shrincs":
        size = shrincs363_sig_size(sig[0])
    body, ht = _sig_and_type(sig, size)
    msg = tapscript_sighash(tx, idx, prevouts, ht, script, kv, annex, codesep, TAPLEAF_C2)
    if scheme == "secp256k1":
        good = verify_schnorr(pk, body, msg)
    elif scheme == "shrincs":
        good = bool(SHRINCS363.shrincs_verify(msg, body, SHRINCS_CTX, pk))
    else:
        try:
            good = bool(P521.verify(msg, pk, body))
        except Exception:
            good = False
    if not good:
        if scheme == "secp256k1":
            raise Invalid("tapscript: bad signature")
        if scheme == "shrincs":
            raise Invalid("tapscript: bad SHRINCS signature")
        raise Invalid("tapscript: bad P-521 signature")
    return ht


def run_tapscript(tx: Tx, idx: int, script: bytes, stack: list, prevouts: list, annex: Optional[bytes],
                  witness_size: int, leaf_version: int = TAPLEAF_TAPSCRIPT) -> bool:
    """Execute one leaf. Returns the authorizing SHRINCS record for this input and leaf: True only
    if a qualifying check ran (docs/MINIMAL_CORE.md, conditions 1 to 3) and the leaf succeeded.
    leaf_version 0xc2 applies Hashstone's leaf rules (revision 8.8 draft); it is only passed when the
    hashstone deployment is active."""
    c2 = leaf_version == TAPLEAF_C2
    ins, succeeded = parse_tapscript(script, TAPSCRIPT_SUCCESS)    # 0xc2 keeps BIP342's OP_SUCCESSx set
    if succeeded:
        return False                                       # OP_SUCCESSx: valid, nothing recorded
    limit = 6000 if c2 else 520
    if any(len(e) > limit for e in stack):
        raise Invalid("tapscript: initial stack element too large")
    if len(stack) > 1000:
        raise Invalid("tapscript: stack too large")
    budget = 50 + witness_size
    st, alt, ex, record, codesep = list(stack), [], [], False, 0xFFFFFFFF
    for n, (op, data) in enumerate(ins):
        live = all(ex)
        if data is not None:
            if len(data) > limit:
                raise Invalid("tapscript: push too large")
            if live:
                st.append(data)
                if len(st) + len(alt) > 1000:
                    raise Invalid("tapscript: stack too large")
            continue
        if op in (0x65, 0x66):                             # OP_VERIF, OP_VERNOTIF: fail even unexecuted
            raise Invalid("tapscript: OP_VERIF or OP_VERNOTIF")
        if op in (0x63, 0x64):                             # OP_IF, OP_NOTIF
            v = False
            if live:
                if not st:
                    raise Invalid("tapscript: IF without an argument")
                a = st.pop()
                if a not in (b"", b"\x01"):
                    raise Invalid("tapscript: MINIMALIF")
                v = (a == b"\x01") == (op == 0x63)
            ex.append(v)
            continue
        if op == 0x67:                                     # OP_ELSE
            if not ex:
                raise Invalid("tapscript: unbalanced conditional")
            ex[-1] = not ex[-1]
            continue
        if op == 0x68:                                     # OP_ENDIF
            if not ex:
                raise Invalid("tapscript: unbalanced conditional")
            ex.pop()
            continue
        if not live:
            continue
        try:
            if op == 0x00:
                st.append(b"")
            elif op == 0x4F:
                st.append(b"\x81")
            elif 0x51 <= op <= 0x60:
                st.append(bytes([op - 0x50]))
            elif op == 0x61:
                pass
            elif op == 0x6A:                               # OP_RETURN
                raise Invalid("tapscript: OP_RETURN")
            elif op == 0x6D:                               # OP_2DROP
                st.pop(); st.pop()
            elif op == 0x6E:                               # OP_2DUP
                if len(st) < 2:
                    raise IndexError
                st.extend(st[-2:])
            elif op in _STACK_OPS:                         # Core's stack, size, numeric and hash opcodes
                _STACK_OPS[op](st)
            elif op == 0x91:                               # OP_NOT
                a = st.pop()
                if len(a) > 4:
                    raise Invalid("tapscript: numeric operand longer than 4 bytes")
                st.append(b"\x01" if _scriptnum_value(a) == 0 else b"")
            elif op == 0xAB:                               # OP_CODESEPARATOR (BIP342: opcode position)
                codesep = n
            elif op in (0xAE, 0xAF):                       # disabled in tapscript (BIP342)
                raise Invalid("tapscript: OP_CHECKMULTISIG is disabled")
            elif op == 0x69:                               # OP_VERIFY
                if not _cast_bool(st.pop()):
                    raise Invalid("tapscript: VERIFY failed")
            elif op == 0x75:
                st.pop()
            elif op == 0x76:
                st.append(st[-1])
            elif op == 0x7C:
                st[-1], st[-2] = st[-2], st[-1]
            elif op == 0x6B:
                alt.append(st.pop())
            elif op == 0x6C:
                st.append(alt.pop())
            elif op in (0x87, 0x88):                       # OP_EQUAL[VERIFY]
                b2, b1 = st.pop(), st.pop()
                if op == 0x88:
                    if b1 != b2:
                        raise Invalid("tapscript: EQUALVERIFY failed")
                else:
                    st.append(b"\x01" if b1 == b2 else b"")
            elif c2 and op in (OP_CHECKSIG, OP_CHECKSIGVERIFY, 0xBA):   # leaf version 0xc2
                if op == 0xBA:
                    pk, num, sig = st.pop(), st.pop(), st.pop()
                    if len(num) > 4:
                        raise Invalid("tapscript: numeric operand longer than 4 bytes")
                else:
                    pk, sig = st.pop(), st.pop()
                charge, verified = _c2_charge(pk, sig)
                budget -= charge
                if budget < 0:
                    raise Invalid("tapscript: sigops budget exceeded")
                ht = None
                if verified in ("secp256k1", "shrincs", "p521"):
                    ht = _c2_verify(tx, idx, prevouts, script, annex, codesep, verified, pk, sig)
                res = verified is not None
                if op == 0xBA:
                    st.append(_scriptnum(_scriptnum_value(num) + (1 if res else 0)))
                elif op == OP_CHECKSIGVERIFY:
                    if not res:
                        raise Invalid("tapscript: CHECKSIGVERIFY failed")
                else:
                    st.append(b"\x01" if res else b"")
                # revision 8.8 draft, R6: the authorizing SHRINCS flag, set as the check runs
                prev = ins[n - 1] if n else (None, None)
                direct = prev[0] == 0x30 and prev[1] is not None and len(prev[1]) == 48 and prev[1] == pk
                form = op == OP_CHECKSIGVERIFY or (op == OP_CHECKSIG and n == len(ins) - 1)
                if verified == "shrincs" and direct and form and ht in (0x00, 0x01):
                    record = True
            elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY, 0xBA):   # BIP342; 0xBA is OP_CHECKSIGADD
                if op == 0xBA:
                    pk, num, sig = st.pop(), st.pop(), st.pop()
                    if len(num) > 4:
                        raise Invalid("tapscript: numeric operand longer than 4 bytes")
                else:
                    pk, sig = st.pop(), st.pop()
                if sig:
                    budget -= 50
                    if budget < 0:
                        raise Invalid("tapscript: sigops budget exceeded")
                if not pk:
                    raise Invalid("tapscript: empty public key")
                ok = b""
                if sig and len(pk) == 32:
                    s64, ht = _sig_and_type(sig, 64)
                    if not verify_schnorr(pk, s64, tapscript_sighash(tx, idx, prevouts, ht, script, 0x00, annex, codesep)):
                        raise Invalid("tapscript: bad signature")
                    ok = b"\x01"
                elif sig:
                    ok = b"\x01"                           # unknown key type
                if op == 0xBA:
                    st.append(_scriptnum(_scriptnum_value(num) + (1 if ok else 0)))
                elif op == OP_CHECKSIGVERIFY:
                    if not ok:
                        raise Invalid("tapscript: CHECKSIGVERIFY failed")
                else:
                    st.append(ok)
            else:
                raise Invalid("tapscript: opcode not in prototype")
        except IndexError:
            raise Invalid("tapscript: stack underflow")
        if len(st) + len(alt) > 1000:
            raise Invalid("tapscript: stack too large")
    if ex:
        raise Invalid("tapscript: unbalanced conditional")
    if len(st) != 1 or not _cast_bool(st[0]):
        raise Invalid("tapscript: script failed or stack not clean")
    return record


def _scriptnum_value(b: bytes) -> int:
    if not b:
        return 0
    v = int.from_bytes(b, "little") & ~(0x80 << (8 * (len(b) - 1)))
    return -v if b[-1] & 0x80 else v


def _scriptnum(n: int) -> bytes:
    if n == 0:
        return b""
    a, out = abs(n), bytearray()
    while a:
        out.append(a & 0xFF)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if n < 0 else 0x00)
    elif n < 0:
        out[-1] |= 0x80
    return bytes(out)


def taproot_output_key(internal_x: bytes, merkle_root: bytes) -> Optional[tuple]:
    """BIP341: Q = lift_x(P) + int(hash_TapTweak(P || root)) * G, as (x bytes, parity), or None."""
    from secp import G, N, _add, _lift_x, _mul
    pt = _lift_x(int.from_bytes(internal_x, "big"))
    t = int.from_bytes(tagged("TapTweak", internal_x + merkle_root), "big")
    if pt is None or t >= N:
        return None
    q = _add(pt, _mul(t, G))
    return None if q is None else (q[0].to_bytes(32, "big"), q[1] & 1)


def taproot_commits(control: bytes, script: bytes, output_key: bytes) -> bool:
    """BIP341 script-path commitment: the control block's leaf version, internal key and path, with
    this script, reproduce the output key and its parity."""
    k = tapleaf_hash(script, control[0] & 0xFE)
    for j in range(33, len(control), 32):
        k = tapbranch(k, control[j:j + 32])
    q = taproot_output_key(control[1:33], k)
    return q is not None and q[0] == output_key and q[1] == control[0] & 1


def verify_p2tr_scriptpath(tx: Tx, idx: int, witness: list, prevouts: list, hashstone: bool = True) -> bool:
    """BIP341 script path: the last item is the control block, the one before it the leaf script,
    the rest the initial stack. Returns the SHRINCS predicate record (False unless a 0xc2 leaf runs)."""
    w, annex = split_annex(witness)
    control, script, stack = w[-1], w[-2], w[:-2]
    if len(control) < 33 or (len(control) - 33) % 32 or len(control) > 33 + 32 * 128:
        raise Invalid("taproot: bad control block")
    if not taproot_commits(control, script, prevouts[idx][1][2:]):
        raise Invalid("taproot: control block does not commit to the script")
    leaf = control[0] & 0xFE
    size = len(compact(len(witness))) + sum(len(varbytes(x)) for x in witness)
    if leaf == TAPLEAF_C2 and hashstone:
        return run_tapscript(tx, idx, script, stack, prevouts, annex, size, TAPLEAF_C2)
    if leaf != TAPLEAF_TAPSCRIPT:
        return False                                       # BIP342: other leaf versions are unencumbered
    return run_tapscript(tx, idx, script, stack, prevouts, annex, size)


def verify_p2mr(tx: Tx, idx: int, witness: list, prevouts: list) -> bool:
    """BIP360 0.13.0 (bitcoin-hashstone/bips 8d59a4c3): a P2MR spend. Applies only where the
    hashstone deployment is active; before it, a P2MR output is an unknown witness version. Returns
    the authorizing SHRINCS flag of the leaf it runs (revision 8.8 draft, R6)."""
    w = list(witness)
    if len(w) < 2:
        raise Invalid("p2mr: fewer than two witness elements")
    annex = None
    if w[-1][:1] == b"\x50":
        if len(w) == 2:
            raise Invalid("p2mr: two elements, the last an annex")
        annex = w.pop()
    control, script, stack = w[-1], w[-2], w[:-2]
    if len(control) < 1 or (len(control) - 1) % 32 or len(control) > 1 + 32 * 128:
        raise Invalid("p2mr: bad control block")
    if not control[0] & 1:
        raise Invalid("p2mr: control byte's low bit not set")
    leaf = control[0] & 0xFE
    k = tapleaf_hash(script, leaf)
    for j in range(1, len(control), 32):
        k = tapbranch(k, control[j:j + 32])
    if k != prevouts[idx][1][2:]:
        raise Invalid("p2mr: control block does not commit to the script")
    size = len(compact(len(witness))) + sum(len(varbytes(x)) for x in witness)
    if leaf in (TAPLEAF_TAPSCRIPT, TAPLEAF_C2):            # leaves run at every depth (0.13.0)
        return run_tapscript(tx, idx, script, stack, prevouts, annex, size, leaf)
    return False                                           # other leaf versions are unencumbered


# ---- P2WSH with a minimal interpreter (pushes, small ints, DEPTH, DROP, EQUAL[VERIFY],
#      CHECKSIG, CHECKMULTISIG), enough to show that evidence never reaches the script

def p2wsh(script: bytes) -> bytes:
    return b"\x00\x20" + sha256(script)


def _num(n: int) -> bytes:
    return b"" if n == 0 else bytes([n]) if n < 0x80 else (n).to_bytes(2, "little")


# OP_VERIF and OP_VERNOTIF, and the fifteen disabled opcodes (OP_CAT, OP_SUBSTR, OP_LEFT, OP_RIGHT,
# OP_INVERT, OP_AND, OP_OR, OP_XOR, OP_2MUL, OP_2DIV, OP_MUL, OP_DIV, OP_MOD, OP_LSHIFT, OP_RSHIFT): in
# Bitcoin's interpreter these fail a segwit v0 script even in an unexecuted branch.
P2WSH_ALWAYS_FAIL = frozenset({0x65, 0x66, 0x7E, 0x7F, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x8D, 0x8E,
                               0x95, 0x96, 0x97, 0x98, 0x99})


def run_p2wsh(tx: Tx, idx: int, witness: list, spk: bytes, amount: int):
    try:
        _run_p2wsh(tx, idx, witness, spk, amount)
    except IndexError:
        raise Invalid("p2wsh: stack underflow")


def _run_p2wsh(tx: Tx, idx: int, witness: list, spk: bytes, amount: int):
    if not witness:
        raise Invalid("p2wsh: empty witness")
    script, stack = witness[-1], list(witness[:-1])
    if sha256(script) != spk[2:]:
        raise Invalid("p2wsh: witness script does not match")
    if any(len(e) > 520 for e in stack):                   # BIP141: witness stack items for v0 scripts
        raise Invalid("p2wsh: witness item too large")

    def checksig(sig, pub):
        if not sig or sig[-1] != 0x01:
            return False
        digest = bip143_sighash_code(tx, idx, script, amount)
        try:
            return PublicKey(pub).verify(sig[:-1], digest, hasher=None)
        except Exception:
            return False

    if len(script) > 10000:                                # MAX_SCRIPT_SIZE
        raise Invalid("p2wsh: script too large")
    i, ex, ops = 0, [], 0
    while i < len(script):
        if i and len(stack) > 1000:                        # MAX_STACK_SIZE, checked after every opcode
            raise Invalid("p2wsh: stack too large")        # as in Bitcoin; no initial check for v0
        op = script[i]
        i += 1
        live = all(ex)
        if op > 0x60:                                      # every non-push opcode counts, executed or not
            ops += 1
            if ops > 201:
                raise Invalid("p2wsh: too many opcodes")
        if op in P2WSH_ALWAYS_FAIL:                        # fail even in an unexecuted branch
            raise Invalid("p2wsh: disabled opcode")
        if op in (0x63, 0x64):                             # OP_IF, OP_NOTIF
            v = False
            if live:
                if not stack:
                    raise Invalid("p2wsh: IF without an argument")
                v = _cast_bool(stack.pop()) == (op == 0x63)
            ex.append(v)
            continue
        if op in (0x67, 0x68):                             # OP_ELSE, OP_ENDIF
            if not ex:
                raise Invalid("p2wsh: unbalanced conditional")
            if op == 0x67:
                ex[-1] = not ex[-1]
            else:
                ex.pop()
            continue
        if 0x01 <= op <= 0x4e:                             # direct pushes and OP_PUSHDATA1/2/4, parsed
            if op <= 0x4b:                                 # whether or not the branch executes
                n = op
            else:
                w = {0x4c: 1, 0x4d: 2, 0x4e: 4}[op]
                if i + w > len(script):
                    raise Invalid("p2wsh: push past the end of the script")
                n = int.from_bytes(script[i:i + w], "little")
                i += w
            if i + n > len(script):
                raise Invalid("p2wsh: push past the end of the script")
            if n > 520:                                    # MAX_SCRIPT_ELEMENT_SIZE, executed or not
                raise Invalid("p2wsh: push too large")
            if live:
                stack.append(script[i:i + n])
            i += n
            continue
        if not live:
            continue
        if op >= 0xba:                                     # undefined in segwit v0, incl. 0xd2-0xd4
            raise Invalid("p2wsh: bad opcode")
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
            nb = stack.pop()
            if len(nb) > 4:
                raise Invalid("p2wsh: numeric operand longer than 4 bytes")
            n = _scriptnum_value(nb)
            if not 0 <= n <= 20:
                raise Invalid("p2wsh: CHECKMULTISIG key count out of range")
            ops += n                                       # each key counts towards the 201 limit
            if ops > 201:
                raise Invalid("p2wsh: too many opcodes")
            pubs = [stack.pop() for _ in range(n)][::-1]
            mb = stack.pop()
            if len(mb) > 4:
                raise Invalid("p2wsh: numeric operand longer than 4 bytes")
            m = _scriptnum_value(mb)
            if not 0 <= m <= n:
                raise Invalid("p2wsh: CHECKMULTISIG signature count out of range")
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
    if script and len(stack) > 1000:                       # after the last opcode
        raise Invalid("p2wsh: stack too large")
    if ex:
        raise Invalid("p2wsh: unbalanced conditional")
    if len(stack) != 1 or not _cast_bool(stack[0]):         # CastToBool: 0x80 and all-zero bytes are false
        raise Invalid("p2wsh: script failed or stack not clean")


def sign_p2wsh_sig(tx: Tx, idx: int, key: PrivateKey, script: bytes, amount: int) -> bytes:
    return ecdsa_sign(key, bip143_sighash_code(tx, idx, script, amount)) + b"\x01"


# ---- Carriers (revision 8.8 draft, R2): a P2MR output whose tree holds the carrier leaf at depth 1,
#      beside a fixed unspendable leaf (OP_RETURN at leaf version 0xc0), so that the control block
#      is 0xc3 followed by that leaf's hash. Test keys are deterministic SHRINCS keys under BIP363 at
#      19e39029f7, derived from a secp256k1 key.

_SHRINCS363_KEYS: dict = {}


def shrincs363_keypair(key: PrivateKey) -> tuple:
    """A deterministic BIP363 key pair for tests and vectors (unbalanced stateful tree of depth 4).
    Returns (secret key, 48-byte public key)."""
    k = key.to_int()
    if k not in _SHRINCS363_KEYS:
        b = k.to_bytes(32, "big")
        seed = sha256(b"ES8/shrincs363-seed/0" + b) + sha256(b"ES8/shrincs363-seed/1" + b)[:16]
        kp = SHRINCS363.shrincs_keygen(seed, bytes([SHRINCS363.FXMSS_SHAPE_UNBALANCED, 4]))
        assert isinstance(kp, tuple)
        _SHRINCS363_KEYS[k] = kp
    return _SHRINCS363_KEYS[k]


def carrier_leaf(pk48: bytes) -> bytes:
    assert len(pk48) == 48
    return b"\x75\x30" + pk48 + b"\xac"


def carrier_output(key: PrivateKey) -> tuple:
    """(scriptPubKey, carrier leaf, control block) for the carrier of this key."""
    script = carrier_leaf(shrincs363_keypair(key)[1])
    root = tapbranch(tapleaf_hash(script, TAPLEAF_C2), CARRIER_SIBLING)
    return b"\x52\x20" + root, script, bytes([TAPLEAF_C2 | 1]) + CARRIER_SIBLING


def e0_standin(key: PrivateKey) -> bytes:
    """The carrier scriptPubKey of this key (kept under its old name for the tests)."""
    return carrier_output(key)[0]


def carrier_sig(tx: Tx, idx: int, key: PrivateKey, prevouts: list, hash_type: int = 0,
                stateless: bool = False) -> bytes:
    """A SHRINCS signature of this carrier input under the carrier leaf (R3, R5). Stateful test
    signatures reuse state 0 of the key's tree, which a real signer must never do."""
    _, script, _ = carrier_output(key)
    msg = tapscript_sighash(tx, idx, prevouts, hash_type, script, 0x03, None, 0xFFFFFFFF, TAPLEAF_C2)
    sig = SHRINCS363.shrincs_sign(msg, SHRINCS_CTX, shrincs363_keypair(key)[0], None if stateless else 0, None)
    assert isinstance(sig, bytes)
    return sig if hash_type == 0 else sig + bytes([hash_type])


def sign_e0(tx: Tx, idx: int, key: PrivateKey, prevouts: list, hash_type: int = 0):
    """Sign a carrier input: <sig> <empty> <carrier leaf> <control block>. A bundle, if any, goes in
    the second element afterwards; the signature does not cover it."""
    _, script, control = carrier_output(key)
    tx.vin[idx].witness = [carrier_sig(tx, idx, key, prevouts, hash_type), b"", script, control]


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
        ok = PublicKey(pub).verify(sig[:-1], digest, hasher=None)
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
    base, acp = hash_type & 0x1f, bool(hash_type & 0x80)
    if base == 0x03 and idx >= len(tx.vout):
        return (1).to_bytes(32, "little")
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


def sign_p2pkh(tx: "Tx", idx: int, key: PrivateKey):
    pub = key.public_key.format()
    sig = ecdsa_sign(key, legacy_sighash(tx, idx, p2pkh(pub), 1)) + b"\x01"
    tx.vin[idx].script_sig = push(sig) + push(pub)


def verify_p2pkh(tx: "Tx", idx: int, spk: bytes, witness: list):
    if witness:
        raise Invalid("p2pkh: unexpected witness")
    r = Reader(tx.vin[idx].script_sig)
    n = r.take(1)[0]
    sig = r.take(n)
    n = r.take(1)[0]
    pub = r.take(n)
    r.end()
    if hash160(pub) != spk[3:23] or sig[-1:] != b"\x01":
        raise Invalid("p2pkh: wrong key or sighash type")
    try:
        ok = PublicKey(pub).verify(sig[:-1], legacy_sighash(tx, idx, spk, 1), hasher=None)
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


def sign_p2pk(tx: "Tx", idx: int, key: PrivateKey, spk: bytes):
    sig = ecdsa_sign(key, legacy_sighash(tx, idx, spk, 1)) + b"\x01"
    tx.vin[idx].script_sig = push(sig)


def verify_p2pk(tx: "Tx", idx: int, spk: bytes, witness: list):
    if witness:
        raise Invalid("p2pk: unexpected witness")
    r = Reader(tx.vin[idx].script_sig)
    n = r.take(1)[0]
    sig = r.take(n)
    r.end()
    if sig[-1:] != b"\x01":
        raise Invalid("p2pk: wrong sighash type")
    try:
        ok = PublicKey(spk[1:-1]).verify(sig[:-1], legacy_sighash(tx, idx, spk, 1), hasher=None)
    except Exception:
        ok = False
    if not ok:
        raise Invalid("p2pk: bad signature")


def verify_input(tx: "Tx", idx: int, witness: list, prevouts: list, hashstone: bool = True) -> bool:
    """Dispatch on the spent output's type; the input's own witness and script are untouched.
    Returns True only for a Taproot script-path spend satisfying the SHRINCS predicate."""
    amount, spk = prevouts[idx]
    if is_p2wpkh(spk):
        verify_p2wpkh(tx, idx, witness, spk, amount)
    elif len(spk) == 34 and spk[:2] == b"\x00\x20":
        run_p2wsh(tx, idx, witness, spk, amount)
    elif len(spk) == 34 and spk[:2] == b"\x51\x20":
        return verify_p2tr(tx, idx, witness, prevouts, hashstone)
    elif is_p2mr(spk):
        if hashstone:
            return verify_p2mr(tx, idx, witness, prevouts)
        return False                                       # before hashstone: unknown witness version
    elif is_p2pkh(spk):
        verify_p2pkh(tx, idx, spk, witness)
    elif is_p2pk(spk):
        verify_p2pk(tx, idx, spk, witness)
    else:
        raise Invalid("prototype: unsupported input type")
    return False


def require_key_path_u(tx: "Tx", idx: int, spk: bytes):
    """Excluded from the first soft fork (docs/MINIMAL_CORE.md, decision register): U's spend in E1 or
    E3 evidence must not be a Taproot script-path spend."""
    if len(spk) == 34 and spk[:2] == b"\x51\x20" and is_script_path(tx.vin[idx].witness):
        raise Invalid("whole-transaction evidence: a Taproot U must be spent through the key path")


def u_hash_type(tx: "Tx", idx: int, spk: bytes) -> int:
    """Revision 8.5.2: the hash type of U's signature, read from its witness or scriptSig. Called
    only after U's signature has verified, so the encoding is already known to be valid."""
    if len(spk) == 34 and spk[:2] == b"\x51\x20":
        w = list(tx.vin[idx].witness)
        if len(w) >= 2 and w[-1][:1] == b"\x50":
            w.pop()
        if len(w) >= 2:
            # A script-path U has no single signature whose hash type this rule could read; revision
            # 8.6 rejects it first (require_key_path_u, EV.U_SCRIPT_PATH), so it never reaches here.
            return 0x01
        return 0x01 if len(w[0]) == 64 else w[0][64]          # 64 bytes is SIGHASH_DEFAULT (ALL)
    if is_p2pk(spk) or is_p2pkh(spk):
        r = Reader(tx.vin[idx].script_sig)
        return r.take(r.take(1)[0])[-1]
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

def pre_fork_accepts(tx: "Tx", prevouts: list, hashstone: bool = False) -> None:
    """The rules a node without ES8 applies to each input (BIP141/BIP341 as in Core's
    VerifyWitnessProgram and VerifyScript): known types must verify exactly as today; unknown witness
    versions accept any witness. With hashstone, P2MR (witness v2) and leaf version 0xc2 are known
    and verified under Hashstone's rules (revision 8.8 draft, R1). Escrow outputs (witness v3) are an
    unknown version either way. Raises Invalid. A transaction spending one outpoint twice is
    rejected, as Core's CheckTransaction does."""
    if len({(i.txid, i.vout) for i in tx.vin}) != len(tx.vin):
        raise Invalid("duplicate input")
    for idx, i in enumerate(tx.vin):
        amount, spk = prevouts[idx]
        if is_p2pkh(spk) or is_p2pk(spk) or is_p2wpkh(spk) or (len(spk) == 34 and spk[:2] in (b"\x00\x20", b"\x51\x20")):
            verify_input(tx, idx, i.witness, prevouts, hashstone=hashstone)
        elif hashstone and is_p2mr(spk):
            verify_p2mr(tx, idx, i.witness, prevouts)
        elif len(spk) == 34 and 0x52 <= spk[0] <= 0x60 and spk[1] == 0x20:
            continue                                     # unknown witness version: anything goes
        else:
            raise Invalid("legacy rules: output type not modelled")
    if sum(o.value for o in tx.vout) > sum(a for a, _ in prevouts):
        raise Invalid("outputs exceed inputs")             # Core's CheckTxInputs (8.8)


def legacy_consensus_accepts(tx: "Tx", prevouts: list) -> None:
    """The rules of a node with neither Hashstone nor ES8 (today's rules)."""
    pre_fork_accepts(tx, prevouts, hashstone=False)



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
    "evidence: bundle larger than 6,000 bytes": "EV.BUNDLE_SIZE",
    "evidence: entries must be in strictly increasing input order": "EV.ENTRY_ORDER",
    "evidence: unknown kind": "EV.KIND",
    "evidence: unknown version": "EV.ESCROW_VERSION",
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
    "p2wsh: bad opcode": "SIG.P2WSH_BAD_OPCODE",
    "p2wsh: IF without an argument": "SIG.P2WSH_IF_ARGUMENT",
    "p2wsh: unbalanced conditional": "SIG.P2WSH_UNBALANCED_CONDITIONAL",
    "p2wsh: push past the end of the script": "SIG.P2WSH_PUSH_PAST_END",
    "p2wsh: push too large": "SIG.P2WSH_PUSH_SIZE",
    "p2wsh: disabled opcode": "SIG.P2WSH_DISABLED_OPCODE",
    "p2wsh: too many opcodes": "SIG.P2WSH_OP_COUNT",
    "p2wsh: script too large": "SIG.P2WSH_SCRIPT_SIZE",
    "p2wsh: stack underflow": "SIG.P2WSH_UNDERFLOW",
    "p2wsh: stack too large": "SIG.P2WSH_STACK_SIZE",
    "p2wsh: numeric operand longer than 4 bytes": "SIG.P2WSH_NUM_SIZE",
    "p2wsh: CHECKMULTISIG key count out of range": "SIG.P2WSH_PUBKEY_COUNT",
    "p2wsh: CHECKMULTISIG signature count out of range": "SIG.P2WSH_SIG_COUNT",
    "tapscript: OP_VERIF or OP_VERNOTIF": "SIG.TAPSCRIPT_VERIF",
    "p2wsh: witness item too large": "SIG.P2WSH_ITEM_SIZE",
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
    "legacy rules: output type not modelled": "PROTO.OUTPUT_TYPE",
    "duplicate input": "TX.DUPLICATE_INPUT",
    "missing or spent input": "TX.MISSING_INPUT",
    "outputs exceed inputs": "TX.OUTPUTS_EXCEED_INPUTS",
    "carrier: witness must be <sig> <x> <carrier leaf> <control block>": "CARRIER.WITNESS",
    "carrier: leaf or control block is not the carrier's": "CARRIER.LEAF",
    "carrier: a carrier other than the lowest-index one must have an empty second element": "CARRIER.PLACEHOLDER",
    "carrier: signature must be SIGHASH_DEFAULT or SIGHASH_ALL": "CARRIER.SIGHASH",
    "committed tx: a carrier's leaf does not reach its declared prevout": "CHAL.CARRIER_LEAF",
    "committed tx: a carrier's signature must be SIGHASH_DEFAULT or SIGHASH_ALL": "CHAL.CARRIER_SIGHASH",
    "carrier: bad signature": "CARRIER.SIGNATURE",
    "committed tx: a carrier's signature does not verify against its declared prevout": "CHAL.CARRIER_SIGNATURE",
    "whole-transaction evidence: U must be signed SIGHASH_ALL": "EV.U_SIGHASH",
    "escrow spend: witness must be exactly the evidence item": "ESCROW.WITNESS",
    "escrow spend: descriptor does not match the escrow output": "ESCROW.DESCRIPTOR",
    "settlement before W": "ESCROW.EARLY_SETTLEMENT",
    "challenge after the window": "ESCROW.LATE_CHALLENGE",
    "rescue anchored after the trigger": "CLASS.E1_AFTER_T",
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
    "whole-transaction evidence: a Taproot U must be spent through the key path": "EV.U_SCRIPT_PATH",
    "taproot: bad control block": "SIG.TAPROOT_CONTROL",
    "taproot: control block does not commit to the script": "SIG.TAPROOT_COMMITMENT",
    "tapscript: push past the end of the script": "SIG.TAPSCRIPT_DECODE",
    "tapscript: initial stack element too large": "SIG.TAPSCRIPT_SIZE",
    "tapscript: push too large": "SIG.TAPSCRIPT_PUSH_SIZE",
    "tapscript: stack too large": "SIG.TAPSCRIPT_STACK",
    "tapscript: IF without an argument": "SIG.TAPSCRIPT_IF_ARGUMENT",
    "tapscript: MINIMALIF": "SIG.TAPSCRIPT_MINIMALIF",
    "tapscript: unbalanced conditional": "SIG.TAPSCRIPT_UNBALANCED",
    "tapscript: VERIFY failed": "SIG.TAPSCRIPT_VERIFY",
    "tapscript: EQUALVERIFY failed": "SIG.TAPSCRIPT_EQUALVERIFY",
    "tapscript: stack underflow": "SIG.TAPSCRIPT_UNDERFLOW",
    "tapscript: script failed or stack not clean": "SIG.TAPSCRIPT",
    "tapscript: sigops budget exceeded": "SIG.TAPSCRIPT_BUDGET",
    "tapscript: empty public key": "SIG.TAPSCRIPT_EMPTY_KEY",
    "tapscript: bad signature encoding": "SIG.TAPSCRIPT_ENCODING",
    "tapscript: bad signature": "SIG.TAPSCRIPT_CHECKSIG",
    "tapscript: CHECKSIGVERIFY failed": "SIG.TAPSCRIPT_CHECKSIGVERIFY",
    "tapscript: numeric operand longer than 4 bytes": "SIG.TAPSCRIPT_NUM_SIZE",
    "tapscript: OP_RETURN": "SIG.TAPSCRIPT_RETURN",
    "tapscript: OP_CHECKMULTISIG is disabled": "SIG.TAPSCRIPT_DISABLED",
    "tapscript: bad SHRINCS signature": "SIG.TAPSCRIPT_SHRINCS",
    "tapscript: bad P-521 signature": "SIG.TAPSCRIPT_P521",                              # 8.8 draft
    "p2mr: fewer than two witness elements": "SIG.P2MR_WITNESS_SIZE",                    # 8.8 draft
    "p2mr: two elements, the last an annex": "SIG.P2MR_ANNEX",                           # 8.8 draft
    "p2mr: bad control block": "SIG.P2MR_CONTROL_SIZE",                                  # 8.8 draft
    "p2mr: control byte's low bit not set": "SIG.P2MR_CONTROL_BIT",                      # 8.8 draft
    "p2mr: control block does not commit to the script": "SIG.P2MR_COMMITMENT",          # 8.8 draft
    "tapscript: opcode not in prototype": "PROTO.TAPSCRIPT_OPCODE",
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
    d: int = 0                 # unused when T is fixed; must be at least 1 when T is None (§7)
    # revision 8.8 draft, R1. Test fixture, not a rule: both deployments active from height 0.
    # ES8 is in force at h only if h >= hashstone_h and h >= es8_h.
    hashstone_h: int = 0
    es8_h: int = 0

    def __post_init__(self):
        if self.T is None and self.d < 1:
            raise ValueError("a canary-derived trigger needs d >= 1 (revision 8.6, §7)")


@dataclass
class Coin:
    amount: int
    spk: bytes
    height: int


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
    __slots__ = ("p", "utxos", "headers", "height", "check_legacy")

    def __init__(self, p: Params = Params(), check_legacy: bool = True):
        self.p, self.utxos, self.headers, self.height = p, {}, {}, -1
        self.check_legacy = check_legacy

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

    @staticmethod
    def check_carrier(tx: Tx, idx: int, prevouts: list, first: bool):
        """R2 and R3 of the revision 8.8 draft, for an input spent through the carrier leaf."""
        parts = _carrier_parts(tx.vin[idx].witness)
        w, annex = parts
        if annex is not None or len(w) != 4:
            raise Invalid("carrier: witness must be <sig> <x> <carrier leaf> <control block>")
        sig, x, script, control = w
        if not carrier_leaf_reaches(script, control, prevouts[idx][1]):
            raise Invalid("carrier: leaf or control block is not the carrier's")
        if not first and x:
            raise Invalid("carrier: a carrier other than the lowest-index one must have an empty second element")
        if first and len(x) > MAX_BUNDLE:
            # ES8 §6 (8.7): checked once the bundle item is identified, before the carrier's own script,
            # whose 6,000-byte element limit would also reject it; the order is not normative (§17)
            raise Invalid("evidence: bundle larger than 6,000 bytes")
        if carrier_hash_type(sig) is None:
            raise Invalid("carrier: signature must be SIGHASH_DEFAULT or SIGHASH_ALL")
        try:
            verify_p2mr(tx, idx, tx.vin[idx].witness, prevouts)
        except Invalid:
            raise Invalid("carrier: bad signature")

    def validate(self, tx: Tx, h: int) -> int:
        p = self.p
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
        if h < p.hashstone_h or h < p.es8_h:
            # revision 8.8 draft, R1: ES8 is inactive here. No input is classified, the trigger is not
            # evaluated, no bundle is parsed and no escrow rule applies; today's rules, or Hashstone's
            # where it is active, decide alone.
            pre_fork_accepts(tx, prevouts, hashstone=h >= p.hashstone_h)     # checks value too
            return sum(a for a, _ in prevouts) - sum(o.value for o in tx.vout)
        T = self.trigger()
        after_T = T is not None and h >= T

        # post-quantum inputs (revision 8.8 draft, R2 and R3): every P2MR input is E0; those spent
        # through the carrier leaf are carriers, and only the lowest-index carrier's second element
        # is ever read as the bundle
        entries, bundles = {}, 0
        e0_idx = [j for j, (_, s) in enumerate(prevouts) if is_e0(s)]
        car_idx = [j for j in e0_idx if _carrier_parts(tx.vin[j].witness) is not None]
        for idx in e0_idx:
            if idx not in car_idx:
                verify_p2mr(tx, idx, tx.vin[idx].witness, prevouts)     # an E0 input that is not a carrier
                continue
            self.check_carrier(tx, idx, prevouts, first=idx == car_idx[0])
            x = tx.vin[idx].witness[1]
            if idx == car_idx[0] and x:                  # its size was checked in check_carrier (8.7)
                bundles += 1
                entries = parse_bundle(x)
        # a Taproot script-path spend that satisfies the SHRINCS predicate is E0, not an
        # elliptic-curve input (R6); every other P2TR spend stays EC
        tr_e0 = {j for j, (_, s) in enumerate(prevouts)
                 if len(s) == 34 and s[:2] == b"\x51\x20" and is_script_path(tx.vin[j].witness)
                 and verify_input(tx, j, tx.vin[j].witness, prevouts)}
        ec_idx = [j for j, (_, s) in enumerate(prevouts) if is_ec(s) and j not in tr_e0]
        if after_T and ec_idx:
            if not bundles:
                raise Invalid("post-trigger elliptic-curve input without evidence bundle")
            if sorted(entries) != ec_idx:
                raise Invalid("evidence: bundle must have one entry per elliptic-curve input")
        elif bundles:
            raise Invalid("evidence: bundle not allowed before the trigger or without EC inputs")

        free_in, required, escrow_need = 0, [], {}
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
                else:
                    if h >= s:
                        raise Invalid("challenge after the window")
                    required += self._challenge(d, pl[1], pl[2], pl[3], pl[4], pl[5], e, T, s)
                continue
            if is_e0(spk) or idx in tr_e0:
                free_in += amount
                continue
            if not is_ec(spk):
                raise Invalid("prototype: unsupported input type")
            verify_input(tx, idx, i.witness, prevouts)       # untouched witness / scriptSig
            if not after_T:
                free_in += amount
                continue
            kind, pl = entries[idx]
            if kind in (EV_RESCUE, EV_COMMIT):
                require_key_path_u(tx, idx, spk)
                require_u_all(tx, idx, spk)                   # 8.5.2
            if kind == EV_RESCUE:
                change, a = pl
                check_change(tx, prevouts, change, car_idx)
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
                    check_change(tx, prevouts, change, car_idx)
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
        for oi, (amt, s) in escrow_need.items():
            if oi >= len(tx.vout) or (tx.vout[oi].value, tx.vout[oi].spk) != (amt, s):
                raise Invalid("ES3: escrow output does not match its input")
            rest.remove(oi)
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
        # revision 8.8 draft, R2a and R4: the committed form leaves every carrier with exactly three
        # witness elements, <sig> <carrier leaf> <control block>
        if any(len(c.vin[j].witness) != 3 for j in range(len(c.vin)) if j != uj):
            raise Invalid("committed tx must be given without its evidence")
        verify_input(c, uj, c.vin[uj].witness, cprev)        # U's signature, U's prevout
        require_key_path_u(c, uj, d.prev_spk)
        require_u_all(c, uj, d.prev_spk)                      # 8.5.2
        check_change(c, cprev, change, [j for j in range(len(c.vin)) if j != uj])
        self.check_anchor(a, commit_leaf(c, cprev, change))   # binds prevouts and change list
        for j in range(len(c.vin)):     # R4, after the anchor check: leaf, hash type, then signature (R5)
            if j == uj:
                continue
            sig, script, control = c.vin[j].witness
            if not carrier_leaf_reaches(script, control, cprev[j][1]):
                raise Invalid("committed tx: a carrier's leaf does not reach its declared prevout")
            ht = carrier_hash_type(sig)
            if ht is None:
                raise Invalid("committed tx: a carrier's signature must be SIGHASH_DEFAULT or SIGHASH_ALL")
            body = sig if ht == 0x00 else sig[:-1]
            msg = tapscript_sighash(c, j, cprev, ht, script, 0x03, None, 0xFFFFFFFF, TAPLEAF_C2)
            if not SHRINCS363.shrincs_verify(msg, body, SHRINCS_CTX, script[2:50]):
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

    def apply_block(self, b: Block):
        h = self.height + 1
        saved = (dict(self.utxos), dict(self.headers))
        self.headers[h] = (b.root, b.canary)
        try:
            for t in b.txs:
                self.validate(t, h)
                for i in t.vin:
                    del self.utxos[(i.txid, i.vout)]
                for j, o in enumerate(t.vout):
                    self.utxos[(t.txid, j)] = Coin(o.value, o.spk, h)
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
