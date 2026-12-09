"""Evidence-graded settlement (ES0-ES7): executable model.

Specification: "Phase 4 replacement: evidence-graded settlement" (SPEC_ES.md), and
docs/history/SETTLEMENT_DRAFT.md. The baseline Phase 4 model (model.py) is left untouched.

Consensus state is deliberately limited to two things, enforced by __slots__:
    * the UTXO set (outpoint -> Coin(out, height))
    * block headers (height -> merkle root of that block's commitments)
Validation of a transaction receives only a View over those two, so any rule that needed
a claim table, registration index or binding table would have nowhere to live.

Cryptography is abstract, as in model.py: a signature by an elliptic-curve key is valid
if the World says the signer could have produced it at the relevant height. The World is
physics (who holds which key, who has a quantum computer, which public keys are known),
not consensus state.
"""
from __future__ import annotations

import dataclasses
import hashlib
from dataclasses import dataclass, field
from typing import Optional


def H(*parts) -> str:
    return hashlib.sha256("|".join(map(repr, parts)).encode()).hexdigest()[:16]


class Invalid(Exception):
    pass


# --------------------------------------------------------------------------- world

@dataclass(frozen=True)
class Key:
    id: str
    kind: str = "EC"          # "EC" (quantum-vulnerable) or "PQ"
    exposed_type: bool = False  # P2PK / P2TR key path: public key on-chain from creation


class World:
    """Physics, not consensus: who can produce which signature when."""

    def __init__(self):
        self.owners: dict[str, set] = {}
        self.quantum: dict[str, int] = {}
        self.exposed: dict[str, int] = {}
        self.offchain: dict[tuple, int] = {}   # (actor, key id) -> height learned

    def give(self, actor, key: Key):
        self.owners.setdefault(key.id, set()).add(actor)

    def is_owner(self, actor, key: Key) -> bool:
        return actor in self.owners.get(key.id, set())

    def expose(self, key: Key, h: int):
        self.exposed.setdefault(key.id, h)

    def knows_pubkey(self, actor, key: Key, h: int) -> bool:
        if self.is_owner(actor, key) or key.exposed_type:
            return True
        e = self.exposed.get(key.id)
        o = self.offchain.get((actor, key.id))
        return (e is not None and e <= h) or (o is not None and o <= h)

    def can_sign(self, actor, key: Key, h: int) -> bool:
        if self.is_owner(actor, key):
            return True
        if key.kind != "EC":
            return False                       # nobody breaks post-quantum keys
        q = self.quantum.get(actor)
        return q is not None and q <= h and self.knows_pubkey(actor, key, h)


# --------------------------------------------------------------------------- data

@dataclass(frozen=True)
class EscrowMeta:          # ES3: what an escrow output commits to
    outpoint: tuple
    prev_value: int
    prev_script: Key
    cls: str               # "E3", "E5", or "R" (re-escrow created by an E3 challenge, revision 8.5)
    dest: Key              # spender's destination D_s
    commit_h: Optional[int] = None   # E3/R: declared bound on the commitment's height (else None)
    settle_h: Optional[int] = None   # R only: settlement height inherited from the escrow it replaced


@dataclass(frozen=True)
class Out:
    value: int
    script: Optional[Key] = None
    escrow: Optional[EscrowMeta] = None


@dataclass(frozen=True)
class AnchorProof:
    """Stand-in for a merkle path: the block's full leaf list, checked against its header."""
    height: int
    leaves: tuple
    leaf: str


@dataclass(frozen=True)
class Committed:
    """A signed transaction committed earlier (pre-signed rescue or hidden-key commitment)."""
    inputs: tuple          # outpoints
    outputs: tuple         # Out
    signer: str
    sigs: tuple = ()       # signature bytes stand-in, one per input (witness)

    @property
    def hash(self) -> str:
        """Committed digest: the complete signed transaction with every evidence field empty
        (spec ES8). commit_h is a declared bound chosen before signing, so it is included."""
        return H("tx", self.inputs, self.outputs, self.signer, self.sigs)


@dataclass(frozen=True)
class Pact:
    """v3: the recovery key is a many-time post-quantum key that signs spends directly."""
    script: Key            # the EC key it covers
    salt: str
    signer: str            # who produced the BIP-322 control proof (at anchor time)
    rk: Key                # many-time post-quantum recovery key

    @property
    def commitment(self) -> str:
        return H("PACT/v3", self.script.id, self.salt, self.signer, self.rk.id)


@dataclass(frozen=True)
class CommitEv:            # E1 if anchored before T, E3 otherwise
    anchor: AnchorProof


@dataclass(frozen=True)
class PactEv:              # E2
    pact: Pact
    anchor: AnchorProof
    auth: str              # who signs the transaction with the recovery key


@dataclass(frozen=True)
class ChallengeCommit:     # challenge with E1/E3 evidence: reveal the committed transaction
    committed: Committed
    anchor: AnchorProof


@dataclass(frozen=True)
class ChallengePact:       # challenge with E2 evidence
    pact: Pact
    anchor: AnchorProof
    auth: str


@dataclass(frozen=True)
class Input:
    outpoint: tuple
    signer: Optional[str] = None
    evidence: object = None
    sig: str = ""          # signature bytes stand-in; malleating it changes the committed digest


@dataclass
class Tx:
    inputs: list
    outputs: list
    coinbase: bool = False      # harness funding only; no inputs, any value
    tag: str = ""               # makes otherwise identical txs distinct

    def committed(self, signer) -> Committed:
        """The committed form: the signed transaction without its evidence (ES8). Nothing is
        zeroed: commit_h is a bound declared before signing, not the commitment's own height."""
        return Committed(tuple(i.outpoint for i in self.inputs), tuple(self.outputs), signer,
                         tuple(i.sig for i in self.inputs))

    @property
    def txid(self) -> str:      # excludes evidence (witness), like a txid
        return H("txid", tuple((i.outpoint, i.signer, i.sig) for i in self.inputs),
                 tuple(self.outputs), self.coinbase, self.tag)


@dataclass
class Block:
    txs: list = field(default_factory=list)
    commitments: list = field(default_factory=list)   # OP_RETURN data in this block
    canary: bool = False                               # block carries the trigger event

    @property
    def root(self) -> str:
        return H("root", tuple(self.commitments))

    @property
    def header(self) -> tuple:
        return (self.root, self.canary)


@dataclass(frozen=True)
class Coin:
    out: Out
    height: int


@dataclass(frozen=True)
class Params:
    T: Optional[int] = 100  # fixed trigger height; None = derive from the canary in headers
    W: int = 20             # escrow window
    k: int = 20             # minimum age (reorg depth) of a post-trigger commitment
    d: int = 0              # canary mode: T = canary height + d


# --------------------------------------------------------------------------- view

class View:
    """Everything validation may read. Counts reads so tests can show nothing else is used."""

    def __init__(self, utxos: dict, headers: dict):
        self._u, self._h = utxos, headers
        self.reads = {"utxo": 0, "header": 0}

    def utxo(self, op) -> Coin:
        self.reads["utxo"] += 1
        c = self._u.get(op)
        if c is None:
            raise Invalid(f"missing or spent input {op}")
        return c

    def header(self, h) -> str:
        self.reads["header"] += 1
        r = self._h.get(h)
        if r is None:
            raise Invalid(f"no header at height {h}")
        return r[0]

    def trigger(self, p) -> Optional[int]:
        """ES0: T from a parameter, or from the first canary header on this chain."""
        if p.T is not None:
            return p.T
        for h in sorted(self._h):
            if self._h[h][1]:
                return h + p.d
        return None


def check_anchor(v: View, a: AnchorProof, leaf: str):
    if a.leaf != leaf or leaf not in a.leaves or v.header(a.height) != H("root", a.leaves):
        raise Invalid("anchor proof does not verify against the header")


# --------------------------------------------------------------------------- rules

def classify_and_check(tx: Tx, v: View, w: World, p: Params, h: int):
    """Validate one transaction at height h using only the View. Returns nothing; raises."""
    if tx.coinbase:
        if tx.inputs or any(o.escrow for o in tx.outputs):
            raise Invalid("bad coinbase")
        return
    T = v.trigger(p)
    after_T = T is not None and h >= T
    regular_in = 0                    # value free to fund ordinary outputs and fee
    escrowed: dict[tuple, Coin] = {}  # outpoint -> coin, for inputs that must be escrowed
    escrow_cls: dict[tuple, str] = {}
    required: list[Out] = []          # outputs fixed by evidence (challenge / settlement)
    req_value = 0
    seen = set()

    for inp in tx.inputs:
        if inp.outpoint in seen:
            raise Invalid("duplicate input")
        seen.add(inp.outpoint)
        coin = v.utxo(inp.outpoint)
        out = coin.out

        if out.escrow is not None:                         # ES5 / ES6
            m, e = out.escrow, coin.height
            s = m.settle_h if m.cls == "R" else e + p.W   # revision 8.5: settlement height
            if h < s:
                ev = inp.evidence
                if isinstance(ev, ChallengeCommit):
                    c = ev.committed
                    check_anchor(v, ev.anchor, H("commit", c.hash))
                    # model limitation: committed transactions here have the single input U.
                    # The byte-level rules (ES8 §8) allow U plus carrier inputs; that case is
                    # tested only in es8.py, not in this model.
                    if c.inputs != (m.outpoint,):
                        raise Invalid("O4: challenge needs a single-input committed tx for this outpoint")
                    ca = ev.anchor.height
                    e3 = T is None or ca >= T
                    if e3:                                 # E3 evidence
                        # priority is the committed tx's declared bound, checked against its anchor
                        bounds = {o.escrow.commit_h for o in c.outputs if o.escrow}
                        if len(bounds) != 1 or None in bounds:
                            raise Invalid("E3 evidence must declare one commitment bound")
                        bound = bounds.pop()
                        if ca > bound:
                            raise Invalid("E3 evidence anchored above its declared bound")
                        if m.cls in ("E3", "R"):
                            # older commitment wins: strictly lower declared bound
                            if bound >= m.commit_h:
                                raise Invalid("E3 challenge must be strictly older than the escrow's commitment")
                        elif bound > e - p.k:
                            raise Invalid("E3 challenge commitment not k blocks older than the escrow")
                    if not w.can_sign(c.signer, m.prev_script, ca):
                        raise Invalid("committed tx could not have been signed when committed")
                    # revision 8.5: an E3 challenge re-escrows with the same settlement height
                    # (8.4.5 paid the committed escrow output's destination directly, which let a
                    # spender challenge his own escrow and finish at once)
                    outs = []
                    for o in c.outputs:
                        if o.escrow is None:
                            outs.append(o)
                            continue
                        if not e3:
                            raise Invalid("E1 evidence: no escrow outputs allowed")
                        ce = o.escrow
                        if (ce.cls != "E3" or (ce.outpoint, ce.prev_value, ce.prev_script)
                                != (m.outpoint, m.prev_value, m.prev_script)):
                            raise Invalid("E3 evidence: committed escrow does not match E's U")
                        if o.value != m.prev_value:
                            raise Invalid("E3 evidence: committed escrow output is not worth U's amount")
                        outs.append(Out(m.prev_value, None, EscrowMeta(
                            m.outpoint, m.prev_value, m.prev_script, "R", ce.dest, ce.commit_h, s)))
                    if sum(o.value for o in outs) > m.prev_value:
                        raise Invalid("committed outputs exceed the escrowed value")
                    required += outs
                    req_value += m.prev_value
                elif isinstance(ev, ChallengePact):
                    check_pact(v, w, T, ev.pact, ev.anchor, ev.auth, m.prev_script)
                    regular_in += m.prev_value             # the recovery key decides where it goes
                else:
                    raise Invalid("escrow spent before W without valid challenge evidence")
            else:
                if inp.evidence is not None:
                    raise Invalid("challenge after the window (at or after the settlement height)")
                required.append(Out(m.prev_value, m.dest))
                req_value += m.prev_value
            continue

        key = out.script
        if key.kind == "PQ":
            if not w.is_owner(inp.signer, key):
                raise Invalid("post-quantum signature invalid")
            regular_in += out.value
            continue

        # elliptic-curve input: the script itself must be satisfied now
        if not w.can_sign(inp.signer, key, h):
            raise Invalid("cannot sign")
        if not after_T:
            regular_in += out.value
            continue

        ev = inp.evidence
        if isinstance(ev, CommitEv):
            check_anchor(v, ev.anchor, H("commit", tx.committed(inp.signer).hash))
            ca = ev.anchor.height
            if not w.can_sign(inp.signer, key, ca):
                raise Invalid("commitment to a tx the committer could not sign")
            if ca < T:                                      # E1: immediate
                regular_in += out.value
            else:                                           # E3: escrowed
                if ca > h - p.k:
                    raise Invalid("E3 commitment younger than k")
                escrowed[inp.outpoint], escrow_cls[inp.outpoint] = coin, ("E3", ca)
        elif isinstance(ev, PactEv):                        # E2: immediate
            check_pact(v, w, T, ev.pact, ev.anchor, ev.auth, key)
            regular_in += out.value
        elif ev is None:                                    # E5: escrowed
            escrowed[inp.outpoint], escrow_cls[inp.outpoint] = coin, ("E5", None)
        else:
            raise Invalid("unknown evidence")

    # outputs: re-escrows required by E3 challenges are matched first (revision 8.5);
    # the remaining escrow outputs must match escrowed inputs one to one (ES3)
    escrow_outs = [o for o in tx.outputs if o.escrow is not None]
    for r in [r for r in required if r.escrow is not None]:
        if r not in escrow_outs:
            raise Invalid("required re-escrow output is missing")
        escrow_outs.remove(r)
        required.remove(r)
    if len(escrow_outs) != len(escrowed):
        raise Invalid("ES3: one escrow output per escrowed input, and no others")
    for o in escrow_outs:
        m = o.escrow
        c = escrowed.get(m.outpoint)
        if (c is None or o.value != c.out.value or m.prev_value != c.out.value
                or m.prev_script != c.out.script
                or m.cls != escrow_cls[m.outpoint][0]
                or o.script is not None):
            raise Invalid("ES3: escrow output does not match its input")
        anchor_h = escrow_cls[m.outpoint][1]
        if m.cls == "E5" and m.commit_h is not None:
            raise Invalid("ES3: an E5 escrow declares no commitment bound")
        if m.cls == "E3" and (m.commit_h is None or m.commit_h < anchor_h):
            raise Invalid("ES3: commitment anchored above the declared bound")
    rest = [o for o in tx.outputs if o.escrow is None]
    for r in required:                                       # evidence-fixed outputs
        if r not in rest:
            raise Invalid("output fixed by evidence is missing")
        rest.remove(r)
    if sum(o.value for o in rest) > regular_in:
        raise Invalid("ES4: outputs exceed value from non-escrowed inputs (no fee from escrow)")


def check_pact(v, w: World, T, pact: Pact, anchor, auth, key: Key):
    if pact.script != key:
        raise Invalid("PACT covers another script")
    check_anchor(v, anchor, pact.commitment)
    if T is None or anchor.height >= T:
        raise Invalid("PACT not anchored before the trigger")
    if not w.can_sign(pact.signer, key, anchor.height):
        raise Invalid("PACT control proof could not have been signed")
    if not w.is_owner(auth, pact.rk):
        raise Invalid("transaction not signed by the PACT's recovery key")


# --------------------------------------------------------------------------- node

class Node:
    __slots__ = ("utxos", "headers", "p", "w", "height", "last_reads")

    def __init__(self, p: Params, w: World, utxos=None, headers=None, height=-1):
        self.p, self.w = p, w
        self.utxos: dict = dict(utxos or {})
        self.headers: dict = dict(headers or {})
        self.height = height
        self.last_reads = None

    def snapshot(self):
        """Everything a fresh node needs: the UTXO set and the headers. Nothing else."""
        return dict(self.utxos), dict(self.headers), self.height

    def apply(self, b: Block):
        h = self.height + 1
        utxos = dict(self.utxos)
        headers = dict(self.headers)
        headers[h] = b.header                     # a block's own commitments are citable
        view = View(utxos, headers)
        for tx in b.txs:
            classify_and_check(tx, view, self.w, self.p, h)
            for inp in tx.inputs:
                c = utxos.pop(inp.outpoint)
                if c.out.script is not None and c.out.script.kind == "EC":
                    self.w.expose(c.out.script, h)
                ev = inp.evidence
                if isinstance(ev, ChallengeCommit):
                    self.w.expose(c.out.escrow.prev_script, h)
            for i, o in enumerate(tx.outputs):
                utxos[(tx.txid, i)] = Coin(o, h)
        self.utxos, self.headers, self.height = utxos, headers, h
        self.last_reads = view.reads
        return self

    def balance(self, key: Key) -> int:
        return sum(c.out.value for c in self.utxos.values() if c.out.script == key)

    def escrows(self):
        return {op: c for op, c in self.utxos.items() if c.out.escrow is not None}


class Chain:
    """Test harness: keeps the block list so reorgs can be replayed. Not consensus state."""

    def __init__(self, p: Params = Params(), w: Optional[World] = None):
        self.p, self.w = p, w or World()
        self.blocks: list[Block] = []
        self.node = Node(p, self.w)

    def mine(self, txs=(), commitments=(), canary=False):
        b = Block(list(txs), list(commitments), canary)
        self.node.apply(b)
        self.blocks.append(b)
        return b

    def mine_to(self, h):
        while self.node.height < h - 1:
            self.mine()

    def anchor(self, leaf) -> AnchorProof:
        """Put `leaf` in the next block and return its proof."""
        b = self.mine(commitments=[leaf])
        return AnchorProof(self.node.height, tuple(b.commitments), leaf)

    def reorg(self, depth, new_blocks):
        kept = self.blocks[:len(self.blocks) - depth]
        self.node = Node(self.p, self.w)
        self.blocks = []
        for b in kept + list(new_blocks):
            self.node.apply(b)
            self.blocks.append(b)

    @property
    def h(self):
        return self.node.height


# --------------------------------------------------------------------------- mempool (policy)

def tx_fee(tx: Tx, utxos: dict) -> int:
    return sum(utxos[i.outpoint].out.value for i in tx.inputs) - sum(o.value for o in tx.outputs)


class Mempool:
    """Relay policy, not consensus. Validates against the tip as of the next block, keeps one
    transaction per spent outpoint, replaces only for a strictly higher fee, and requires a
    minimum fee. Revalidated after every block and reorg."""

    def __init__(self, chain: "Chain", min_fee: int = 1):
        self.chain, self.min_fee = chain, min_fee
        self.txs: dict[str, Tx] = {}

    def _check(self, tx: Tx) -> int:
        n = self.chain.node
        classify_and_check(tx, View(n.utxos, n.headers), n.w, n.p, n.height + 1)
        return tx_fee(tx, n.utxos)

    def accept(self, tx: Tx) -> None:
        fee = self._check(tx)
        if fee < self.min_fee:
            raise Invalid("policy: fee below relay minimum")
        ops = {i.outpoint for i in tx.inputs}
        conflicts = [t for t in self.txs.values() if ops & {i.outpoint for i in t.inputs}]
        n = self.chain.node
        if conflicts and fee <= max(tx_fee(t, n.utxos) for t in conflicts):
            raise Invalid("policy: replacement must pay a strictly higher fee")
        for t in conflicts:
            del self.txs[t.txid]
        self.txs[tx.txid] = tx

    def revalidate(self) -> None:
        for txid, tx in list(self.txs.items()):
            try:
                self._check(tx)
            except Invalid:
                del self.txs[txid]

    def template(self) -> list:
        return list(self.txs.values())

    def mine(self, extra=()):
        """Mine the mempool's transactions (plus any a miner adds directly), then revalidate."""
        b = self.chain.mine(self.template() + list(extra))
        self.revalidate()
        return b
