"""Standalone check of realnode_pair_results.json (per-pair E1 draft, ES8 §19).

Checks block structure, chain linkage, and proof-of-work as Core's regtest rules define it: nBits
decoded as SetCompact does, rejected where DeriveTarget rejects it (negative, zero, overflow, above
powLimit), and required to equal regtest's fixed 0x207fffff. Regtest only. It is not a full
consensus validator (scripts and amounts are Core's job, and Core's acceptance is the evidence
for them). Standard library only; imports neither es8.py nor the harness. Every value is recomputed from
the raw bytes Core returned. Usage: python3 -I check_realnode_pair_results.py realnode_pair_results.json
Exit status 0 only if every check passes.
"""
import hashlib
import json
import sys


def d2(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


class R:
    def __init__(s, b):
        s.b, s.i = b, 0

    def n(s, k):
        if s.i + k > len(s.b):
            raise ValueError("read past end")
        v = s.b[s.i:s.i + k]
        s.i += k
        return v

    def u(s, k):
        return int.from_bytes(s.n(k), "little")

    def c(s):
        x = s.u(1)
        return x if x < 0xfd else s.u({0xfd: 2, 0xfe: 4, 0xff: 8}[x])


def ctb(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def ptx(r):
    st = r.i
    ver = r.n(4)
    seg = False
    if r.b[r.i] == 0 and r.b[r.i + 1] == 1:
        r.n(2)
        seg = True
    ins = []
    for _ in range(r.c()):
        op = r.n(36)
        ss = r.n(r.c())
        sq = r.n(4)
        ins.append([op, ss, sq, []])
    outs = []
    for _ in range(r.c()):
        v = r.n(8)
        outs.append((v, r.n(r.c())))
    if seg:
        for x in ins:
            x[3] = [r.n(r.c()) for _ in range(r.c())]
    lt = r.n(4)
    raw = r.b[st:r.i]
    nw = (ver + ctb(len(ins)) + b"".join(o + ctb(len(s)) + s + q for o, s, q, _ in ins)
          + ctb(len(outs)) + b"".join(v + ctb(len(p)) + p for v, p in outs) + lt)
    return dict(txid=d2(nw)[::-1].hex(), wtxid=d2(raw)[::-1].hex(), raw=raw, ins=ins, outs=outs, seg=seg)


def pushes(ss):
    r, out = R(ss), []
    while r.i < len(ss):
        op = r.u(1)
        if not 1 <= op <= 0x4b:
            raise ValueError("scriptSig is not direct pushes")
        out.append(r.n(op))
    return out


def mroot(h):
    while len(h) > 1:
        if len(h) % 2:
            h = h + [h[-1]]
        h = [d2(h[i] + h[i + 1]) for i in range(0, len(h), 2)]
    return h[0]


# Bitcoin Core v32.1, src/arith_uint256.cpp SetCompact and src/pow.cpp DeriveTarget / CheckProofOfWorkImpl.
REGTEST_POW_LIMIT = int("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16)  # kernel/chainparams.cpp
# Regtest: genesis nBits is 0x207fffff, fPowNoRetargeting is set, and every branch of GetNextWorkRequired
# returns either the compact form of powLimit (0x207fffff) or an earlier block's nBits, so every block carries it.
REGTEST_NBITS = 0x207fffff


def set_compact(n):
    """Returns (target, negative, overflow) exactly as arith_uint256::SetCompact computes them."""
    size, word = n >> 24, n & 0x007fffff
    if size <= 3:
        word >>= 8 * (3 - size)
        target = word
    else:
        target = (word << (8 * (size - 3))) & ((1 << 256) - 1)
    negative = word != 0 and (n & 0x00800000) != 0
    overflow = word != 0 and (size > 34 or (word > 0xff and size > 33) or (word > 0xffff and size > 32))
    return target, negative, overflow


def derive_target(n, pow_limit=REGTEST_POW_LIMIT):
    """DeriveTarget: None where Core rejects nBits (negative, zero, overflow, or above powLimit)."""
    t, neg, ovf = set_compact(n)
    if neg or t == 0 or ovf or t > pow_limit:
        return None
    return t


def pow_problem(hdr):
    """None if the header passes CheckProofOfWorkImpl under regtest powLimit and carries regtest's nBits."""
    bits = int.from_bytes(hdr[72:76], "little")
    if bits != REGTEST_NBITS:
        return f"nBits {bits:#010x} is not regtest's {REGTEST_NBITS:#010x}"
    t = derive_target(bits)
    if t is None:
        return f"nBits {bits:#010x} rejected by DeriveTarget"
    if int.from_bytes(d2(hdr), "little") > t:
        return "header hash above its target"
    return None


def pow_ok(hdr):
    return pow_problem(hdr) is None


def chain(H):
    """H: {height: 80-byte header}. Returns (links verified, heights whose link is broken, missing heights)."""
    lo, hi = min(H), max(H)
    missing = [h for h in range(lo, hi + 1) if h not in H]
    ok, broken = 0, []
    for h in range(lo, hi):
        if h in H and h + 1 in H:
            if H[h + 1][4:36] == d2(H[h]):
                ok += 1
            else:
                broken.append(h + 1)
    return ok, broken, missing


def check_step(s, H):
    probs, notes = [], []
    b = bytes.fromhex(s["block_hex"])
    hdr = b[:80]
    if d2(hdr)[::-1].hex() != s["block_hash"]:
        probs.append("block hash != hash(header)")
    if pow_problem(hdr):
        probs.append(f"proof-of-work: {pow_problem(hdr)}")
    if len(s["txids"]) != len(s["tx_hex"]):
        probs.append(f"{len(s['txids'])} txids but {len(s['tx_hex'])} raw transactions")
    if not s["tx_hex"]:
        probs.append("step records no transactions")
    if H is not None and H.get(s["height"]) != hdr:
        probs.append("block header differs from the recorded header at this height")
    r = R(b)
    r.i = 80
    txs = [ptx(r) for _ in range(r.c())]
    if r.i != len(b):
        probs.append("trailing bytes in block")
    if mroot([bytes.fromhex(t["txid"])[::-1] for t in txs]) != hdr[36:68]:
        probs.append("merkle root mismatch")
    cb = txs[0]
    hs = cb["ins"][0][1]
    if int.from_bytes(hs[1:1 + hs[0]], "little") != s["height"]:
        probs.append("BIP34 height mismatch")
    if any(t["seg"] for t in txs[1:]):
        wr = mroot([b"\0" * 32] + [bytes.fromhex(t["wtxid"])[::-1] for t in txs[1:]])
        com = [p for v, p in cb["outs"] if p[:6] == bytes.fromhex("6a24aa21a9ed")]
        if not com or d2(wr + cb["ins"][0][3][0]) != com[-1][6:38]:
            probs.append("witness commitment mismatch")
    ids = [t["txid"] for t in txs]
    for txid, hx in zip(s["txids"], s["tx_hex"]):
        t = ptx(R(bytes.fromhex(hx)))
        if t["txid"] != txid:
            probs.append("txid != hash(tx_hex)")
        if txid not in ids:
            probs.append("txid not in block")
        elif txs[ids.index(txid)]["raw"] != t["raw"]:
            probs.append("block copy differs from tx_hex")
        hts = []
        for j, (op, ss, sq, w) in enumerate(t["ins"]):
            if ss:
                ps = pushes(ss)
                hts.append(f"in{j}:{ps[0][-1]:#04x}" + ("/p2pkh" if len(ps) == 2 else "/p2pk"))
            for it in w:
                if it[:4] != b"ESEV":
                    continue
                if it[4] == 2:
                    rr = R(it)
                    rr.i = 5
                    ents = []
                    for _ in range(rr.c()):
                        ix = rr.c()
                        kd = rr.u(1)
                        rr.n(rr.c())
                        ents.append(f"in{ix}:{kd:#04x}")
                    if rr.i != len(it):
                        probs.append("bundle trailing bytes")
                    notes.append(f"bundle in in{j}'s witness [{','.join(ents)}]")
                elif it[4] == 1:
                    notes.append(f"escrow evidence kind {it[5]:#04x} in in{j}'s witness")
        notes.append("sighash " + (",".join(hts) or "none (no legacy inputs)"))
    notes.append(f"prev {hdr[4:36][::-1].hex()[:16]}..")
    return probs, notes


def main(path):
    d = json.load(open(path))
    print("node:", d["node"])
    H = None
    fails = 0
    if d.get("headers"):
        H = {int(k): bytes.fromhex(v) for k, v in d["headers"].items()}
        if any(len(x) != 80 for x in H.values()):
            print("BAD: a recorded header is not 80 bytes")
            fails += 1
        bad_pow = sorted(h for h, x in H.items() if not pow_ok(x))
        print(f"proof-of-work: {len(H) - len(bad_pow)}/{len(H)} recorded headers carry regtest nBits {REGTEST_NBITS:#010x} and meet its target"
              + (f"; failing at {bad_pow}" if bad_pow else ""))
        fails += bool(bad_pow)
    stepfails = 0
    for s in d["results"]:
        probs, notes = check_step(s, H)
        stepfails += bool(probs)
        print(f"h{s['height']:<4}{'OK ' if not probs else 'BAD'} {s['step'][:58]:58} | {'; '.join(notes)} {'; '.join(probs)}")
    n = len(d["results"])
    print(f"{n - stepfails}/{n} steps: block hash, proof-of-work, merkle root, BIP34 height, witness commitment, txid count, txid and inclusion all check"
          + ("; each step block's header equals the recorded header at its height" if H is not None else ""))
    fails += stepfails
    if H is not None:
        ok, broken, missing = chain(H)
        lo, hi = min(H), max(H)
        print(f"chain {lo}..{hi}: {ok} of {hi - lo} links verified; broken at {broken or 'none'}; missing heights {missing or 'none'}")
        outside = [s["height"] for s in d["results"] if not lo <= s["height"] <= hi]
        if outside:
            print(f"BAD: step heights outside the recorded span: {outside}")
        fails += bool(broken or missing or outside)
        if not (broken or missing or outside):
            print(f"one unbroken chain from height {lo} to {hi}, containing all {n} step blocks")
    else:
        S = {s["height"]: bytes.fromhex(s["block_hex"])[:80] for s in d["results"]}
        ok, broken, _ = chain(S)
        hs = sorted(S)
        gaps = [f"{a}->{b}" for a, b in zip(hs, hs[1:]) if b > a + 1]
        print(f"no recorded headers: {ok} links between consecutive step heights verified; broken at {broken or 'none'}; "
              f"gaps that cannot be verified from this file: {gaps or 'none'}")
        fails += bool(broken)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
