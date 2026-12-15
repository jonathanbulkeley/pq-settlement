"""Tests for check_realnode_pair_results.py (the standalone real-node evidence checker).

The SetCompact cases are Bitcoin Core v32.1 src/test/arith_uint256_tests.cpp, bignum_SetCompact:
(nCompact, expected target, expected fNegative, expected fOverflow; None where Core checks no value).
"""
import os

import pytest

import check_realnode_pair_results as C

CORE_SETCOMPACT = [
    (0x00000000, 0x0, False, False),
    (0x00123456, 0x0, False, False),
    (0x01003456, 0x0, False, False),
    (0x02000056, 0x0, False, False),
    (0x03000000, 0x0, False, False),
    (0x04000000, 0x0, False, False),
    (0x00923456, 0x0, False, False),
    (0x01803456, 0x0, False, False),
    (0x02800056, 0x0, False, False),
    (0x03800000, 0x0, False, False),
    (0x04800000, 0x0, False, False),
    (0x01123456, 0x12, False, False),
    (0x01fedcba, 0x7e, True, False),
    (0x02123456, 0x1234, False, False),
    (0x03123456, 0x123456, False, False),
    (0x04123456, 0x12345600, False, False),
    (0x04923456, 0x12345600, True, False),
    (0x05009234, 0x92340000, False, False),
    (0x20123456, 0x1234560000000000000000000000000000000000000000000000000000000000, False, False),
    (0xff123456, None, False, True),
]


@pytest.mark.parametrize("n,target,neg,ovf", CORE_SETCOMPACT)
def test_set_compact_matches_core(n, target, neg, ovf):
    t, g, o = C.set_compact(n)
    if target is not None:
        assert t == target
    assert (g, o) == (neg, ovf)


def test_regtest_nbits_is_compact_pow_limit():
    t, neg, ovf = C.set_compact(C.REGTEST_NBITS)
    assert not neg and not ovf
    assert t == C.REGTEST_POW_LIMIT >> 232 << 232  # 0x7fffff followed by 29 zero bytes, at most powLimit
    assert C.derive_target(C.REGTEST_NBITS) == t


@pytest.mark.parametrize("n,why", [
    (0x00000000, "zero"),
    (0x01003456, "zero after the shift"),
    (0x04923456, "negative"),
    (0x01fedcba, "negative"),
    (0xff123456, "overflow"),
    (0x23000100, "overflow: word above 0xff at size 35"),
    (0x22007f01, "overflow: word above 0xff at size 34; truncated to 256 bits it would be below powLimit"),
    (0x217f00ff, "overflow: word above 0xffff at size 33; truncated to 256 bits it would be below powLimit"),
    (0x217fffff, "above regtest powLimit"),
    (0x2100ffff, "above regtest powLimit"),
])
def test_derive_target_rejects(n, why):
    assert C.derive_target(n) is None, why


# The (size > 34) clause of fOverflow cannot change DeriveTarget's answer: with size >= 35 and a word of
# at most 0xff, the 256-bit shift leaves zero, which DeriveTarget rejects anyway (as Core's own arithmetic
# does). So a mutant dropping that clause is equivalent; 0xff123456 and 0x23000100 still exercise the flag.


def test_derive_target_accepts_below_limit():
    assert C.derive_target(0x1d00ffff) == 0xffff << 208
    assert C.derive_target(0x22000001) == 1 << 248   # size 34, word 1: no overflow, and 2^248 < regtest powLimit


def header(bits, nonce, prev=b"\0" * 32):
    return (0x20000000).to_bytes(4, "little") + prev + b"\x11" * 32 + (1).to_bytes(4, "little") \
        + bits.to_bytes(4, "little") + nonce.to_bytes(4, "little")


def mine(bits=C.REGTEST_NBITS, want=True):
    for nonce in range(1 << 16):
        h = header(bits, nonce)
        if (int.from_bytes(C.d2(h), "little") <= C.set_compact(bits)[0]) == want:
            return h
    raise AssertionError("no nonce found")


def test_pow_accepts_mined_regtest_header():
    assert C.pow_problem(mine()) is None


def test_pow_rejects_hash_above_target():
    assert "above its target" in C.pow_problem(mine(want=False))


@pytest.mark.parametrize("bits", [0x217fffff, 0x2100ffff, 0x1d00ffff, 0x207ffffe, 0x22000001])
def test_pow_rejects_any_other_nbits(bits):
    assert "not regtest's" in C.pow_problem(header(bits, 0))


def test_chain_links_missing_and_broken():
    H, prev = {}, b"\0" * 32
    for h in range(100, 111):
        H[h] = header(C.REGTEST_NBITS, h, prev)
        prev = C.d2(H[h])
    assert C.chain(H) == (10, [], [])
    del H[105]
    assert C.chain(H) == (8, [], [105])
    H[105] = header(C.REGTEST_NBITS, 0, b"\1" * 32)
    assert C.chain(H) == (8, [105, 106], [])


@pytest.mark.skipif(not os.path.exists("realnode_pair_results.json"), reason="no real-node results here")
def test_real_results_pass():
    assert C.main("realnode_pair_results.json") == 0


# ---- regression tests for the v2.2.5 fixes, on one real step recorded by Core v32.1.0 on bs-1

def fixture_step():
    import json
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "checker_fixture_step137.json")) as f:
        return json.load(f)["step"]


def test_fixture_step_passes():
    probs, _ = C.check_step(fixture_step(), None)
    assert probs == []


def test_rejects_txid_count_mismatch():
    s = fixture_step()
    s["txids"] = []
    probs, _ = C.check_step(s, None)
    assert "0 txids but 1 raw transactions" in probs


def test_rejects_step_without_transactions():
    s = fixture_step()
    s["txids"], s["tx_hex"] = [], []
    probs, _ = C.check_step(s, None)
    assert "step records no transactions" in probs


def test_rejects_altered_transaction():
    s = fixture_step()
    raw = bytearray(bytes.fromhex(s["tx_hex"][0]))
    raw[-5] ^= 0x01                      # last byte of the output's script
    s["tx_hex"][0] = raw.hex()
    probs, _ = C.check_step(s, None)
    assert "txid != hash(tx_hex)" in probs
