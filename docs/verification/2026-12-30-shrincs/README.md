# Verification record, 30 December 2026: real SHRINCS signatures in revision 8.6 (draft)

The prototype's SHRINCS stand-in is replaced by SHRINCS 0.2.0, verified with the specification's own
Python reference (`vendor/shrincs_0_2_0.py`, see `vendor/PROVENANCE.md`), and the SHRINCS opcode rules
are checked against the reference implementation of the pinned `OP_CHECKSHRINCS` draft. Inputs: the
main branch at `bde04e0` with this change; `es8_vectors.json` md5 `e276bb560eb68d85fe2bb5c61e305e19`.

| Log | Command | Result |
| --- | --- | --- |
| `pytest_run.txt` | `python3 -m pytest -v -p no:cacheprovider` from the repository root | 434 passed, exit status 0 |
| `replay_vectors_run.txt` | `python3 replay_vectors.py` | 58 scenarios, 170 attempts, 0 mismatches |
| `mutate_es8_run.txt` | `python3 mutate_es8.py` | 104 of 104 mutants killed |
| `go_run_fc36759_on_shrincs_vectors.txt` | `go run . <dir>` with the unmodified Go implementation at `fc36759` | 136 of 170 attempts, as before; every failure is in a Taproot script-path scenario, which that implementation does not cover |

The pytest run includes `test_hashcover_pq_script_assets`: the 73 P2TR and 2 P2WSH entries of the
reference implementation's `src/test/data/pq_script_assets.json` (bitcoin-hashcover/bitcoin
`a1ccb975db4e16aa95f54bbc741a4b2460e0c4b8`, sha256 `94add2cb…18e0`), run under the rules each entry's
flags name: 47 success witnesses verify and 28 failure witnesses fail, each with the rejection reason
the test asserts for it (matched by hand to the entry's description), with real stateful and stateless
signatures. The vendored file `vectors/hashcover_pq_script_assets.json.gz` has sha256
`0f144a345e550e0bdfd07a27e404076db3cf5d255763cf072b01e98c60391360`. The file's 29 P2MR entries are not run,
because the prototype does not implement P2MR. Before this change the stand-in agreed on 45 of the 75
entries; the rest needed real signatures (13), opcodes outside the subset (15: OP\_3DUP, OP\_2OVER,
OP\_2ROT, OP\_2SWAP, OP\_IFDUP, OP\_NIP, OP\_OVER, OP\_PICK, OP\_ROLL, OP\_ROT, OP\_TUCK, OP\_SIZE,
OP\_NUMEQUAL, OP\_SHA256, now added with Bitcoin Core's semantics) or IF and undefined opcodes in P2WSH
(2). Adding IF to the P2WSH subset made the parser skip `OP_PUSHDATA1/2/4` in an unexecuted branch without
skipping their data (found in review); the P2WSH subset now parses all three forms in either branch,
fails a push that runs past the end of the script, and applies the 520-byte limit to witness items and
to every push, with regression tests and four more mutants. A second review found that OP\_VERIF,
OP\_VERNOTIF and the fifteen disabled opcodes were accepted in an unexecuted P2WSH branch, and OP\_VERIF
and OP\_VERNOTIF in an unexecuted tapscript branch, where Bitcoin rejects them; the tapscript case was
already in revision 8.6 as first committed (`aa42c62`). Both now fail. The same pass added the P2WSH
201-opcode and 10,000-byte script limits, bounded OP\_CHECKMULTISIG's key and signature counts (a count
of zero had raised a Python error instead of a rejection) and made P2WSH stack underflow a rejection,
with regression tests and seven more mutants. A third review added the P2WSH 1,000-element stack limit,
checked after every opcode as Bitcoin Core does (`src/script/interpreter.cpp`, "Size limits"; the
initial-stack check there applies to tapscript only), with a regression test and two more mutants.

Vectors: the 14 SHRINCS scenarios carry new keys and signatures; every step, height, expected outcome
and reason is unchanged, and the other 44 scenarios are byte-identical. The `keys` entry
`shrincs_standin_privkey` is renamed `shrincs_seed_privkey`; it seeds the deterministic SHRINCS key.

Rule changes: none. One function changed without changing outcomes: `u_hash_type` no longer reads a
script-path U's first witness item as a 64- or 65-byte signature; revision 8.6 rejects a script-path U
first (`EV.U_SCRIPT_PATH`), and with the stand-in's 64-byte signature the old reading had only happened
to return SIGHASH\_ALL. Fifteen reason codes are added, fourteen for P2WSH and one for tapscript (121 in all). The Go code was not changed.
The real-node check (§13) was not repeated.

## Correction after `3054143`: four single-violation flags and one pre-fork verdict

The independent implementer found that four attempts in `shrincs_predicate_failures_and_key_path` were marked
single-violation although each breaks two rules at the trigger: v02 (an invalid SHRINCS signature), v10 (a 63-byte
signature), an explicit hash type 0x00, and a control block for a leaf the output does not commit to. In each the leaf
does not succeed, so the input is not E0 (§1), and as an elliptic-curve input it has no bundle. They are now marked as
breaking more than one rule, so any applicable reason is acceptable (ES8 §17); the outcome is unchanged. The one
rejected pre-fork verdict recorded the prototype's error message (`rejected: taproot: control block does not commit to
the script`); it is now recorded as `rejected`, the verdict alone, as `VECTORS.md` rule 5 describes.

No other byte of `es8_vectors.json` changed: md5 `bcdabd13ed35c0e73a62e42501b72028`, 58 scenarios, 170 attempts, 80
single-violation rejections (84 before). The logs above are from the earlier vector file; the corrected file gives the
same pytest, replay and mutation results. The unmodified Go implementation at `fc36759` now passes 140 of 170 (136
before): the four corrected attempts no longer require a matching reason, and it rejects each of them.


**Correction (P2WSH final item).** A differential test against the independent Go implementation, 49,750 random
P2WSH scripts and witnesses, found that the prototype accepted a final stack item of `0x80` (negative zero) or of
several zero bytes as true, where Bitcoin casts it to a boolean and treats it as false. The final check now uses the
same cast as tapscript, with ten new tests and one new mutant: `test_es8.py` passes 277 tests, the full suite 444, and
`mutate_es8.py` kills 105 of 105. After the fix the two implementations agree on every verdict. `es8_vectors.json` is
unchanged (md5 `bcdabd13ed35c0e73a62e42501b72028`); no vector used such an item.
