# ES8 8.6 — Step 1 results (Taproot script path)

## Package identity

- Corrected vector file: `stage_86/es8_vectors.json`
- MD5: `bcdabd13ed35c0e73a62e42501b72028`
- The source vector set reports a 140/170 starting figure before step-1 changes.

## Core Taproot script assets — pre-fork

All corpus success witnesses now verify, and all final failure witnesses are rejected.

| Range | Success witnesses verified | Final failure witnesses rejected |
|---|---:|---:|
| 0–499 | 500/500 | 149/149 |
| 500–799 | 300/300 | 96/96 |
| 800–999 | 200/200 | 74/74 |
| 1000–1118 | 119/119 | 40/40 |
| **Total** | **1119/1119** | **359/359** |

The four ranges were run independently with the opt-in `core_script_assets_test.go` harness. The final-failure set contains 359 entries: 363 entries have `final: true`, but four have no `failure` field, so only 359 have a failure witness to check. Two of those failure witnesses are empty witness stacks and were included in the test.

## Go checks

```text
$ go test ./...
ok  es8independent  2.838s

$ go vet ./...
(no output; exit 0)
```

## Scenario replay

`go run . .` completed successfully as a process and reported:

```text
STATIC TOTAL: 955 PASS, 18 FAIL; scenario attempts: 170 (161 PASS, 9 FAIL)
```

The nine remaining scenario attempt failures are outside the completed step-1 scope:

- Seven E0/predicate-related attempts currently reject with `EV.MISSING_BUNDLE`. The SHRINCS opcodes/verifier and authorizing predicate/classification are steps 2–4.
- Two script-path U evidence attempts reject with `EV.U_SIGHASH` rather than the vector's `EV.U_SCRIPT_PATH`. The explicit key-path restriction is step 5.

The full line-by-line output is in `STEP1_GO_RUN_FULL.txt`.

## Corrections made while closing the Core corpus

The Core corpus exposed and helped close these step-1 defects:

- `OP_CHECKSIGADD` consumes `[..., sig, num, pubkey]`; the implementation now pops the public key first, then the signed four-byte number, then the signature.
- `OP_NOTIF` must invert the minimally encoded condition; it now does.
- BIP342 `codesep_pos` is an opcode position, not a byte offset. Multi-byte pushes count as one opcode. The implementation uses the parsed opcode index.
- A signed four-byte `CHECKSIGADD` counter may be negative; the implementation no longer adds a non-negative restriction.
- The annex hash is placed after input-specific data in the BIP341 signature message.
- `OP_SUCCESSx` is detected before initial-stack size/count checks and execution, including when it appears in an unexecuted branch; pushed data is not scanned as opcodes.

## Specification / vector review

- The corpus-scope question is resolved by the user's clarification: all 1,119 success witnesses are in scope. All now pass.
- The stack-size/`OP_SUCCESSx` interaction is resolved by BIP342 and `checkshrincs_draft/bip-checkshrincs.md`: an undefined `OP_SUCCESSx` succeeds unconditionally. The pre-execution scan is implemented.
- The former control-block reason discrepancy (`EV.MISSING_BUNDLE` in full replay versus `SIG.TAPROOT_COMMITMENT` in the old vector) is no longer treated as a single-violation mismatch. The corrected vectors no longer mark that multi-rule trigger as single-violation. Existing check ordering is preserved.
- BIP342 explicitly defines `codesep_pos` as an opcode position; this was implemented accordingly, not as a byte offset.
- No unresolved step-1 text ambiguity remains after the user's clarifications. No reason ordering was changed to fit the earlier incorrect vector.

## Scope boundary

No SHRINCS opcodes, SHRINCS verifier, authorizing-predicate classification, `EV.U_SCRIPT_PATH` gate, carrier signature-length change, or P2WSH step-7 expansion was implemented. Those remain later steps.
