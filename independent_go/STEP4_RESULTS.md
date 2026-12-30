# ES8 revision 8.6 — step 4 results

## Scope

Implemented the authorizing SHRINCS predicate in ES8.md §1 and the E0/EC classification that depends on it. The separate §1 rule requiring Taproot U in E1/E3 evidence to be key-path-only is not part of this step and remains outstanding (`EV.U_SCRIPT_PATH`).

## Implementation

- Predicate is recorded while a version-0xc0 tapscript leaf executes; it is not inferred by scanning script bytes.
- Qualifying checks are executed `OP_CHECKSHRINCSVERIFY` anywhere, or executed `OP_CHECKSHRINCS` as the final parsed instruction.
- The immediately preceding parsed instruction must be the one-byte `0x30` direct push with exactly 48 bytes, and those bytes must be the key consumed by the check.
- The signature must be non-empty, verify, and use SIGHASH_DEFAULT or explicit SIGHASH_ALL.
- `OP_CHECKSHRINCSADD`, skipped branches, non-48-byte keys, other hash types, and stack-derived keys do not qualify.
- The record is published only after the leaf succeeds with the clean final stack.
- Valid qualifying P2TR script paths classify as E0, not EC. Every other P2TR spend remains EC. Bundle coverage, direct-spend checks, and transaction allocation use this dynamic classification.

## Validation

| Check | Result |
|---|---:|
| `go vet ./...` | Pass |
| `go test -count=1 ./...` | Pass |
| `go run . .` | Exit 0 |
| Core Taproot success witnesses | 1,119/1,119 accepted |
| Core final failure witnesses | 359/359 rejected |
| Hashcover | 74 pass/reason matches; 0 waiting; 0 unexpected mismatches; 1 deferred P2WSH reason difference |

The Core corpus was run in contiguous ranges covering `[0,1119)` with no gaps or overlaps. The range-level results are in `CORE_STEP4_RUN.txt`.

Hashcover's sole difference remains index 73: expected `SIG.P2WSH_BAD_OPCODE`, actual `PROTO.P2WSH_OPCODE`, previously deferred to step 7. Hashcover tamper tests continue to reject all 9 stateful and 3 stateless tampered signatures, and the six invalid stateful signatures are rejected by actual verification.

## 170 scenario attempts

The replay improves from **161/170 to 168/170**: seven attempts newly pass because qualifying script-path spends are E0 and no longer require EC evidence.

Newly resolved attempts:

1. `shrincs_predicate_script_vectors` — v01 CHECKSHRINCSVERIFY, SIGHASH_DEFAULT.
2. `shrincs_predicate_script_vectors` — v01 CHECKSHRINCSVERIFY, SIGHASH_ALL.
3. `shrincs_predicate_script_vectors` — v09 mixed leaf, SHRINCS in SIGHASH_DEFAULT.
4. `shrincs_predicate_script_vectors` — v16 terminal OP_CHECKSHRINCS.
5. `shrincs_predicate_failures_and_key_path` — v01 same output through the SHRINCS leaf, no evidence.
6. `shrincs_v21_owner_shrincs_spend_first` — owner SHRINCS script-path spend, no evidence.
7. `shrincs_v23_attacker_e3_owner_e0` — owner SHRINCS spend at e = b_a + k.

Two attempts remain, both for the separate Taproot-U key-path evidence rule:

- `shrincs_script_path_u_in_direct_e1` / `rescue with a script-path U`: expected `EV.U_SCRIPT_PATH`, current `EV.U_SIGHASH`.
- `shrincs_v27_script_path_u_evidence` / `owner E3 challenge with script-path U evidence`: expected `EV.U_SCRIPT_PATH`, current `EV.U_SIGHASH`.

The full `go run . .` summary is 958 PASS, 4 FAIL; `stage7_direct_spends` is 78/79 and `stage8_9_scenario_replay` is 168/170. The four aggregate static failures include audit rows outside the 170-attempt replay; the two remaining attempt failures above are the revision 8.6 rule explicitly left for a later step.

## Predicate tests

`predicate_test.go` covers the positive cases and independent failures for every predicate condition, plus real Hashcover integration cases for DEFAULT, ALL, SINGLE, VERIFY, and a valid signature whose leaf fails clean-stack.

## Reproduction

The archive contains only `your_8_5_2_code/`, including a `testdata/` directory with the exact corpus fixtures required by the Go tests. From that directory:

```sh
go vet ./...
go test -count=1 ./...
go run . .
ES8_RUN_CORE_ASSETS=1 go test -run '^TestCoreScriptAssets$' -count=1 -v
ES8_RUN_HASHCOVER=1 go test -run 'TestHashcover' -count=1 -v
```

For the Core corpus, if a single full-range command exceeds the local time limit, use contiguous `CORE_START`/`CORE_LIMIT` ranges; the checked ranges are recorded in `CORE_STEP4_RUN.txt`.
