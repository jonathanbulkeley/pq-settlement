# Final ES8 revision 8.6 results — step 7 and hand-back

## Final corrections

- `chainSmokeChecks` now expects 58 scenarios and 170 attempts, matching the current `es8_vectors.json` revision 8.6 vector set; the self-check is 5/5.
- `requireTaprootKeyPath` strips a final 0x50 annex only when the witness has at least two elements, per BIP341. A one-element witness beginning with 0x50 remains a single key-path item. Regression test added.
- The P2WSH evaluator now implements the §18 subset and §17 reason taxonomy. An executed opcode 0xba or above returns `SIG.P2WSH_BAD_OPCODE`, fixing Hashcover entry 73. The unexecuted-branch case at entry 74 still succeeds.

## Validation summary

| Check | Result |
|---|---:|
| `go vet ./...` | PASS |
| `go test -count=1 ./...` | PASS |
| `go run . .` | Exit 0; 962 PASS, 0 FAIL |
| Scenario attempts | **170/170 PASS** |
| Direct spends | 79/79 PASS |
| Chain skeleton self-check | 5/5 PASS |
| Pre-fork rules | 166/166 PASS |
| Must-reproduce | 7/7 PASS |
| Walkthroughs | 8/8 PASS |
| Core Taproot | **1,119/1,119 success; 359/359 final failures rejected** |
| Hashcover | **75/75 match; 47 success, 28 expected failures; 0 waits; 0 reason differences** |
| Pair vectors | **37/37 PASS** |

Core was executed in 14 contiguous ranges because the full-range invocation exceeded the execution window. `CORE_FINAL_RUN.txt` records each exact interval and aggregate; all indices 0–1,118 are covered once with no gaps or overlaps.

Hashcover's complete per-entry result and all 28 expected failure reasons are in `HASHCOVER_FINAL_RESULTS.txt`. Pair-vector per-attempt results are in `PAIR_FINAL_RESULTS.txt`.

## Coverage and provenance

- `PROVENANCE.md` contains the complete step-by-step provenance, exact ES8 passages implemented in step 7, all final test results, and the complete ambiguity inventory.
- `ES8_COVERAGE_MATRIX.md` maps all 19 numbered sections and all 121 §17 reason IDs to implementation and exercise. It explicitly identifies 44 reason IDs with no direct reason-specific test/vector.
- `p2wsh_subset_test.go` directly tests every P2WSH-specific reason in §17, including the full disabled-opcode set and the dynamic CHECKMULTISIG key-count opcode-budget rule.

## Rerun commands

```sh
go vet ./...
go test -count=1 ./...
go run . .
ES8_RUN_CORE_ASSETS=1 go test -count=1 -run '^TestCoreScriptAssets$' ./...
ES8_RUN_HASHCOVER=1 go test -count=1 -run '^TestHashcoverPQScriptAssets$' -v ./...
go test -count=1 -run '^TestStageBStep3PairVectorAttempts$' -v ./...
```

For bounded Core ranges, set `CORE_START` and `CORE_LIMIT`; the aggregate used here is documented in `CORE_FINAL_RUN.txt`.
