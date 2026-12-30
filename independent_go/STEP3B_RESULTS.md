# ES8 step 3b results — stateful SHRINCS 0.2.0

## Implementation

Implemented the stateful SHRINCS verifier for indicator bytes 0–254 in `shrincs_stateful.go`, using Go standard library only. Indicator 255 remains rejected for step 3c.

The implementation follows the SHRINCS 0.2.0 specification for `H_msg_sf`, ADRS serialization, SHA-256 tweakable hash functions, WOTS+C grind-map validation, WOTS+C chain reconstruction, WOTS+C public-key compression, FXMSS authentication-path reconstruction, and final comparison against the stateful public root.

## Checks

| Check | Result |
|---|---|
| `go vet ./...` | Pass; no diagnostics |
| `go test -count=1 ./...` | Pass |
| `go run . .` | Exit 0 |
| Core Taproot corpus | 1,119/1,119 successes; 359/359 final failures rejected |
| Hashcover PQ corpus | 65 pass/reason matches; 9 waiting for step 3c; 0 unexpected mismatches; 1 deferred reason difference |
| Tampered stateful Hashcover signatures | 9/9 rejected |

`go run . .` reports `pre_fork_rules: 166/166`, `stage7_direct_spends: 82/90`, `stage8_9_scenario_replay: 161/170`, and `STATIC TOTAL: 955 PASS, 18 FAIL`. The increased direct-spend/scenario pass counts reflect activated stateful signature verification. Remaining failures include work intentionally outside this step; see the full log.

## Hashcover wait-list changes from step 3a

**10 entries resolved:**

- Valid stateful signatures: indices 0, 1, 2, 7, 25, 29, 31, 34, 65.
- Stateful failure case: index 32 (`checkshrincs/add2`, empty signature adds zero).

**9 entries remain for step 3c; all are stateless indicator-255 cases:**

- Valid stateless signatures: indices 8, 9, 27.
- Failure cases: indices 10, 11, 12, 13, 33, 66.

## Reason comparison

There are no unexpected Hashcover reason mismatches. The one reported/deferred difference is index 73: expected `SIG.P2WSH_BAD_OPCODE`, actual `PROTO.P2WSH_OPCODE`. This was explicitly deferred to step 7.

## Cryptographic tamper tests

For each of the nine valid stateful Hashcover signatures, a copy was made with one randomizer byte flipped while preserving the indicator and signature length. All nine tampered signatures were rejected as `SIG.TAPSCRIPT_SHRINCS`.

## Reports and rerun files

- `HASHCOVER_STEP3B_RESULTS.txt` — per-entry pass/reason/wait report.
- `HASHCOVER_STEP3B_RUN.txt` — full Hashcover test log.
- `HASHCOVER_STEP3B_TAMPER_RUN.txt` — tamper test log.
- `CORE_STEP3B_RUN.txt` — all Core Taproot ranges and totals.
- `STEP3B_GO_VET.txt`, `STEP3B_GO_TEST.txt`, `STEP3B_GO_RUN_FULL.txt` — requested checks.
- `PROVENANCE.md` — implementation method and unclear/deferred points.
- `STEP3B_RUNBOOK.md` — commands to reproduce the checks.
