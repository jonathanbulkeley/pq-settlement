# Step 3a results — SHRINCS reason corrections and Hashcover reason audit

## Scope

Step 3a makes the two requested Taproot reason corrections only. The SHRINCS cryptographic verifier remains the step-2 rejecting stub; stateful and stateless signature verification are not implemented in this part.

## Reason corrections

- An explicit trailing hash type `0x04` on a correctly sized SHRINCS signature now returns `SIG.TAPROOT_HASHTYPE`.
- `SIGHASH_SINGLE` with no output at the input index now returns `SIG.TAPROOT_SINGLE`.

The Hashcover test now loads `stage_86/vectors/hashcover_expected_reasons.json` and compares the actual reason for every failure entry. Missing expected-reason entries are reported as reason differences. Signature-dependent cases are listed in a separate `WAIT_VERIFIER` section and are not represented as cryptographically verified.

## Hashcover result

All 75 entries are accounted for:

- 55 pass or have an expected non-verifier failure reason matched.
- 19 wait for the real verifier (step 3b/3c).
- 0 unexpected mismatches.
- 1 known deferred reason difference: index 73, executed `OP_CHECKSHRINCS` in P2WSH, expected `SIG.P2WSH_BAD_OPCODE`, actual `PROTO.P2WSH_OPCODE`. Per the agreed split, the P2WSH reason taxonomy correction is deferred to step 7.

The two Taproot reason cases now match the JSON:

- index 4, explicit hash type `0x04`: `SIG.TAPROOT_HASHTYPE`.
- index 64, SIGHASH_SINGLE without matching output: `SIG.TAPROOT_SINGLE`.

See `HASHCOVER_STEP3A_RESULTS.txt` for each entry, with `REASON_DIFF` and `WAIT_VERIFIER` lines separated.

## Validation

- `go vet ./...`: pass.
- `go test -count=1 ./...`: pass.
- `go run . .`: exit 0; see `STEP3A_GO_RUN_FULL.txt`.
- Core Taproot corpus: all indices 0–1118 executed in bounded ranges; 1,119/1,119 success witnesses accepted and 359/359 final failure witnesses rejected. The ranges are recorded in `CORE_STEP3A_RUN.txt`.
- Hashcover: 75/75 entries accounted for as above; the 19 verifier-dependent cases remain explicitly pending.

## Deferred work

Step 3b will implement stateful SHRINCS (indicators 0–254) from the pinned SHRINCS 0.2.0 specification. Step 3c will implement stateless SHRINCS (indicator 255). The P2WSH `SIG.P2WSH_BAD_OPCODE` reason correction remains deferred to step 7 as agreed.
