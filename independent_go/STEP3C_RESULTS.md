# ES8 Step 3c — stateless SHRINCS 0.2.0 verifier

## Implementation

Implemented the stateless indicator-255 path in `shrincs_stateless.go`, using Go standard library only. The verifier implements the SHRINCS 0.2.0 SLH-DSA parameter set and verification path:

- 16-byte SHA-256-truncated tweakable hashes and the specified 22-byte ADRS layouts;
- SHRINCS `H_msg_sl` message hashing and FORS digest/tree/leaf index derivation;
- FORS public-key reconstruction from the ten height-13 trees;
- WOTS-TW public-key reconstruction and XMSS authentication paths;
- five-layer hypertree reconstruction and final comparison against `sl_root`.

A crucial SHRINCS-specific binding is applied exactly as specified by `shrincs_verify`: the stateful root `sf_root` is prepended to the TapSighash message before SLH-DSA context framing. The stateless signature itself is the 5,776-byte SLH-DSA signature after the leading `0xff` indicator.

The stateful implementation remains active for indicators 0–254. The Hashcover wait classifier now derives waiting status from the actual signature indicator byte; it does not use a fixed list of vector indexes.

## Hashcover results

All 75 entries were evaluated against `stage_86/vectors/hashcover_expected_reasons.json`:

- 74 passed or matched their expected failure reason;
- 0 waiting for a verifier;
- 0 unexpected reason mismatches;
- 1 deferred reason difference: index 73 expects `SIG.P2WSH_BAD_OPCODE`, actual `PROTO.P2WSH_OPCODE` (agreed step-7 taxonomy correction).

Previously misclassified stateful entries 10, 11, 12, 13, 33, and 66 all have indicators 247, 246, 245, 254, 241, and 232 respectively. Each now reaches the stateful cryptographic verifier and is rejected with the expected `SIG.TAPSCRIPT_SHRINCS` reason. None is wait-listed.

Only indicators 255 are eligible for a verifier wait. Hashcover entries 8, 9, and 27 now all verify successfully, so the final wait list is empty.

Tamper tests:

- 9/9 valid stateful Hashcover signatures reject tampered copies;
- 3/3 valid stateless Hashcover signatures (indices 8, 9, 27) reject tampered copies;
- 6/6 invalid stateful signatures (indices 10, 11, 12, 13, 33, 66) are rejected by the implemented verifier, not by a stub.

Full per-entry output: `HASHCOVER_STEP3C_RESULTS.txt`; test output: `HASHCOVER_STEP3C_RUN.txt`.

## Regression runs

- `go vet ./...`: pass (`STEP3C_GO_VET.txt`).
- `go test -count=1 ./...`: pass (`STEP3C_GO_TEST.txt`).
- `go run . .`: exit 0 (`STEP3C_GO_RUN_FULL.txt`). Summary: 955 static pass, 18 static fail; 161/170 scenario attempts pass. These are the existing later-stage/prototype scenario results, not SHRINCS verifier failures.
- Core Taproot corpus: 1,119/1,119 success witnesses accepted and 359/359 final failure witnesses rejected. The corpus was executed in bounded ranges; all ranges are recorded in `CORE_STEP3C_RUN.txt`.

## Unclear or deferred specification points

- No unresolved algorithmic ambiguity blocked the 0.2.0 stateless verification port. The vendored Python reference and the normative document agree on the parameter sizes, address serialization, FORS/XMSS layout, and the `sf_root || message` binding.
- The 0.2.0 draft specifies a non-standard SLH-DSA parameter set rather than a FIPS-205 standardized named set. This implementation pins the constants in the draft (5 layers, XMSS height 9, FORS height 13, FORS count 10, WOTS-TW 35 chains) and does not generalize to other parameter sets.
- The Python reference is explicitly a demonstration implementation and is not constant-time. The Go verifier uses only public signature-derived indices and SHA-256; this work is not a comprehensive side-channel audit.
- Message-length annotations in the Python reference use very large mathematical bounds. The Go verifier relies on practical Go slice limits and the transaction/message construction path rather than adding an artificial separate cap at those bounds.
- The P2WSH executed-opcode reason difference at Hashcover index 73 remains deferred to step 7, as agreed.

## Dependencies

No third-party Go dependency was added. The verifier uses Go standard library packages only, including `crypto/sha256` and `encoding/binary`.
