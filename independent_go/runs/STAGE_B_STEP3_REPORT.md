# Stage B step 3 report — per-pair escrow challenge kind 0x12

## Scope

Completed Stage B step 3 only, building on accepted Stage B steps 1 and 2. Implemented the `0x12` per-pair E1 challenge, its signature-hash reconstruction and block-wide resource limit. No later feature work was started.

## Correction to the SIGHASH_ALL gate

The accepted Stage B step 1 verifier change broadened legacy P2PK/P2PKH verification to accept `0x83` ordinary spends. The old `requireSighashAll` check only explicitly inspected Taproot, so the prior comment that legacy/v0 verification itself guaranteed ALL was no longer true. That gap affected whole-transaction E1/E3 evidence under §11.

Corrected `requireSighashAll` to inspect supported input types:
- Legacy P2PK/P2PKH: first scriptSig push must end in `0x01`.
- Segwit-v0 P2WPKH/P2WSH: signature witness item(s) must end in `0x01`; P2WSH CHECKMULTISIG NULLDUMMY is skipped while all non-empty signature stack items are checked.
- Taproot: 64-byte DEFAULT or 65-byte explicit `0x01` is accepted.

Added `TestWholeTransactionE1RejectsP2PK83WithGenuineCarrier`. It creates a cryptographically valid P2PK signature using `0x83`, creates and verifies a genuine BIP340 carrier signature, attaches a syntactically valid whole-transaction E1 bundle, and confirms `ValidateDirectSpend` rejects the evidence with `EV.U_SIGHASH`. This closes the whole-transaction E1 path while preserving ordinary P2PK `0x83` spends and pair evidence `0x83`.

The earlier assembler challenge pair-vector attempt now rejects as `EV.U_SIGHASH` (rather than the misleading `CHAL.CARRIER_SIGNATURE`).

## Kind 0x12 implementation

- Extended escrow-evidence parsing for the §19 payload: descriptor; pair index; nVersion; nLockTime; sequence; scriptSig; witness count and items; output-i value and script; anchor proof.
- Validates the descriptor's U script type as P2PK or P2PKH, then enforces the index ceiling `i <= 19,998` before index-dependent reconstruction.
- Requires empty witness and the exact P2PK/P2PKH direct-push scriptSig form. Requires hash type `0x83`, correct P2PKH key hash, a valid ECDSA signature, and low S inspected on the original DER encoding.
- Reconstructs the legacy `SIGHASH_SINGLE|ANYONECANPAY` digest from the pair fields, including i blank outputs, without serializing a broadcast transaction. The digest includes nVersion, outpoint, script code with CODESEPARATOR removed, sequence, output i, nLockTime and `0x83000000`.
- Reconstructs the pair leaf from the same fields and requires a valid anchor below T.
- Applies the ordinary escrow challenge window (`h < s`). The pair output cannot be escrow-form and cannot exceed E's amount. That output alone is fixed by the challenge; E's residual amount is fee through the existing exact-output matching and escrow-funding exclusion.
- Block processing sums the positions of all kind-0x12 challenges and enforces the v2.5 `80,000` blank-output budget. Direct kind-0x04 pairs are not counted.

## Budget test

`TestStageBStep3PairChallengeBlockBudget` demonstrates the requested reduced-budget example:
- Two challenges at position 3 in one block: `3 + 3 > 5`, rejected with `PAIR.BLOCK_BUDGET`.
- One position-3 challenge in each of two separate blocks: each block's sum is 3, so both fit.

The production block path performs the same aggregate check with the specified budget of 80,000.

## Pair vectors

All 35 attempts in `stage_B_per_pair_v2_5/es8_vectors_pair_draft.json` replay with matching validity, fees, and required single-violation reasons: **35/35 PASS, 0 mismatches**. This includes the previously accepted 10 step-2 attempts, the five additional accepted replays, and all kind-0x12 challenge vectors. The final assembler whole-transaction challenge rejects with `EV.U_SIGHASH`.

The stable per-attempt result lines are in `PAIR_VECTOR_SUMMARY.txt`; verbose test output is in `PAIR_TEST_VERBOSE.txt`.

## Stage A regression and tests

- `go test -count=1 ./...`: PASS.
- Stage A scenarios: 83/83 PASS.
- Stage A direct spends: 28/28 PASS.
- Walkthroughs: 8/8 PASS.
- Pre-fork verdicts: 81/81 PASS.
- Aggregate Stage A runner: 739 PASS, 0 FAIL.

Full Stage A output is in `STAGE_A_RUN.txt`; uncached Go test output is in `GO_TEST.txt`.

## Reproducibility

Two independent clean extractions were made from the final Stage B step 3 archive. Both passed `go test -count=1 ./...`, replayed all 35 pair attempts, and reproduced the Stage A runner output byte-for-byte. The stable pair-vector result lines were also byte-identical. Go's reported package-test elapsed time is naturally variable and is not treated as a reproducibility artifact.

## Changed files

- `stage4.go`: parses the `0x12` evidence payload.
- `stage7.go`: extends the whole-transaction SIGHASH_ALL gate to supported legacy and segwit-v0 inputs.
- `stage8.go`: validates pair challenges, reconstructs the pair signature hash and leaf, dispatches kind `0x12`, and provides the block budget aggregate check.
- `chain.go`: applies the per-block budget to kind-0x12 challenge evidence before block transactions are applied.
- `stage8_test.go`: adds the P2PK 0x83 whole-transaction E1 regression with a genuine carrier signature, the budget test, and full 35-attempt pair-vector replay.
- `README.md` and `PROVENANCE.md`: updated scope and provenance.

## Stage A archive integrity

The accepted Stage A archive was not modified. Its SHA-256 remains:

`94cbf394e0b5baac8d4fe3ecf445d0d175aa121bdfcf41f2b63561e68c4bcb08`

## Follow-up correction: P2WSH witness-item classification

A review identified that the earlier `requireSighashAll` implementation scanned every non-empty P2WSH witness stack item and treated it as a candidate signature. That is not sound: witness items may be ordinary script data, such as a preimage consumed by `OP_EQUALVERIFY`.

Changed `requireSighashAll` so the P2WSH case delegates to the supported witness-script interpreter. This is safe for the stated subset because its `CHECKSIG` and `CHECKMULTISIG` execution paths accept only hash type `0x01`; `verifyECInput` runs before the evidence-specific gate in whole-transaction E1/E3 and challenge validation. P2WSH no longer risks rejecting a valid ALL-signed spend because a non-signature stack item happens not to end in `0x01`.

Added `TestWholeTransactionE1P2WSHPreimageIsNotMistakenForSignature`. It builds a P2WSH script that consumes a 32-byte preimage using `OP_EQUALVERIFY`, then executes `CHECKSIG`. The preimage does not end in `0x01`; the witness includes a valid SIGHASH_ALL signature and a genuine carrier signature. The test verifies the P2WSH spend and confirms the whole-transaction E1 path does not reject it with `EV.U_SIGHASH`. It also confirms the P2WSH interpreter rejects the same signature when its hash type is changed to `0x83`.

Only `stage7.go`, `stage8_test.go`, `README.md`, and this report changed in this follow-up. P2WPKH, legacy, Taproot and all kind-0x12 behaviour are unchanged.
