# ES8 — Stage B, step 3 (per-pair escrow challenge)

Base: accepted Stage A revision 8.5.2 plus accepted Stage B steps 1 and 2. This checkout implements Stage B step 3 only: escrow evidence kind `0x12`, in addition to the already accepted direct-pair kind `0x04`.

## Implemented

- Whole-transaction E1/E3 `requireSighashAll` checks legacy P2PK/P2PKH and segwit-v0 P2WPKH signatures directly, plus Taproot. For P2WSH it deliberately does not scan witness items: the supported script interpreter enforces SIGHASH_ALL at each CHECKSIG/CHECKMULTISIG, avoiding false classification of preimages or other stack data. Taproot DEFAULT retains its all-input/all-output semantics.
- Kind `0x12` parser reads the escrow descriptor, pair index, nVersion, nLockTime, sequence, scriptSig, witness items, output-i value/script and anchor proof.
- Challenge validation checks the escrow's P2PK/P2PKH script type, index ceiling 19,998, empty witness, direct-push scriptSig template, 0x83 hash type, key binding, signature and original-DER low-S rule.
- The 0x83 signature hash is reconstructed from the pair fields, including i blank outputs, without building a broadcast transaction. Pair leaf reconstruction binds the same fields and must be anchored below T.
- Challenge timing remains h < the escrow settlement height; the output is fixed as the pair's output i, which cannot be escrow-form or exceed E's amount. Any residual value is fee through the existing exact-output matching path.
- Block processing enforces the v2.5 sum of challenge positions against the 80,000 blank-output budget. The focused unit test demonstrates two position-3 challenges exceed a budget of 5 in one block and each fits when placed in separate blocks.
- Added regression tests with a valid P2PK 0x83 signature and genuine BIP340 carrier signature (`EV.U_SIGHASH`), and with a P2WSH preimage witness item that does not end in `0x01`; the P2WSH spend verifies under ALL and whole-transaction E1 is not refused as `EV.U_SIGHASH`. The P2WSH interpreter separately rejects a CHECKSIG signature using `0x83`.

## Validation

- `go test -count=1 ./...`: PASS.
- Stage B pair vectors: **35/35 PASS**, including challenge boundary, index ceiling, evidence form, key binding, P2PKH, high-S, and assembler E1 challenge cases.
- Stage A scenario attempts: **83/83 PASS**; direct spends 28/28; walkthroughs 8/8; pre-fork verdicts 81/81; aggregate 739 PASS, 0 FAIL.
- Two independent clean extractions passed the same uncached test suite and reproduced byte-identical Stage A runner output and pair-vector result lines.

The Stage A archive is preserved separately and unchanged. Kind `0x12` is implemented here; no later Stage B work is included.


## Final ES8 revision 8.6 hand-back

The final implementation includes the SHRINCS stateful/stateless verifiers, the authorizing predicate and E0/EC classification, Taproot U key-path evidence, carrier signature length, and the complete ES8 §18 P2WSH script subset. See `STEP7_RESULTS.md`, `PROVENANCE.md`, and `ES8_COVERAGE_MATRIX.md` for final results, exact source quotations, reason coverage, and the ambiguity inventory.

Final validation: `go vet ./...` and `go test -count=1 ./...` pass; `go run . .` reports 962 PASS / 0 FAIL and 170/170 attempts; Core is 1,119/1,119 success plus 359/359 final failures rejected; Hashcover is 75/75 matched (47 successes, 28 expected failures); pair vectors are 37/37.
