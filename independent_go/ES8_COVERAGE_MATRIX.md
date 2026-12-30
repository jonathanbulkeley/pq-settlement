# ES8 revision 8.6 coverage matrix

This matrix maps each numbered section and every §17 reason ID to the implementation and the available exercise. “No direct reason-specific test/vector” means the reason is implemented but no supplied vector or test asserts that exact identifier; it is not a claim that the code path is unreachable.

## Section coverage

| ES8 section | Subject | Implementation | Test / vector exercise |
|---|---|---|---|
| §0 — Authority and superseded rules | Authority and superseded rules | Normative governance / revision history; no runtime rule function. | PROVENANCE.md and this coverage document; no runtime vector. |
| §1 — Names | Names | stage3.go, stage4.go, stage7.go, stage8.go, tapscript.go (program classes, evidence constants, input classification, Taproot/SHRINCS rules). | Unit tests across stage3/stage4/stage7/tapscript and scenario/Hashcover/Core vectors. |
| §2 — Why evidence is in a carrier input | Why the evidence is in a carrier input (soft-fork compatibility) | stage3.go (carrier witness validation and carrier signature). | TestRevision86CarrierSignatureMustBeExactly64Bytes; carrier and scenario vectors. |
| §3 — Committed form and commitment leaf | Committed form and commitment leaf | stage4.go and stage8.go (leaf serialization, commitment and prevout binding). | stage4 tests; es8_vectors.json scenario replay and walkthroughs. |
| §4 — Escrow output E and descriptor | Escrow output E and its descriptor | stage3.go, stage4.go, stage8.go (descriptor encoding, escrow scripts, E/E13 descriptor validation). | stage4 tests and es8_vectors.json scenario attempts. |
| §5 — Anchor proof, with batching | Anchor proof, with batching | stage3.go (ParseAnchorProof, VerifyAnchorProof); chain.go block/header state. | Anchor tests, chain self-checks, es8_vectors.json and pair vectors. |
| §6 — Evidence grammar | Evidence grammar | stage4.go (bundle/evidence parsers and canonical CompactSize framing). | stage4 grammar self-checks, revision84_test.go, scenario and pair vectors. |
| §7 — Validation of a transaction spending U after the trigger | Validation of a transaction spending U after the trigger | stage7.go (ValidateDirectSpend, verifyECInput, requireTaprootKeyPath, requireSighashAll). | stage7/stage8 unit tests; es8_vectors.json (170 attempts), Hashcover and Core corpus. |
| §8 — Validation of a spend of E | Validation of a spend of E | stage8.go (ValidateEscrowSpend, ValidateChallenge and challenge checks). | stage8_test.go and es8_vectors.json scenario attempts/walkthroughs. |
| §9 — Value allocation | Value allocation | stage8.go (fixed output matching, escrow allocation); stage7.go (validateChangeList). | es8_vectors.json and es8_vectors_pair_draft.json scenario attempts. |
| §10 — Walkthroughs | Walkthroughs | main.go (walkthrough replay and reported checks). | go run . . walkthroughs: 8/8. |
| §11 — Signature hashes | Signature hashes | crypto.go, stage7.go, tapscript.go (legacy, BIP143, BIP341, TapSighash extension). | BIP341 wallet vectors, Core sighash vectors, Core Taproot corpus and SHRINCS Hashcover vectors. |
| §12 — Wallet guidance on declared bounds | Wallet guidance on declared bounds | stage4.go/stage8.go (descriptor bound encoding and validation); chain.go trigger-height arithmetic. | Descriptor/bound and reorg scenario vectors; no separate wallet-UI test. |
| §13 — Real-node check | Real-node check | No node process or RPC integration is part of this Go prototype; this section is documentary evidence. | No Go test; refer to the real-node results cited by ES8 §13. |
| §14 — Deployment gate: post-quantum carrier interface | Deployment gate: the post-quantum carrier interface | stage3.go (64-byte BIP340 carrier signature, carrier witness form); stage8.go challenge carrier checks. | TestRevision86CarrierSignatureMustBeExactly64Bytes and challenge/carrier vectors. |
| §15 — Not yet covered | Not yet covered | Explicit scope limitations are documented in README.md and PROVENANCE.md; unsupported paths return PROTO.*. | No vector expected to exercise intentionally out-of-scope paths. |
| §16 — Acceptance list for a second implementation | Acceptance list for a second implementation | The full Go test suite and scenario/vector harnesses are the acceptance implementation. | go test ./..., go run . ., Core Taproot, Hashcover PQ, and pair-vector runs. |
| §17 — Rejection reasons | Rejection reasons | Reason IDs are returned from stage3.go, stage4.go, stage7.go, stage8.go, tapscript.go and parser paths in main.go. | See the complete 121-row reason matrix below. |
| §18 — Prototype scope: script subset and the pre-fork check | Prototype scope: script subset and the pre-fork check | stage7.go (P2WSH interpreter and Taproot path); tapscript.go (c0 tapscript); core_script_assets_test.go (pre-fork activation false). | p2wsh_subset_test.go; tapscript_test.go; Core 1,119/359; Hashcover 47/28. |

## §17 reason coverage

| Reason ID | ES8 §17 definition | Implementation | Test / vector exercise |
|---|---|---|---|
| `ALLOC.ES4` | Outputs not fixed by evidence exceed the value of non-escrowed inputs (ES4) | stage8.go (allocation / escrow-output checks) | vector/reason data: es8_vectors.json, testdata/es8_vectors_pair_draft.json |
| `ALLOC.ESCROW_OUTPUT_MISMATCH` | Escrow output does not match its input's rebuilt descriptor (ES3) | stage8.go (allocation / escrow-output checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `ALLOC.MISSING_OUTPUT` | An output fixed by evidence is missing (§9 matching) | stage8.go (allocation / escrow-output checks) | vector/reason data: es8_vectors.json |
| `ALLOC.REESCROW_HEIGHT_RANGE` | E3 challenge of an escrow whose settlement height does not fit in 32 bits (8.5) | stage8.go (allocation / escrow-output checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `ALLOC.UNNAMED_ESCROW_OUTPUT` | Escrow-form output neither named by a bundle entry nor consumed by a 0x13 required pair (§4) | stage8.go (allocation / escrow-output checks) | Go test: revision84_test.go; vector/reason data: es8_vectors.json |
| `ANCHOR.INNER_POSITION` | Inner position has bits left over after the path | stage3.go (anchor proof parsing and verification); chain.go (header state) | vector/reason data: es8_vectors.json |
| `ANCHOR.LEAF_MISMATCH` | The commitment output does not carry the leaf (or its root) | stage3.go (anchor proof parsing and verification); chain.go (header state) | vector/reason data: es8_vectors.json, testdata/es8_vectors_pair_draft.json |
| `ANCHOR.MERKLE` | Merkle path does not reach the header | stage3.go (anchor proof parsing and verification); chain.go (header state) | vector/reason data: es8_vectors.json |
| `ANCHOR.OUTER_POSITION` | Outer position has bits left over after the path (revision 8.3) | stage3.go (anchor proof parsing and verification); chain.go (header state) | vector/reason data: es8_vectors.json |
| `ANCHOR.NO_HEADER` | No header at the anchor height | stage3.go (anchor proof parsing and verification); chain.go (header state) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `ANCHOR.WITNESS` | Commitment transaction given with witness | stage3.go (anchor proof parsing and verification); chain.go (header state) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `CARRIER.SIGNATURE` | A carrier's signature is invalid | stage3.go (carrier witness/signature checks) | vector/reason data: es8_vectors.json |
| `CARRIER.WITNESS` | Carrier witness is not signature, or signature and bundle, or the signature is not exactly 64 bytes (stated in 8.6; §1 already required 64 bytes) | stage3.go (carrier witness/signature checks) | Go test: stage8_test.go; vector/reason data: es8_vectors.json |
| `CHAL.E1_ESCROW` | E1 evidence with an escrow output or descriptor | stage8.go (ValidateChallenge and committed-transaction checks) | vector/reason data: testdata/es8_vectors_pair_draft.json |
| `CHAL.E3_ABOVE_BOUND` | Challenge's E3 evidence anchored above its declared bound | stage8.go (ValidateChallenge and committed-transaction checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `CHAL.E3_DESCRIPTOR` | Challenge's E3 evidence does not declare exactly one valid bound for U | stage8.go (ValidateChallenge and committed-transaction checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `CHAL.E3_ESCROW_VALUE` | Committed escrow output of E3 evidence is not worth E's U amount (8.5) | stage8.go (ValidateChallenge and committed-transaction checks) | vector/reason data: es8_vectors.json |
| `CHAL.E3_NOT_K_OLDER` | E3 challenge to an E5 escrow not k blocks older | stage8.go (ValidateChallenge and committed-transaction checks) | vector/reason data: es8_vectors.json |
| `CHAL.E3_NOT_OLDER` | E3 challenge to an E3 escrow or re-escrow without a strictly lower bound | stage8.go (ValidateChallenge and committed-transaction checks) | vector/reason data: es8_vectors.json |
| `CHAL.E3_U_MISMATCH` | Committed escrow descriptor's U fields differ from E's (8.5) | stage8.go (ValidateChallenge and committed-transaction checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `CHAL.HAS_BUNDLE` | Committed transaction given with its bundle, or with any input other than U carrying more or less than one witness item (8.5) | stage8.go (ValidateChallenge and committed-transaction checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `CHAL.OTHER_EC_INPUT` | Committed transaction has an elliptic-curve input other than U | stage8.go (ValidateChallenge and committed-transaction checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `CHAL.OUTPUTS_EXCEED` | Committed outputs funded by U exceed the escrowed value | stage8.go (ValidateChallenge and committed-transaction checks) | vector/reason data: es8_vectors.json, testdata/es8_vectors_pair_draft.json |
| `CHAL.PREVOUT_COUNT` | Prevouts not given for exactly the committed inputs other than U | stage8.go (ValidateChallenge and committed-transaction checks) | vector/reason data: es8_vectors.json |
| `CHAL.SPENDS_U` | Committed transaction does not spend U exactly once | stage8.go (ValidateChallenge and committed-transaction checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `CHANGE.CAP` | Listed carrier change exceeds the carriers' value | stage7.go (validateChangeList) | vector/reason data: es8_vectors.json |
| `CHANGE.NOT_CARRIER` | A listed change output does not pay a carrier's script | stage7.go (validateChangeList) | vector/reason data: es8_vectors.json |
| `CHANGE.ORDER_RANGE` | Change indices not strictly increasing, or out of range | stage7.go (validateChangeList) | vector/reason data: es8_vectors.json |
| `CLASS.E1_AFTER_T` | Rescue anchored at or after the trigger | stage7.go and stage8.go (E1/E3 classification and timing checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `CLASS.E3_ABOVE_BOUND` | E3 commitment anchored above its declared bound | stage7.go and stage8.go (E1/E3 classification and timing checks) | vector/reason data: es8_vectors.json |
| `CLASS.E3_BEFORE_T` | E3 commitment anchored before the trigger | stage7.go and stage8.go (E1/E3 classification and timing checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `CLASS.E3_YOUNGER_THAN_K` | E3 commitment younger than k | stage7.go and stage8.go (E1/E3 classification and timing checks) | vector/reason data: es8_vectors.json |
| `CLASS.SAME_ESCROW_OUTPUT` | Two inputs name the same escrow output | stage7.go and stage8.go (E1/E3 classification and timing checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `DESC.CLASS` | Unknown descriptor class (0x03, 0x05 and 0x13 are known) | stage3.go and stage4.go (descriptor decode/encode and class/bound validation) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `DESC.E13_BOUND` | Re-escrow descriptor without a bound (8.5) | stage3.go and stage4.go (descriptor decode/encode and class/bound validation) | Go test: stage8_test.go |
| `DESC.DEST_ESCROW_FORM` | An escrow's destination D\_s with escrow form (8.5.1) | stage3.go and stage4.go (descriptor decode/encode and class/bound validation) | Go test: stage8_test.go; vector/reason data: es8_vectors.json |
| `CHAL.CARRIER_SIGNATURE` | A committed transaction's carrier whose signature does not verify against its declared prevout (8.5.2) | stage8.go (ValidateChallenge and committed-transaction checks) | Go test: stage8_test.go; vector/reason data: es8_vectors.json |
| `EV.U_SIGHASH` | U in E1 or E3 evidence not signed SIGHASH\_ALL (8.5.2) | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | Go test: stage8_test.go; vector/reason data: es8_vectors.json, testdata/es8_vectors_pair_draft.json |
| `DESC.E3_BOUND` | E3 descriptor without a bound | stage3.go and stage4.go (descriptor decode/encode and class/bound validation) | vector/reason data: es8_vectors.json |
| `DESC.E5_BOUND` | E5 descriptor with a bound | stage3.go and stage4.go (descriptor decode/encode and class/bound validation) | vector/reason data: es8_vectors.json |
| `ENC.NONCANONICAL` | Non-canonical compact size | stage3.go, stage4.go, stage7.go, stage8.go (canonical parser/framing paths) | Go test: revision84_test.go; vector/reason data: es8_vectors.json |
| `ENC.TRAILING` | Trailing bytes | stage3.go, stage4.go, stage7.go, stage8.go (canonical parser/framing paths) | Go test: revision84_test.go; vector/reason data: es8_vectors.json |
| `ENC.TRUNCATED` | Truncated encoding | stage3.go, stage4.go, stage7.go, stage8.go (canonical parser/framing paths) | Go test: revision84_test.go; vector/reason data: es8_vectors.json, testdata/es8_vectors_pair_draft.json |
| `ESCROW.DESCRIPTOR` | Descriptor does not hash to E's program, or the amount differs | stage8.go (escrow descriptor, witness, settlement and challenge checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `ESCROW.EARLY_SETTLEMENT` | Settlement before the escrow's settlement height | stage8.go (escrow descriptor, witness, settlement and challenge checks) | Go test: stage8_test.go; vector/reason data: es8_vectors.json |
| `ESCROW.LATE_CHALLENGE` | Challenge at or after the escrow's settlement height | stage8.go (escrow descriptor, witness, settlement and challenge checks) | vector/reason data: es8_vectors.json, testdata/es8_vectors_pair_draft.json |
| `ESCROW.WITNESS` | Escrow-spend witness is not exactly the evidence item | stage8.go (escrow descriptor, witness, settlement and challenge checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `EV.BUNDLE_NOT_ALLOWED` | Bundle before the trigger or without elliptic-curve inputs | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | vector/reason data: es8_vectors.json |
| `EV.BUNDLE_VERSION` | Unknown bundle version | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `EV.ENTRY_COVERAGE` | Bundle entries do not cover exactly the elliptic-curve inputs | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `EV.ENTRY_ORDER` | Bundle entries not in strictly increasing input order | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `EV.ESCROW_VERSION` | Unknown escrow-evidence version | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `EV.KIND` | Unknown evidence kind | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `EV.MISSING_BUNDLE` | Post-trigger elliptic-curve input without a bundle | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | Go test: predicate_test.go; vector/reason data: es8_vectors.json |
| `EV.NOT_LOWEST_CARRIER` | Bundle on a carrier other than the lowest-index one | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | vector/reason data: es8_vectors.json |
| `EV.TAG` | Missing or wrong evidence tag | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | vector/reason data: es8_vectors.json |
| `LEAF.PREVOUT_COUNT` | Leaf built without one prevout per input | stage3.go, stage4.go, stage7.go and stage8.go (leaf construction/prevout count) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `PROTO.INPUT_TYPE` | Input type not supported by the prototype | stage7.go / stage8.go / tapscript.go (explicit prototype-subset boundaries) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `PROTO.OUTPUT_TYPE` | Output type not modelled by the pre-fork check | stage7.go / stage8.go / tapscript.go (explicit prototype-subset boundaries) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `PROTO.P2WSH_OPCODE` | Witness-script opcode not supported by the prototype | stage7.go / stage8.go / tapscript.go (explicit prototype-subset boundaries) | Go test: p2wsh_subset_test.go |
| `SIG.P2PK` | Invalid bare P2PK signature | stage7.go (legacy, P2PKH and P2WPKH input validators) | vector/reason data: testdata/es8_vectors_pair_draft.json |
| `SIG.P2PK_SIGHASH` | Bare P2PK sighash type other than ALL (prototype) | stage7.go (legacy, P2PKH and P2WPKH input validators) | vector/reason data: testdata/es8_vectors_pair_draft.json |
| `SIG.P2PK_WITNESS` | Witness on a bare P2PK input | stage7.go (legacy, P2PKH and P2WPKH input validators) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.P2PKH` | Invalid P2PKH signature | stage7.go (legacy, P2PKH and P2WPKH input validators) | vector/reason data: testdata/es8_vectors_pair_draft.json |
| `SIG.P2PKH_KEY` | P2PKH key or sighash type mismatch | stage7.go (legacy, P2PKH and P2WPKH input validators) | vector/reason data: testdata/es8_vectors_pair_draft.json |
| `SIG.P2PKH_WITNESS` | Witness on a P2PKH input | stage7.go (legacy, P2PKH and P2WPKH input validators) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.P2WPKH` | Invalid P2WPKH signature | stage7.go (legacy, P2PKH and P2WPKH input validators) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.P2WPKH_KEY` | P2WPKH key or sighash type mismatch | stage7.go (legacy, P2PKH and P2WPKH input validators) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.P2WPKH_WITNESS` | P2WPKH witness is not signature and public key | stage7.go (legacy, P2PKH and P2WPKH input validators) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.P2WSH` | Witness script failed or stack not clean | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go, stage8_test.go; vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.P2WSH_EQUALVERIFY` | EQUALVERIFY failed | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_NULLDUMMY` | Non-empty CHECKMULTISIG dummy | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_SCRIPT` | Witness script does not hash to the program | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_WITNESS` | Empty P2WSH witness | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_ITEM_SIZE` | P2WSH: a witness stack item exceeds 520 bytes (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_SCRIPT_SIZE` | P2WSH: the witness script exceeds 10,000 bytes (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_PUSH_PAST_END` | P2WSH: a push, direct or `OP_PUSHDATA1/2/4`, runs past the end of the script, in an executed or unexecuted branch (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_PUSH_SIZE` | P2WSH: a push exceeds 520 bytes, in an executed or unexecuted branch (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_OP_COUNT` | P2WSH: more than 201 counted opcodes (every opcode above OP\_16, executed or not, plus the keys of each executed OP\_CHECKMULTISIG) (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_STACK_SIZE` | P2WSH: more than 1,000 stack elements after an opcode (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_DISABLED_OPCODE` | P2WSH: OP\_VERIF, OP\_VERNOTIF or one of the fifteen disabled opcodes, which fail even in an unexecuted branch (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_BAD_OPCODE` | P2WSH: an executed opcode 0xba or above, the SHRINCS opcodes included (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go; vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.P2WSH_IF_ARGUMENT` | P2WSH: OP\_IF or OP\_NOTIF with an empty stack (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_UNBALANCED_CONDITIONAL` | P2WSH: OP\_ELSE or OP\_ENDIF without OP\_IF, or OP\_IF not closed (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_UNDERFLOW` | P2WSH: an opcode needs more stack elements than there are (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_NUM_SIZE` | P2WSH: a numeric operand of OP\_CHECKMULTISIG longer than 4 bytes (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_PUBKEY_COUNT` | P2WSH: an OP\_CHECKMULTISIG key count outside 0 to 20 (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.P2WSH_SIG_COUNT` | P2WSH: an OP\_CHECKMULTISIG signature count outside 0 to the key count (8.6) | stage7.go (parseP2WSHScript and evalWitnessScript) | Go test: p2wsh_subset_test.go |
| `SIG.TAPROOT` | Invalid Taproot key-path signature | stage7.go and tapscript.go (BIP341 key/script path and control-block checks) | Go test: tapscript_test.go; vector/reason data: es8_vectors.json, testdata/hashcover_expected_reasons.json |
| `SIG.TAPROOT_ENCODING` | Bad Taproot signature encoding | stage7.go and tapscript.go (BIP341 key/script path and control-block checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPROOT_HASHTYPE` | Invalid Taproot hash type | stage7.go and tapscript.go (BIP341 key/script path and control-block checks) | vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.TAPROOT_SINGLE` | SIGHASH_SINGLE without a matching output | stage7.go and tapscript.go (BIP341 key/script path and control-block checks) | vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.TAPROOT_WITNESS` | Taproot key path without exactly one signature | stage7.go and tapscript.go (BIP341 key/script path and control-block checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `TX.DUPLICATE_INPUT` | Duplicate input | stage7.go and stage8.go (transaction/input checks) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `TX.MISSING_INPUT` | Missing or spent input | stage7.go and stage8.go (transaction/input checks) | vector/reason data: es8_vectors.json, testdata/es8_vectors_pair_draft.json |
| `EV.U_SCRIPT_PATH` | A Taproot U in E1 or E3 evidence, spent directly or presented in a challenge, is spent through the script path (8.6) | stage4.go, stage7.go and stage8.go (bundle/evidence validation and U gates) | Go test: stage8_test.go; vector/reason data: es8_vectors.json |
| `SIG.TAPROOT_CONTROL` | Taproot script path: the control block is not 33 + 32m bytes with m at most 128 (8.6) | stage7.go and tapscript.go (BIP341 key/script path and control-block checks) | Go test: tapscript_test.go |
| `SIG.TAPROOT_COMMITMENT` | Taproot script path: the control block and leaf do not reproduce the output key and its parity (8.6) | stage7.go and tapscript.go (BIP341 key/script path and control-block checks) | vector/reason data: es8_vectors.json |
| `SIG.TAPSCRIPT` | Tapscript: the leaf does not end with exactly one true stack element (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | Go test: hashcover_pq_script_assets_test.go, predicate_test.go, tapscript_test.go; vector/reason data: es8_vectors.json, testdata/hashcover_expected_reasons.json |
| `SIG.TAPSCRIPT_DECODE` | Tapscript: a push runs past the end of the script (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | Go test: tapscript_test.go |
| `SIG.TAPSCRIPT_SIZE` | Tapscript: an initial stack element exceeds 520 bytes, or 6,000 in a script with a SHRINCS opcode (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | Go test: tapscript_test.go; vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.TAPSCRIPT_PUSH_SIZE` | Tapscript: a push exceeds 520 bytes, or 6,000 in a script with a SHRINCS opcode (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | Go test: tapscript_test.go; vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.TAPSCRIPT_STACK` | Tapscript: more than 1,000 elements on the stack and alternate stack (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPSCRIPT_IF_ARGUMENT` | Tapscript: OP_IF or OP_NOTIF with an empty stack (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPSCRIPT_MINIMALIF` | Tapscript: OP_IF or OP_NOTIF argument other than empty or 0x01 (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPSCRIPT_UNBALANCED` | Tapscript: OP_ELSE or OP_ENDIF without OP_IF, or OP_IF not closed (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPSCRIPT_VERIFY` | Tapscript: OP_VERIFY on a false value (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPSCRIPT_EQUALVERIFY` | Tapscript: OP_EQUALVERIFY on unequal values (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPSCRIPT_UNDERFLOW` | Tapscript: an opcode needs more stack elements than there are (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.TAPSCRIPT_BUDGET` | Tapscript: the BIP342 sigops budget falls below zero (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | Go test: tapscript_test.go; vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.TAPSCRIPT_EMPTY_KEY` | Tapscript: a signature opcode with an empty public key (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | Go test: tapscript_test.go; vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.TAPSCRIPT_ENCODING` | Tapscript: a signature of the wrong length, or an explicit hash type 0x00 (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | Go test: tapscript_test.go; vector/reason data: es8_vectors.json, testdata/hashcover_expected_reasons.json |
| `SIG.TAPSCRIPT_CHECKSIG` | Tapscript: a non-empty BIP340 signature that does not verify (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPSCRIPT_CHECKSIGVERIFY` | Tapscript: OP_CHECKSIGVERIFY with an empty signature (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPSCRIPT_SHRINCS` | Tapscript: a non-empty SHRINCS signature under a 48-byte key that does not verify (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | Go test: hashcover_pq_script_assets_test.go, tapscript_test.go; vector/reason data: es8_vectors.json, testdata/hashcover_expected_reasons.json |
| `SIG.TAPSCRIPT_CHECKSHRINCSVERIFY` | Tapscript: OP_CHECKSHRINCSVERIFY with an empty signature (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | Go test: tapscript_test.go; vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.TAPSCRIPT_NUM_SIZE` | Tapscript: a numeric operand (of OP_NOT, OP_PICK, OP_ROLL or OP_NUMEQUAL, or the counter of OP_CHECKSIGADD or OP_CHECKSHRINCSADD) longer than 4 bytes (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | vector/reason data: testdata/hashcover_expected_reasons.json |
| `SIG.TAPSCRIPT_RETURN` | Tapscript: OP_RETURN executed (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPSCRIPT_DISABLED` | Tapscript: OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY, disabled by BIP342 (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `SIG.TAPSCRIPT_VERIF` | Tapscript: OP_VERIF or OP_VERNOTIF, which fail even in an unexecuted branch (8.6) | tapscript.go (BIP342/tapscript evaluator and SHRINCS opcodes) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |
| `PROTO.TAPSCRIPT_OPCODE` | Prototype limit: a tapscript opcode outside the prototype's subset (8.6) | stage7.go / stage8.go / tapscript.go (explicit prototype-subset boundaries) | **NOT DIRECTLY EXERCISED** — no supplied test or vector asserts this reason ID. |

**Reason IDs mapped:** 121. **Reasons with no direct reason-specific test/vector:** 44.


## P2WSH §18 test inventory

The dedicated `p2wsh_subset_test.go` covers every P2WSH-specific reason in §17: witness/script hash, item/script/push limits, push truncation in inactive branches for direct/PUSHDATA1/2/4, opcode count including executed CHECKMULTISIG key-count contribution, stack size, every named disabled opcode, executed opcode 0xba+, IF argument, unbalanced conditionals, underflow, numeric size, public-key count, signature count, NULLDUMMY, EQUALVERIFY and clean final stack. Hashcover entries 73 and 74 additionally prove executed SHRINCS opcode rejection and skipped-branch behavior, respectively.
