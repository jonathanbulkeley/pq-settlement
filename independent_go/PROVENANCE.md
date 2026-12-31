# Complete provenance — ES8 revision 8.6, final hand-back

Implemented by OpenAI ChatGPT, model GPT-6, as a continuation of the step-2 Go implementation. This file records the source basis, method, tests, and ambiguities across the accepted steps 1–6 and the final step 7. Historical step-by-step test counts below are retained as a development record; the final authoritative validation summary is in the last section.

## Inherited implementation provenance — steps 1 and 2

- Step 1 established the independent Go implementation and repository layout from the ES8 project brief, `stage_86/ES8.md`, and its vectors. The baseline includes transaction parsing/serialization, hashing and signature primitives, descriptor/evidence parsing, anchor proofs, chain-state replay, escrow validation, and scenario reporting. The baseline source is carried forward from the accepted step-1 archive; step 7 does not replace these subsystems.
- Step 2 added `OP_CHECKSHRINCS` (`0xd2`), `OP_CHECKSHRINCSVERIFY` (`0xd3`), and `OP_CHECKSHRINCSADD` (`0xd4`) to the tapscript evaluator, activation-aware parsing, pre-fork OP_SUCCESS treatment, SHRINCS signature-length and sigops-budget rules, and the script-size/stack-limit distinction. At that stage `verifySHRINCSSignature` was deliberately a rejecting stub.
- Steps 3a–3c then corrected Taproot reason codes and implemented the stateful and stateless SHRINCS 0.2.0 verifiers, as documented below. Those cryptographic steps used the SHRINCS 0.2.0 specification and its vendored Python reference, not ES8 §18, which only defines the surrounding ES8 prototype script subset.
- The final step 7 P2WSH changes described below use `stage_86/ES8.md` revision 8.6 as the sole normative source. The supplied vectors are used only as conformance tests.


## Inputs used

- The accepted step-1 archive `es8_8_6_step1_complete.zip` and the step-2 working tree derived from it.
- `BRIEF.md`, `stage_86/ES8.md`, and `stage_86/VECTORS.md`.
- `checkshrincs_draft/bip-checkshrincs.md`.
- `shrincs_0_2_0/bip-shrincs-0.2.0.md` and the vendored `stage_86/vendor/shrincs_0_2_0.py` are included as pinned source materials; neither was used to implement a verifier in step 3a.
- `stage_86/vectors/hashcover_expected_reasons.json` and `stage_86/vectors/hashcover_pq_script_assets.json.gz` for the expected-reason comparison.
- `stage_86/vectors/core_script_assets_taproot.json.gz` for the Core Taproot regression corpus.

No network access or external implementation was used for step 3a.

## Step-3a changes

1. In `tapscript.go`, an explicit trailing SHRINCS hash type is checked against the BIP341 allowed values. Explicit `0x04` now returns `SIG.TAPROOT_HASHTYPE`; explicit `0x00` remains `SIG.TAPSCRIPT_ENCODING`.
2. If construction of the SHRINCS TapSighash message fails because `SIGHASH_SINGLE` has no corresponding output, the error is normalized to `SIG.TAPROOT_SINGLE`. Invalid Taproot hash types normalize to `SIG.TAPROOT_HASHTYPE`; other message-construction errors remain `SIG.TAPSCRIPT_ENCODING`.
3. `hashcover_pq_script_assets_test.go` loads `hashcover_expected_reasons.json` and compares every failure entry's actual reason against the comment-keyed expected reason. Missing expected entries and mismatches are reported as `REASON_DIFF`. Cryptographic cases whose outcome depends on the still-stubbed verifier are separately reported as `WAIT_VERIFIER`.
4. The known P2WSH opcode taxonomy difference (expected `SIG.P2WSH_BAD_OPCODE`, actual `PROTO.P2WSH_OPCODE`) is reported as a deferred reason difference and does not fail step 3a, as agreed for correction in step 7.

## Verification results

- `go vet ./...`: pass.
- `go test -count=1 ./...`: pass.
- `go run . .`: exit 0; full output is in `STEP3A_GO_RUN_FULL.txt`.
- Core Taproot corpus: 1,119/1,119 success witnesses accepted and 359/359 final failure witnesses rejected. The run was split into bounded ranges; exact invocations/results are in `CORE_STEP3A_RUN.txt`.
- Hashcover: 75 entries accounted for: 55 pass/reason matches, 19 waiting for the real verifier, zero unexpected mismatches, and one deferred P2WSH reason difference. Details are in `HASHCOVER_STEP3A_RESULTS.txt` and `HASHCOVER_STEP3A_RUN.txt`.

## Unclear or deferred items

- The P2WSH bad-opcode reason normalization is intentionally deferred to step 7.
- The 19 Hashcover entries dependent on cryptographic signature outcomes remain pending until stateful and stateless verifier implementation in steps 3b and 3c. No cryptographic correctness is claimed for them in step 3a.
- The SHRINCS 0.2.0 algorithm, stateful path, stateless path, and their specification ambiguities are not resolved in this part; they will be documented as part of the corresponding verifier parts.

## Independence

Step 3a changes use Go standard library facilities only. No Go dependency was added. The SHRINCS verifier remains the rejecting stub from step 2.

# Step 3b — stateful SHRINCS 0.2.0 verifier

Implemented by OpenAI ChatGPT, model GPT-6, as the stateful-only continuation of step 3a.

## Source basis and implementation method

- Primary normative source: `shrincs_0_2_0/bip-shrincs-0.2.0.md`, version 0.2.0, especially the parameter and derived-constant tables, ADRS serialization, SHA-256 tweakable hash functions, WOTS+C algorithms, `fxmss_pubkey_from_sig`, `H_msg_sf`, and `shrincs_verify`.
- The included `stage_86/vendor/shrincs_0_2_0.py` was used as an executable reference for the address layouts, big-endian integer encoding, WOTS+C constant-sum map, chain traversal, and FXMSS authentication-path ordering. No Python code is invoked at runtime and no external package or non-standard Go dependency was added.
- The Go implementation is in `shrincs_stateful.go`. It implements SHA-256 truncation, 22-byte ADRS records, WOTS+C grinding-counter validation, 32 WOTS+C chain completions, WOTS+C public-key compression, FXMSS Merkle-path reconstruction, the stateful message digest, and final comparison against `sf_root`.
- The `verifySHRINCSSignature` integration function accepts indicator bytes 0–254 only. Indicator 255 is deliberately rejected pending step 3c. The caller-supplied message is the already constructed SHRINCS TapSighash digest; the context remains `bitcoin/tapscript`.
- All implementation code uses Go standard library packages only (`crypto/sha256`, `encoding/binary`).

## Tests and verification

- Nine valid stateful Hashcover signatures (indices 0, 1, 2, 7, 25, 29, 31, 34, 65) verify successfully through the transaction/script path.
- Tampered copies of those nine signatures, with a byte of the randomizer changed while preserving the indicator and length, are all rejected as `SIG.TAPSCRIPT_SHRINCS`.
- The full Hashcover set reports 65 pass/reason-matched entries, 9 entries waiting for the stateless verifier in step 3c, zero unexpected mismatches, and one known deferred P2WSH reason difference.
- `go vet ./...`, `go test -count=1 ./...`, and `go run . .` pass/exit successfully. Full outputs are included in the step-3b reports.
- Core Taproot corpus: 1,119/1,119 success witnesses accepted and 359/359 final failure witnesses rejected. It was run in bounded ranges because a single large run can exceed the execution window.

## Resolution of the step-3a verifier wait list

Resolved by the stateful implementation (10):

- Valid stateful signatures: Hashcover indices 0, 1, 2, 7, 25, 29, 31, 34, 65.
- Stateful failure case: index 32 (`checkshrincs/add2`, empty signature adds zero), whose expected script failure is now reached without relying on the stateless verifier.

Still waiting for step 3c (9; all use indicator 255):

- Valid stateless signatures: indices 8, 9, 27.
- Stateless-signature failure cases: none. Correction in step 3c: indices 10, 11, 12, 13, 33, and 66 are stateful (indicators 247, 246, 245, 254, 241, and 232) and are now verified/rejected by the stateful implementation. Only indicators 255 are eligible for the stateless wait list.

## Unclear or deliberately deferred points

- The stateful verification algorithm and signature encoding are sufficiently specified to implement directly; no stateful cryptographic ambiguity blocked the port.
- The Python reference warns that it is demonstration-only, naive, and non-constant-time. This Go code is a verifier, not a signer; its variable work is driven by public signature fields. The final 16-byte root comparison accumulates all byte differences before deciding. This should not be read as a broader side-channel audit.
- The spec's maximum message length is stated as `2**61 - 384`; this implementation does not add a separate artificial Go-side maximum check because a Go slice cannot practically approach that bound on supported platforms. The tapscript message builder already bounds the actual protocol input by available transaction data.
- Indicator 255 remains intentionally rejected even for a 5,777-byte candidate; stateless SLH-DSA verification is not implemented in this part.
- The Hashcover reason difference at index 73 remains deferred as agreed: expected `SIG.P2WSH_BAD_OPCODE`, actual `PROTO.P2WSH_OPCODE`. It is unrelated to SHRINCS cryptographic verification and remains for step 7.


# Step 3c — stateless SHRINCS 0.2.0 verifier

## Source basis and implementation method

- Primary normative source: `shrincs_0_2_0/bip-shrincs-0.2.0.md`, version 0.2.0, especially the stateless parameters, ADRS definitions, SHA-256 tweakable hash functions, FORS algorithms 14–17, WOTS-TW/XMSS algorithms 5–11, hypertree verification algorithm 13, `H_msg_sl`, and `shrincs_verify`.
- `stage_86/vendor/shrincs_0_2_0.py` was used as an executable reference to cross-check the exact address fields, big-endian encoding, base-2^b bit extraction, WOTS checksum mapping, FORS authentication path order, and hypertree index updates. The Go code is a direct implementation of the verification operations; the Python file is not executed at runtime.
- The implementation is in `shrincs_stateless.go`. It reconstructs the FORS public key, then each WOTS-TW/XMSS layer, and compares the resulting top root with `sl_root` using an accumulated byte difference. All hashing is SHA-256 via the Go standard library.
- A significant scheme-specific detail from `shrincs_verify` is that stateless SLH-DSA verifies `sf_root || message`, not `message` alone. This binds the stateless component to the same 48-byte composite SHRINCS public key. The Go verifier prepends `publicKey[32:48]` before SLH-DSA context framing.
- `verifySHRINCSSignature` dispatches on the actual indicator: 0–254 to the stateful FXMSS verifier and 255 to the stateless SLH-DSA verifier. Signature length is validated by the surrounding tapscript code before cryptographic verification.
- No third-party Go dependency was added. The implementation uses Go standard library packages only.

## Correction to the step-3b wait classification

The step-3b report incorrectly described Hashcover failure entries 10, 11, 12, 13, 33, and 66 as stateless/waiting. Inspection of their actual first signature bytes shows indicators 247, 246, 245, 254, 241, and 232, respectively. They are stateful signatures. The harness now derives wait status from the signature indicator byte rather than a hard-coded index list. All six are passed to the actual stateful verifier and rejected with the expected `SIG.TAPSCRIPT_SHRINCS` reason. Only indicator 255 can be wait-listed.

## Tests and verification

- Stateless valid Hashcover signatures at indices 8, 9, and 27 verify successfully.
- Tampered copies of all three stateless signatures are rejected.
- The nine valid stateful Hashcover signatures remain accepted; tampered copies of all nine are rejected.
- The six invalid stateful signatures listed above are rejected by actual stateful verification, not by a stub.
- Full Hashcover expected-reason comparison: 74 pass/reason matches, zero waiting, zero unexpected mismatches, and one deferred P2WSH reason difference at index 73 (`SIG.P2WSH_BAD_OPCODE` expected, `PROTO.P2WSH_OPCODE` actual; deferred to step 7).
- `go vet ./...`: pass. `go test -count=1 ./...`: pass. `go run . .`: exit 0. Full outputs are included in the `STEP3C_*` reports.
- Core Taproot corpus: 1,119/1,119 success witnesses accepted and 359/359 final failure witnesses rejected. The run was split into bounded ranges and is fully logged in `CORE_STEP3C_RUN.txt`.

## Unclear or deliberately deferred points

- No unresolved algorithmic ambiguity in the 0.2.0 stateless verification path blocked implementation. The normative text and vendored Python reference agree on the constants, byte layout, and `sf_root || message` binding.
- The stateless parameter set is non-standard and fixed by this draft. This implementation deliberately supports only the SHRINCS 0.2.0 constants: five hypertree layers, XMSS height 9, FORS height 13, ten FORS trees, and 35 WOTS-TW chains.
- The Python reference is demonstration-only and not constant-time. This Go verifier is not presented as a complete side-channel audit.
- The extremely large mathematical message-size bounds in the specification are not separately enforced as constants in Go; practical slice/address-space limits and the transaction-message path bound inputs.
- The P2WSH reason taxonomy correction remains deferred to step 7.

# Step 4 — authorizing SHRINCS predicate and E0/EC classification

## Normative source and verbatim passages

This step was implemented from `stage_86/ES8.md` only. No prototype, vector description, SHRINCS specification, Python reference, or external source was used to define the predicate or the E0/EC classification. The following are the exact governing passages from revision 8.6, §1:

> **The authorizing SHRINCS predicate (revision 8.6).** A P2TR script-path spend through a leaf of version 0xc0 satisfies the predicate if and only if, while that leaf executes for this input:
>
> 1. a qualifying SHRINCS check executes on the executed path, not inside a conditional branch that is skipped. Two forms qualify: `OP_CHECKSHRINCSVERIFY` anywhere in the leaf, and `OP_CHECKSHRINCS` when it is the last parsed instruction of the leaf script. `OP_CHECKSHRINCSADD` never qualifies, and no other template may be inferred;
> 2. in the leaf script parsed into instructions, the instruction immediately before that opcode is the one-byte push opcode 0x30 with the 48 bytes after it as its payload, and that payload is the key the opcode consumes. A byte 0x30 inside another push's payload never begins an instruction. The same 48 bytes pushed with `OP_PUSHDATA1`, `OP_PUSHDATA2` or `OP_PUSHDATA4`, or reaching the opcode through any stack operation, do not qualify;
> 3. the check verifies a non-empty signature whose hash type is SIGHASH_DEFAULT (no hash-type byte) or SIGHASH_ALL (an explicit 0x01). Any other hash type is valid for spending but does not qualify; and
> 4. the leaf succeeds.
>
> The predicate is recorded by the interpreter as the check runs, for this input and the leaf executed for it, and is never decided by scanning the script. Other signature checks in the same leaf, whatever their result, neither set nor clear the record, so a leaf that also requires a secp256k1 signature qualifies when conditions 1 to 4 hold. A spend that fails the predicate but is otherwise valid is a valid spend of an elliptic-curve input.

The classification change is stated at the start of §1 as:

> **Revision 8.6 (draft, 30 December 2026) changes two rules; no encoding changes.** (1) **A Taproot script-path spend whose executed leaf satisfies the authorizing SHRINCS predicate (§1) is E0, not an elliptic-curve input.** Every other P2TR spend, the key path included, stays an elliptic-curve input, and a spend that fails the predicate stays valid.

## Implementation

- `tapscript.go` now records the predicate while the c0 leaf executes. It uses the parsed-instruction array, not a byte scan. The record is set only for an executed `OP_CHECKSHRINCSVERIFY`, or an executed `OP_CHECKSHRINCS` at the final parsed instruction, with the immediately preceding instruction exactly `0x30 || 48-byte-key`, and only when that exact key is consumed, the signature is non-empty and verifies, and the signature uses DEFAULT or explicit ALL. `OP_CHECKSHRINCSADD`, skipped branches, unknown key types, non-48-byte keys, and other hash types do not qualify.
- The interpreter publishes the record only after the leaf passes its final clean-stack truth check. A later script failure therefore cannot leave a qualifying record. Other signature checks do not clear a prior qualifying record.
- `stage7.go` exposes a classification helper for P2TR inputs. A valid c0 script path that records the predicate is E0 (`isEllipticCurveInput` returns false); all other P2TR spends remain EC. Invalid script paths return their ordinary script/control-block failure and are not silently classified as E0.
- `stage4.go` uses the dynamic classification for bundle coverage. `stage7.go` uses it when validating direct EC spends and the scenario audit. `stage8.go` uses it for the `hasEC` decision and for deciding which input amounts are EC-backed/escrowed versus non-EC funds. The pre-fork consensus check intentionally keeps the static Bitcoin classification: before activation, d2–d4 are OP_SUCCESS210–212 and ES8's predicate only refuses; it cannot reclassify a pre-fork input.

## Predicate tests

`predicate_test.go` covers each independent condition: qualifying VERIFY; final CHECKSHRINCS; non-final CHECKSHRINCS; CHECKSHRINCSADD; skipped execution; direct 0x30 push versus PUSHDATA1; consumed-key equality; non-empty signature; successful verification; DEFAULT and explicit ALL versus SINGLE. Integration tests use real Hashcover signatures to prove that DEFAULT and ALL script paths classify as E0, SINGLE remains EC and requires bundle coverage, and a signature that verifies but leaves an extra stack element does not satisfy the final leaf-success condition.

## Verification results

- `go vet ./...`: pass.
- `go test -count=1 ./...`: pass.
- `go run . .`: exit 0; scenario attempts changed from 161/170 to 168/170. The seven newly passing attempts are the ones whose authorizing SHRINCS script path is E0 and therefore no longer requires EC evidence. Two attempts still fail with `EV.U_SIGHASH` where revision 8.6 expects `EV.U_SCRIPT_PATH`.
- Core Taproot corpus: 1,119/1,119 success witnesses accepted and 359/359 final failure witnesses rejected. The run is split into ranges in `CORE_STEP4_RUN.txt` because the full range exceeded the execution window; the ranges cover indices 0 through 1,118 with no gaps or overlaps.
- Hashcover: 74 pass/reason matches, zero waiting, zero unexpected mismatches, and the one previously deferred P2WSH reason difference at index 73 (`SIG.P2WSH_BAD_OPCODE` expected, `PROTO.P2WSH_OPCODE` actual). Stateful invalid signatures and all stateful/stateless tamper tests continue to pass.

## Scope boundary and remaining 8.6 work

This step implements the authorizing predicate and the E0/EC classification that depends on it. It does not implement revision 8.6's separate second rule requiring a Taproot U in E1/E3 evidence to be a key-path spend (`EV.U_SCRIPT_PATH`). The two remaining scenario attempts are both that separate rule: `shrincs_script_path_u_in_direct_e1` and `shrincs_v27_script_path_u_evidence`. The expected and current reason difference is `EV.U_SCRIPT_PATH` versus `EV.U_SIGHASH`; no claim is made that this second rule is complete here.

## Unclear points in ES8 §1

- The predicate text does not define a separate rejection reason for a valid spend that simply fails to qualify. It explicitly says such a spend remains valid and is an EC input; the implementation therefore changes classification only and does not add a new script failure.
- The text says “last parsed instruction” for `OP_CHECKSHRINCS`, not “last executed instruction.” The implementation follows that literal distinction: any parsed instruction after d2 disqualifies it even if that later instruction is in a skipped branch.
- The text says other signature checks do not set or clear the record. It does not spell out a separate state machine for multiple SHRINCS checks. The implementation uses a monotonic per-leaf record: once a qualifying check has succeeded, later non-qualifying checks do not clear it, and the record is published only if the leaf succeeds.
- The scope statement names only version-0xc0 leaves. Other Taproot leaf versions retain their existing unconditional-success behavior and never qualify.

No new Go dependency was added; the implementation and tests use the Go standard library only.

# Step 5 and step 6 — Taproot U key-path evidence and carrier signature length

## Normative source and implemented passages

The sole source used for these changes is `stage_86/ES8.md`, revision 8.6 (30 December 2026). No outside interpretation or source was used.

**ES8 §7, exact passage implemented (step 5):**

> For E1 and E3, a Taproot U must be spent through the key path, checked before its hash type (`EV.U_SCRIPT_PATH`, revision 8.6).

**ES8 §8, exact passage implemented (step 5):**

> U's signature must verify against U's prevout from the descriptor (and, for Taproot, against the supplied carrier prevouts, which BIP341 commits to; tested by test_taproot_u_challenge_with_forged_prevout_fails_twice), a Taproot U must be spent through the key path (`EV.U_SCRIPT_PATH`, revision 8.6), and its hash type must be SIGHASH_ALL (`EV.U_SIGHASH`, revision 8.5.2).

The implementation adds `requireTaprootKeyPath` in `stage7.go`. It identifies a Taproot script-path witness after removing an optional annex: two or more remaining witness items mean script path and return `EV.U_SCRIPT_PATH`. A key-path witness has one remaining item. The helper is called before `requireSighashAll` for direct E1 and E3 entries in `ValidateDirectSpend`, and before `requireSighashAll` in `ValidateChallenge` for a committed U. Thus a valid script-path U receives `EV.U_SCRIPT_PATH`, not the later `EV.U_SIGHASH`, even though the multi-item script-path witness would also fail the latter's one-item shape check. This applies only to Taproot U in E1/E3 evidence; other input types are unchanged.

**ES8 §1, exact passage implemented (step 6):**

> Its witness is `<sig>` or `<sig> <bundle>`, where `sig` is exactly 64 bytes: a BIP340 signature by that key over the BIP341 key-path signature message of this input with hash type 0x00 (SIGHASH_DEFAULT), extension flag 0 and no annex, computed over the amounts and scriptPubKeys of every input of the transaction.

**ES8 §17 reason-table definition, exact passage implemented (step 6):**

> `CARRIER.WITNESS` | Carrier witness is not signature, or signature and bundle, or the signature is not exactly 64 bytes (stated in 8.6; §1 already required 64 bytes)

The length check already existed in `VerifyCarrierInputs` in `stage3.go`: it accepts one or two witness items and requires `len(wit[0]) == 64`, otherwise returning `CARRIER.WITNESS`. Step 5 adds an explicit regression test that first verifies the valid fixture, then checks that 63-byte and 65-byte mutations both return `CARRIER.WITNESS`. No implementation change to the carrier verifier was needed; step 6 was confirmed and tested.

## Tests added

- `TestRevision86TaprootUEvidenceRequiresKeyPathBeforeSighash`: verifies key-path acceptance, including an optional annex; verifies script-path rejection as `EV.U_SCRIPT_PATH`, including with an annex; and establishes that `requireSighashAll` alone would otherwise return `EV.U_SIGHASH`, proving the precedence rule.
- `TestRevision86CarrierSignatureMustBeExactly64Bytes`: verifies the fixture's genuine carrier signature and rejects 63-byte and 65-byte versions with `CARRIER.WITNESS`.

## Verification results

- `go vet ./...`: pass.
- `go test -count=1 ./...`: pass.
- `go run . .`: exit 0; scenario replay is 170/170 PASS (previously 168/170). The two formerly failing script-path-U evidence attempts now return the expected `EV.U_SCRIPT_PATH`.
- Core Taproot corpus: all 1,119 success witnesses accepted and all 359 final failure witnesses rejected. The complete corpus was executed in bounded index ranges to avoid long-running ranges; the run log records each range and the aggregate covers indices 0–1118 exactly once.
- Hashcover: 74/75 pass or match expected reason; zero waiting; zero unexpected reason mismatches; one previously agreed deferred difference remains at entry 73 (`SIG.P2WSH_BAD_OPCODE` expected, `PROTO.P2WSH_OPCODE` actual).

## Unclear points

- No ambiguity was found in the precedence of the two U checks: §7 says the key-path check is “checked before its hash type”, and §8 lists `EV.U_SCRIPT_PATH` before `EV.U_SIGHASH`.
- The ES8 text defines a Taproot key-path spend as distinct from script path but does not spell out the witness-shape algorithm in this paragraph. The implementation uses the BIP341 annex convention already used by the Taproot verifier: remove an optional final annex, then one witness item is key path and two or more are script path. This matches the existing verifier's path distinction.
- §1 permits one or two carrier witness items (`<sig>` or `<sig> <bundle>`), while §8.5 restricts a committed transaction's carriers to exactly one witness item (signature only). The existing `VerifyCarrierInputs` retains the general one-or-two-item rule; the committed-challenge path separately enforces exactly one item. This is intentional and consistent with the separate contexts.


# Step 7 — P2WSH subset, reason taxonomy, and final hand-back

## Normative source and verbatim passages

The P2WSH implementation in this step was written from `stage_86/ES8.md` revision 8.6 only. No Bitcoin Core source, external script interpreter, or other specification was used to define this step. The Core and Hashcover assets and ES8 vectors were used as tests, not as normative sources.

**ES8 §18 — exact P2WSH subset passage implemented:**

> The prototype implements P2PKH, bare P2PK (33- or 65-byte key) and P2WPKH with SIGHASH_ALL, Taproot key path with every BIP341 hash type, and P2WSH scripts using only push opcodes (`OP_PUSHDATA1` to `OP_PUSHDATA4` included, parsed in executed and unexecuted branches alike), OP_0, OP_1–OP_16, OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF, OP_DEPTH, OP_DROP, OP_EQUAL, OP_EQUALVERIFY, OP_CHECKSIG and OP_CHECKMULTISIG (with NULLDUMMY and a clean stack), with the 520-byte limit on witness items and on every push, the 10,000-byte script limit, the 201-opcode limit (keys of an executed OP_CHECKMULTISIG included) and the 1,000-element stack limit, checked after every opcode as Bitcoin does (segwit v0 has no check on the initial stack), where OP_VERIF, OP_VERNOTIF and the fifteen disabled opcodes fail even in an unexecuted branch and an executed opcode 0xba or above, the SHRINCS opcodes included, fails.

**ES8 §17 — reason-order passage implemented:**

> When a transaction breaks several rules, the order of checks may legitimately differ, so the reason must match only for vectors marked single_violation. [...] The order of checks is not normative.

**ES8 §17 — exact P2WSH reason definitions implemented:**

> `SIG.P2WSH` | Witness script failed or stack not clean
>
> `SIG.P2WSH_EQUALVERIFY` | EQUALVERIFY failed
>
> `SIG.P2WSH_NULLDUMMY` | Non-empty CHECKMULTISIG dummy
>
> `SIG.P2WSH_SCRIPT` | Witness script does not hash to the program
>
> `SIG.P2WSH_WITNESS` | Empty P2WSH witness
>
> `SIG.P2WSH_ITEM_SIZE` | P2WSH: a witness stack item exceeds 520 bytes (8.6)
>
> `SIG.P2WSH_SCRIPT_SIZE` | P2WSH: the witness script exceeds 10,000 bytes (8.6)
>
> `SIG.P2WSH_PUSH_PAST_END` | P2WSH: a push, direct or `OP_PUSHDATA1/2/4`, runs past the end of the script, in an executed or unexecuted branch (8.6)
>
> `SIG.P2WSH_PUSH_SIZE` | P2WSH: a push exceeds 520 bytes, in an executed or unexecuted branch (8.6)
>
> `SIG.P2WSH_OP_COUNT` | P2WSH: more than 201 counted opcodes (every opcode above OP_16, executed or not, plus the keys of each executed OP_CHECKMULTISIG) (8.6)
>
> `SIG.P2WSH_STACK_SIZE` | P2WSH: more than 1,000 stack elements after an opcode (8.6)
>
> `SIG.P2WSH_DISABLED_OPCODE` | P2WSH: OP_VERIF, OP_VERNOTIF or one of the fifteen disabled opcodes, which fail even in an unexecuted branch (8.6)
>
> `SIG.P2WSH_BAD_OPCODE` | P2WSH: an executed opcode 0xba or above, the SHRINCS opcodes included (8.6)
>
> `SIG.P2WSH_IF_ARGUMENT` | P2WSH: OP_IF or OP_NOTIF with an empty stack (8.6)
>
> `SIG.P2WSH_UNBALANCED_CONDITIONAL` | P2WSH: OP_ELSE or OP_ENDIF without OP_IF, or OP_IF not closed (8.6)
>
> `SIG.P2WSH_UNDERFLOW` | P2WSH: an opcode needs more stack elements than there are (8.6)
>
> `SIG.P2WSH_NUM_SIZE` | P2WSH: a numeric operand of OP_CHECKMULTISIG longer than 4 bytes (8.6)
>
> `SIG.P2WSH_PUBKEY_COUNT` | P2WSH: an OP_CHECKMULTISIG key count outside 0 to 20 (8.6)
>
> `SIG.P2WSH_SIG_COUNT` | P2WSH: an OP_CHECKMULTISIG signature count outside 0 to the key count (8.6)
>
> `PROTO.P2WSH_OPCODE` | Witness-script opcode not supported by the prototype

## Step-7 implementation

- `parseP2WSHScript` in `stage7.go` parses every push in the script before execution, including inactive branches, and returns a parsed opcode stream. It validates direct pushes and PUSHDATA1/2/4 lengths, catches truncated push headers/payloads, applies the 520-byte push limit, counts every opcode above OP_16, applies the 201-opcode limit, and rejects disabled opcodes regardless of branch execution.
- `evalWitnessScript` checks the initial witness stack items (excluding the separately bounded witness script), executes the §18 subset, checks the 1,000-element stack limit after each executed opcode, and applies the additional executed CHECKMULTISIG key-count contribution to the opcode budget.
- The disabled set is OP_VERIF, OP_VERNOTIF and the standard fifteen disabled Script opcodes: CAT, SUBSTR, LEFT, RIGHT, INVERT, AND, OR, XOR, 2MUL, 2DIV, MUL, DIV, MOD, LSHIFT and RSHIFT. All are rejected by the static pass, including inside an unexecuted conditional.
- An executed opcode `0xba` or above returns `SIG.P2WSH_BAD_OPCODE`, including d2–d4. The same byte in an unexecuted branch is skipped after its script bytes have been parsed; Hashcover entry 74 exercises that distinction.
- CHECKSIG and CHECKMULTISIG use the Bitcoin stack order and SIGHASH_ALL behavior. CHECKMULTISIG numeric operands are decoded as Bitcoin Script numbers, limited to four bytes; key and signature counts are range checked, and NULLDUMMY is enforced. The witness script must finish with exactly one true stack item.
- `SIG.P2WSH_*` failures now return their dedicated §17 reason IDs. An executed SHRINCS opcode in P2WSH returns `SIG.P2WSH_BAD_OPCODE`, resolving Hashcover entry 73.
- `chainSmokeChecks` in `chain.go` now checks the current 58 scenarios and 170 attempts instead of the stale 32 and 83. `requireTaprootKeyPath` in `stage7.go` now removes a trailing 0x50 annex only when the witness has at least two elements, matching the BIP341 witness rule; a one-item signature beginning with 0x50 is not treated as an annex.

## Step-7 tests and corpus results

- `p2wsh_subset_test.go` adds direct reason tests for every P2WSH-specific §17 reason, including all 17 disabled opcodes, inactive-branch push parsing, direct/PUSHDATA1/2/4 truncation, push size, static and dynamic opcode budgets, stack size, IF/conditional handling, underflow, numeric size, key/signature count bounds, NULLDUMMY, hash mismatch, empty witness, false script result and dirty final stack.
- `stage8_test.go` adds a regression test for a single witness item beginning with 0x50: it remains a key-path item and is not stripped as an annex. Existing two-or-more-item annex cases remain covered.
- Hashcover PQ script assets: **75/75 match**; **47 success witnesses accepted** and **28 failure witnesses rejected with their expected reasons**; zero waiting entries, zero unexpected mismatches and zero reason differences. Entry 73 now returns `SIG.P2WSH_BAD_OPCODE`; entry 74 succeeds because the SHRINCS opcode is in an unexecuted branch.
- `go vet ./...`: pass.
- `go test -count=1 ./...`: pass.
- `go run . .`: exit 0; **962 PASS, 0 FAIL**, with **170/170** scenario attempts, **79/79** direct spends, **5/5** chain skeleton self-checks, **166/166** pre-fork checks, **7/7** must-reproduce checks and **8/8** walkthroughs.
- Core Taproot corpus: **1,119/1,119** success witnesses accepted and **359/359** final failure witnesses rejected. The test was executed in 14 contiguous bounded ranges because a single full-range invocation exceeded the execution window. `CORE_FINAL_RUN.txt` records every range; together they cover indices 0–1,118 exactly once, with no gaps or overlaps.
- Pair vectors (`testdata/es8_vectors_pair_draft.json`): **37/37 attempts pass**, with expected validity, fee and reason; full per-attempt output is in `PAIR_FINAL_RUN.txt`.

## Final source/coverage inventory

`ES8_COVERAGE_MATRIX.md` maps all 19 numbered ES8 sections and all 121 §17 reason IDs to implementation files and the supplied test/vector exercise. It explicitly marks **44 reason IDs** for which no supplied test or vector asserts that exact identifier. The absence of a direct exercise is recorded rather than inferred as coverage.

## Complete inventory of unclear or underspecified ES8 passages found across steps

1. **§1 — “last parsed instruction” for CHECKSHRINCS.** The text distinguishes parsed from executed instructions but does not further define whether a later instruction in a skipped branch disqualifies the opcode. The implementation follows “parsed” literally; this is a conscious reading.
2. **§1 — multiple SHRINCS checks and the predicate record.** The draft did not spell out a multi-check state machine. The user confirmed the intended rule: the record is set once, never cleared, and retained only if the leaf succeeds. The implementation now follows that clarified interpretation; this item is resolved, not outstanding.
3. **§1 — a spend that does not qualify.** The text says a spend that fails the predicate stays valid and is an EC input, but supplies no separate rejection reason. The implementation changes only E0/EC classification; it does not fail the spend for not qualifying.
4. **§1 — non-c0 leaf versions.** The draft says other leaf versions succeed unconditionally, but does not restate whether they can qualify as authorizing SHRINCS leaves. The implementation treats only c0 leaves as eligible; other versions do not qualify.
5. **§7 and §8 — key-path witness shape and annex.** The U rule names key path versus script path but does not repeat the BIP341 witness-shape algorithm. The implementation uses BIP341: an annex is recognized only with at least two witness elements and a final item beginning 0x50; after removing it, a one-item witness is key path and a multi-item witness is script path.
6. **§1 and §8.5 — carrier witness cardinality.** §1 permits a carrier witness of `<sig>` or `<sig> <bundle>`, while §8.5 requires a committed transaction's carriers to have only the signature item. These are distinct contexts; the general carrier verifier permits one or two items, and the committed-challenge path enforces one.
7. **§18 — “the fifteen disabled opcodes.”** The passage does not enumerate them. The implementation uses the standard Bitcoin Script disabled-opcode set and tests all fifteen, plus OP_VERIF and OP_VERNOTIF.
8. **§18 — CHECKMULTISIG numeric encoding.** The text gives the four-byte maximum and count ranges but does not restate ScriptNum encoding or signedness. The implementation uses Bitcoin Script's signed-magnitude little-endian ScriptNum semantics; negative or out-of-range values fail the corresponding count reason.
9. **§18 — CHECKSIG/CHECKMULTISIG stack argument order.** The subset names the opcodes without restating their stack layout. The implementation uses Bitcoin Script stack order and CHECKMULTISIG matching order.
10. **§18 — reason priority for simultaneous P2WSH faults.** The section defines several static and execution-time limits but not a precedence between simultaneous violations. §17 expressly says check order is not normative except for single-violation vectors. The implementation has a deterministic local order: initial witness-item size, script size, static disabled/push/opcount parsing, then execution-time checks.
11. **§18 — push-size versus push-truncation priority.** The table defines separate reasons for a push over 520 bytes and a push running past script end but does not specify which wins if both are true. The implementation checks the 520-byte size before checking whether the payload bytes are present; this is only relevant to multi-violation scripts, for which §17 makes reason order non-normative.
12. **§18 — dynamic CHECKMULTISIG opcode budget priority.** The text says executed key counts contribute to the 201-opcode budget but does not specify ordering when the key-count operand is malformed or the stack is underflowed. The implementation first decodes/validates the count, then adds a valid key count to the opcode budget, then checks stack availability.
13. **§18 — initial stack count.** This is not considered unclear: the text expressly says the stack limit is checked after each opcode and that segwit v0 has no initial-stack count check. The implementation follows that sentence.

The 44 unexercised §17 reason IDs are listed individually in `ES8_COVERAGE_MATRIX.md`. No claim is made that the supplied corpus exercises every reason merely because an implementation branch exists.

## Independence and dependencies

No third-party Go dependency was added. The Go code uses the standard library only. The final Step-7 P2WSH and annex changes were based on ES8.md revision 8.6; the supplied vectors were used to validate outcomes. The historical SHRINCS cryptographic implementation remains based on the separately pinned SHRINCS 0.2.0 specification as documented in steps 3b and 3c.


## Revision 8.6.1 canary-offset update (31 December 2026)

Scope and sources for this step: `es8_go_canary_d1_brief.md`, `ES8.md` revision 8.6, `VECTORS.md`, and the supplied `es8_vectors.json` (MD5 `606ddc2f84b0c9a93972bd789035aa07`). No other ES8 implementation was consulted.

Changes:
- `ChainState.init` now rejects a canary-derived configuration (`T == null`) when `d < 1`, returning a configuration error before chain replay. A fixed-height `T` leaves `d` unused and accepts `d = 0`.
- Added `revision86_test.go` covering rejection of dynamic `d = 0`, acceptance of dynamic `d = 1`, and ignored fixed-height `d = 0`.
- Updated chain replay expectations for the reorg scenario to the new trigger height 106.
- Replaced the checked-in vector corpus with the supplied 59-scenario, 172-attempt file. The scenario and attempt counts in the chain skeleton check are now 59 and 172.

Validation:
- `go test -count=1 ./...`: PASS.
- `go vet ./...`: PASS.
- `go run . .`: 968 PASS / 0 FAIL; 59 chain scenarios replayed; 172/172 scenario attempts passed. The new canary-block ordinary spend is invalid with `EV.MISSING_BUNDLE`; the E5 bundled spend is valid with fee 500.
- Hashcover SHRINCS corpus: 75/75 reason-matched/pass.
- Stage B pair vectors: 37/37 PASS.
- Core Taproot: the prior complete recorded run remains 1,119/1,119 success witnesses accepted and 359/359 final failure witnesses rejected (`CORE_FINAL_RUN.txt`). A fresh rerun was attempted; ranges [0:750] passed, but the [750:800] invocation did not complete in the available execution window. Its partial output is preserved at `runs/D1_CORE_RERUN_PARTIAL.txt`; the previous full result is retained as historical evidence, not represented as a completed fresh rerun.

Unclear passages for this step:
- None found in the new §7 canary-offset wording, the §15 canary-event rationale, or the `VECTORS.md` note. I read “d is a positive integer” as requiring `d >= 1` only when `T` is null, and “d is unused and ignored” as meaning no validation or trigger arithmetic is performed on `d` when `T` is fixed. This is the reading stated explicitly by the brief and vectors note.
