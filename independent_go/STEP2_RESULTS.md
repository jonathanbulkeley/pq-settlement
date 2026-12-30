# ES8 revision 8.6 — Step 2 results (SHRINCS tapscript opcodes)

## Scope

Implemented only the three step-2 opcode definitions in `checkshrincs_draft/bip-checkshrincs.md`:

- `OP_CHECKSHRINCS` (`0xd2`)
- `OP_CHECKSHRINCSVERIFY` (`0xd3`)
- `OP_CHECKSHRINCSADD` (`0xd4`)

No SHRINCS 0.2.0 cryptographic verifier was implemented. `verifySHRINCSSignature(msg, signature, context, publicKey)` is the explicit step-3 integration boundary and currently returns `false` for every signature. Therefore, a correctly formed 48-byte-key SHRINCS signature reaches the stub and is rejected as `SIG.TAPSCRIPT_SHRINCS`. This is deliberate, not a completed cryptographic verification result.

## Opcode and consensus behavior implemented

- Stack order: `CHECKSHRINCS*` consumes public key from the top; `CHECKSHRINCSADD` then consumes the four-byte signed counter, then the signature.
- Empty public key fails. Empty signature is false, with no sigops charge. `CHECKSHRINCSVERIFY` fails on the false empty-signature result; `CHECKSHRINCSADD` pushes the unchanged counter.
- Non-empty signatures with non-empty unknown-length keys succeed without parsing or charging.
- A 48-byte key charges 75 for stateful indicator values and 750 for indicator `0xff`, before signature-length/hash-type validation.
- Indicator-derived sizes: stateful 548–4,619 bytes; stateless 5,777 bytes. An optional trailing hash-type byte is accepted only when nonzero and valid under BIP341.
- SHRINCS signature messages use the BIP342/BIP341 Taproot message construction with `key_version = 0x03`, the current leaf hash, annex and opcode-position `codesep_pos`; the verifier boundary receives context `bitcoin/tapscript`.
- Scripts containing any of the three opcodes, including in an unexecuted branch, use the 6,000-byte initial-stack and push limit. Scripts without them retain 520 bytes. The 1,000-element stack limit is unchanged.
- In activated mode, the three bytes are ordinary opcodes, not `OP_SUCCESSx`. In pre-fork mode they retain unconditional `OP_SUCCESS210`–`OP_SUCCESS212` behavior. Other undefined `OP_SUCCESSx` opcodes remain unconditional successes.
- P2WSH does not gain these opcodes: an executed `0xd2` remains an unsupported/bad P2WSH opcode; an occurrence in an unexecuted branch is skipped.

## Core Taproot corpus — pre-fork

The full 1,119-entry Core corpus was rerun in five deterministic ranges. Results:

| Range | Success witnesses | Final failure witnesses rejected |
|---|---:|---:|
| 0–499 | 500/500 | 149/149 |
| 500–799 | 300/300 | 96/96 |
| 800–899 | 100/100 | 33/33 |
| 900–999 | 100/100 | 41/41 |
| 1000–1118 | 119/119 | 40/40 |
| **Total** | **1,119/1,119** | **359/359** |

The corpus test explicitly selects pre-fork rules, so `0xd2`–`0xd4` are treated as BIP342 `OP_SUCCESSx` in this check.

## Hashcover SHRINCS corpus

`stage_86/vectors/hashcover_pq_script_assets.json.gz` contains 75 applicable P2TR/P2WSH entries. All 75 were run using each entry's `CHECKSHRINCS` flag.

- **56 pass** with step-2 behavior alone.
- **19 wait for step 3** because the expected result depends on actual SHRINCS signature verification.
- **0 mismatches** in the non-cryptographic opcode, parsing, budget, stack, element-limit, pre-fork or P2WSH behavior.

The 19 step-3-dependent entries are:

- Expected-valid signatures: indices 0, 1, 2, 7, 8, 9, 25, 27, 29, 31, 34 and 65.
- Signature-dependent failures: indices 10, 11, 12, 13, 32, 33 and 66.

These include stateful and stateless signatures, explicit hash types, signature reuse, hybrid CHECKSIG/SHRINCS scripts, CHECKSHRINCSVERIFY, CHECKSHRINCSADD and CODESEPARATOR. Their cryptographic result is intentionally deferred; no claim is made that the stub has verified or correctly rejected those signatures.

All remaining entries pass, including unknown key lengths, empty signatures, malformed lengths/hash types, 75/750 budget boundaries, 520/6,000/6,001-byte boundaries, undefined OP_SUCCESS behavior, pre-fork OP_SUCCESS210 behavior, underflow, numeric-size checks and P2WSH executed/unexecuted-branch behavior.

## Go checks and scenario replay

```text
$ go vet ./...
(exit 0; no output)

$ go test ./...
ok  es8independent  2.705s

$ go run . .
(exit 0)
pre_fork_rules: 166/166
stage7_direct_spends: 50/90
stage8_9_scenario_replay: 143/170
STATIC TOTAL: 905 PASS, 68 FAIL; scenario attempts: 170 (143 PASS, 27 FAIL)
```

The reduced direct-spend/scenario pass counts are expected while the step-3 verifier stub rejects actual SHRINCS signatures. Some E0/predicate and script-path-U scenario outcomes also depend on later steps and were not changed here. The full output is `STEP2_GO_RUN_FULL.txt`.

## Additional implementation fixes exposed by the requested vectors

Two pre-existing interpreter gaps blocked otherwise applicable hashcover vectors and were corrected narrowly:

1. `OP_TUCK` had an invalid slice when exactly two elements were on the stack. It now implements `x1 x2 -> x2 x1 x2` safely, including large elements.
2. The P2WSH evaluator did not implement the `IF`/`NOTIF`/`ELSE`/`ENDIF` handling already listed in ES8 §18. Minimal conditional execution and skipped-branch push parsing were added so the two P2WSH corpus entries behave correctly. This does not enable SHRINCS in P2WSH.

## Draft / ES8 review notes

- No unresolved ambiguity was found in the indicator-length formula: for non-`0xff` indicators, `D = 255 - b` ranges from 1 through 255, giving 548 through 4,619 bytes; `0xff` selects 5,777 bytes.
- The draft's ordering is implemented literally: charge first for non-empty signatures with 48-byte keys, then enforce key/empty-signature rules, parse length/hash type, construct the message and invoke verification.
- The phrase “same rules as BIP342's CHECKSIGADD” could be read as making a bad non-empty SHRINCS signature push the unchanged counter. The explicit shared step 7 says a false verifier result MUST fail; the vector set's invalid-signature CHECKSHRINCSADD case supports that reading. The implementation therefore fails on verifier false and uses the unchanged counter only for an empty signature.
- The draft defines the verifier call and context but not a language-specific ABI. The Go boundary is deliberately isolated with `(msg, signature, context, publicKey)` arguments for step 3 to replace.
- Hashcover entries 62 and 63 omit `CHECKSHRINCS` in their flags; they are tested under pre-fork `OP_SUCCESS210` behavior. Entries 73 and 74 are P2WSH, so the opcode remains invalid there when executed and is skipped in an unexecuted branch.
- ES8 §18 lists P2WSH conditionals, but the prior evaluator did not implement them. This was an implementation gap, not a draft ambiguity, and was fixed for the supplied P2WSH corpus.

## Step-3 boundary

The next step should replace only `verifySHRINCSSignature` with the pinned SHRINCS 0.2.0 verifier, preserving the opcode stack rules, sighash construction, context string, signature parsing, budgets and element limits established here.
