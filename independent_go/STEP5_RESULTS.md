# ES8 revision 8.6 — step 5 and step 6 results

## Scope

- Step 5: a Taproot U in E1/E3 evidence, whether direct or in a challenge, must be key-path spent; enforce `EV.U_SCRIPT_PATH` before the `EV.U_SIGHASH` gate.
- Step 6: confirm the carrier's BIP340 signature is exactly 64 bytes and add a regression test for wrong lengths.
- Source basis for these changes: `stage_86/ES8.md` only. Exact passages are quoted in `PROVENANCE.md`.

## Implementation

`stage7.go` adds `requireTaprootKeyPath`. It removes an optional annex and identifies script path by two or more remaining witness elements. It returns `EV.U_SCRIPT_PATH` for a Taproot script-path U. It is called before `requireSighashAll` for direct E1/E3 evidence and in `ValidateChallenge` for a committed U.

The carrier length rule was already implemented in `stage3.go`'s `VerifyCarrierInputs`: witness cardinality must be one or two and the first witness item must be exactly 64 bytes. Added `TestRevision86CarrierSignatureMustBeExactly64Bytes` to test 63-byte and 65-byte rejection.

Added `TestRevision86TaprootUEvidenceRequiresKeyPathBeforeSighash` for key-path acceptance, optional annex handling, script-path rejection, and precedence over the hash-type gate.

## Validation

- `go vet ./...`: pass.
- `go test -count=1 ./...`: pass.
- `go run . .`: exit 0. Scenario attempts: **170/170 pass** (step 4 was 168/170). The two formerly failing script-path-U evidence attempts now resolve to the expected `EV.U_SCRIPT_PATH`.
- Core Taproot: **1,119/1,119** success witnesses accepted and **359/359** final failure witnesses rejected. The run log covers every index 0–1118 exactly once in bounded ranges.
- Hashcover: **74** pass/expected-reason matches, **0** waiting, **0** unexpected reason mismatches, and **1** deferred reason difference at entry 73 (`SIG.P2WSH_BAD_OPCODE` expected, `PROTO.P2WSH_OPCODE` actual).

The overall `go run . .` static family total is 961 PASS / 1 FAIL. The remaining static failure is the existing `stage4_chain_skeleton` count of 4/5, unchanged from step 4 (which had 958 PASS / 4 FAIL and 168/170 scenario attempts). This step resolves both scenario failures without introducing a new static-family regression.

## Remaining unclear/deferred points

- No ambiguity was found in the required order: ES8 §7 explicitly says the Taproot key-path check is before hash type, and §8 lists `EV.U_SCRIPT_PATH` before `EV.U_SIGHASH`.
- The ES8 paragraph does not restate the Taproot annex parsing algorithm; this implementation follows the BIP341 annex convention already used by the Taproot verifier.
- The known Hashcover entry-73 P2WSH reason difference remains deferred to step 7.
