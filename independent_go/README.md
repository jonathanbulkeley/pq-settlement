# ES8 revision 8.4 — independent Go implementation (stages 1–4)

**Updated version (17 December 2026).** The implementation updated from the revision 8.5.2 text (and the per-pair draft, §19) is on the branch `draft/per-pair-e1`, in `independent_go/` at commit `fc36759`. This folder keeps the revision 8.4 version until §19 is merged into the main text.

**Revision note (9 December 2026).** This implementation follows revision 8.4. Revision 8.5 changes one rule it does not implement: an E3 challenge pays into a re-escrow (class 0x13) with the original settlement height instead of paying its destination directly. Until it is updated from the 8.5 text, it rejects valid 8.5 challenges and will not match the 8.5 vectors in `../es8_vectors.json`; it matches the revision 8.4 vectors in its own folder. **Revision 8.5.1 (16 December 2026)** adds a second rule it does not implement: an escrow's destination D\_s may not have escrow form (`DESC.DEST_ESCROW_FORM`). The four attempts in the 8.5.1 vector scenario are therefore outside its scope. **Revision 8.5.2 (17 December 2026)** adds two more: a committed transaction's carriers must verify against their declared prevouts (`CHAL.CARRIER_SIGNATURE`), and U in E1 or E3 evidence must be signed SIGHASH\_ALL (`EV.U_SIGHASH`); the five attempts of the two 8.5.2 scenarios are also outside its scope. All of these rules are for the next independent round, which should work from `ES8.md` and `VECTORS.md` at 8.5.2 alone.

This package updates the independently developed Go implementation from the normative ES8 revision 8.4 text. The implementation changes were made from `ES8.md` before running the revision 8.4 scenario vectors. The uploaded `es8_vectors.json` has MD5 `b1d5ba385b671f9f9f9bff1ebab3081e`.

## Run

```sh
go test ./...
go run . .
```

`go test ./...` runs the Go unit tests, including RIPEMD-160/HASH160 known-answer tests and revision 8.4 regression tests. `go run . .` prints the static/regression results, the full 59-row transaction-attempt table across 26 scenarios, all seven `must_reproduce` results, both walkthrough audits, all recorded pre-fork verdict comparisons, and final totals.

## Completed

- **Stages 1–3:** BIP143 and independently constructed BIP341 key-path messages; ECDSA strict DER/low-S and BIP340 verification; carrier signatures; committed-form bundle removal; descriptor encoding; inner/outer anchor proofs.
- **§6 evidence grammar:** bundle version 2 and escrow evidence version 1 parsing; E5/E1/E3 bundle payloads; challenge and settlement payloads; canonical CompactSize, exact payload termination, ordered entries, reserved/unknown kind rejection, reason IDs, lowest-carrier bundle placement, and exact elliptic-curve input coverage.
- **Chain state:** funding UTXO initialization; simplified block merkle roots over commitment txids then transaction txids; block application for stipulated-valid blocks; fixed and canary-derived triggers; reorg by rebuilding from funding and surviving blocks; non-applying attempts checked at tip+1 with txid and prevout resolution. A canary-height-plus-d overflow above `2^32-1` now means no trigger (§7).
- **§7 direct spends:** carrier signature verification; P2PKH, P2WPKH, P2WSH (the §18 opcode subset), and Taproot key-path input checks; E1/E3/E5 class, anchor, depth and bound rules; descriptor rebuilding; escrow-output naming; change-list checks; E3/E5 no-fee preservation.
- **§4 global escrow-output rule (8.4):** every `OP_3 PUSH32` output in every transaction kind must be named by a matching E3/E5 bundle entry. This rejects unnamed escrow-form outputs in pre-trigger spends, challenges, settlements, carrier-only transactions, and transactions without elliptic-curve inputs.
- **§8 escrow spends:** settlement timing; challenge timing; committed transaction U uniqueness and carrier-only other inputs; U signature verification against descriptor and supplied carrier prevouts; change-list and leaf reconstruction; anchor verification; E1/E3 classification and priority.
- **§9 output allocation:** exact lowest-index matching of each evidence-fixed output, one use per output, E3 escrow-output substitution, per-escrow output caps, unmatched-output funding from non-escrowed inputs, and computed `fee = inputs - outputs`.
- **§17 embedded transaction errors (8.4):** malformed commitment transactions in anchor proofs and challenge evidence return `ENC.TRUNCATED`, `ENC.TRAILING`, or `ENC.NONCANONICAL` as applicable.
- **Replay:** all 59 attempts across 26 scenarios; all seven `must_reproduce` entries; both walkthroughs; all 57 recorded `pre_fork_rules` verdicts.

## Printed results

`run_stage1_4.txt` is the complete output from the actual `go run . .` execution.

- **681/681 executable checks PASS, 0 FAIL.** This includes the retained prior revision 8.3 checks plus the revision 8.4 scenario, height, unnamed-output and malformed-embedded-transaction checks.
- **59/59 scenario attempts** match expected validity, exact fee for valid attempts, and exact reason for every `single_violation` rejection.
- **7/7 must_reproduce** attacks match.
- **3/3 walkthrough checks** pass: Bob's E3 direct spend, Alice's E3 challenge, and the E1 rescue challenge.
- **57/57 pre-fork verdict fields** match the vector values under the §18 script-subset model.
- Static families include all **500/500 Core legacy sighash** vectors, seven BIP341 wallet message/signature vectors, and one BIP143 P2WPKH signature vector.
- All 45 attempt rows from the prior revision 8.3 package are retained byte-for-byte in the new attempt table; the 14 additional attempts are the revision 8.4 additions.

## Scope and qualifications

- The pre-fork verdict comparison is an independent implementation of the §18 input subset, **not an invocation of Bitcoin Core**. A real-node consensus check remains separate.
- E2/PACT remains intentionally reserved by §6 and is rejected as `EV.KIND`.
- Taproot script path, segwit-v0 sighash modes other than SIGHASH_ALL, relay policy/package relay, and a production-grade Bitcoin Script interpreter remain outside the specified prototype subset (§15/§18).
- The secp256k1 implementation uses Go `math/big`; it is suitable for vector verification here, not a claim of constant-time or production-hardened cryptography.

## Specification observations

No disagreement was observed between the revision 8.4 text and the supplied static vectors, scenario outcomes, fees, single-violation reasons, `must_reproduce` entries, walkthroughs, or recorded pre-fork verdicts. The intentional E2/PACT reservation and prototype scope limits remain as stated in §§15 and 18.
