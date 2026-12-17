# Provenance — ES8 Stage B step 3

Implemented by OpenAI ChatGPT, model GPT-6, as an independent Go implementation.

Inputs used:
- The accepted Stage A Go archive at revision 8.5.2, preserved unchanged as a separate archive.
- The accepted Stage B step 1 and step 2 source trees and reports.
- `stage_B_per_pair_v2_5/ES8.md`, especially §19's kind-0x12 payload, validation steps 1–8, pair signature-hash preimage, position ceiling, timing, funding, rejection reasons and v2.5 block budget, plus the amendments to §§11, 17 and 18.
- Stage A `es8_vectors.json`, Stage B `es8_vectors_pair_draft.json`, and `BRIEF.md`.

This update completes Stage B step 3: escrow evidence kind 0x12, per-pair challenge verification, signature-hash reconstruction from pair fields, position and timing rules, output-i-only funding, low-S evidence enforcement, and the per-block blank-output budget. It also corrects the whole-transaction E1/E3 SIGHASH_ALL gate to cover supported legacy and segwit-v0 input types as well as Taproot. A follow-up review removed P2WSH witness-item scanning and delegates P2WSH hash-type enforcement to the interpreter’s CHECKSIG/CHECKMULTISIG paths, with a preimage regression test.

No Python prototype was requested, accessed, searched for, reconstructed or viewed. No network access or external source was used. The implementation uses the Go standard library only.

## Repository packaging

This directory is the implementer's final Stage B step 3 archive (`es8_stage_B_step3_pair_challenge.zip`, SHA-256 `7f3ab41e82112a9e3f1fec3bf9f68e2990a1da24a0b24196c16760f8c71167ac`), replacing the revision 8.4 implementation that was here before. The archive's own copies of `ES8.md`, `es8_vectors.json` and `es8_vectors_pair_draft.json` were byte-identical to the repository's and are not duplicated. The implementer's run outputs and report are in `runs/`.

One line differs from the archive: `stage8_test.go` reads the pair vectors from `../es8_vectors_pair_draft.json`, where this repository keeps them, instead of the archive's `../stage_B_per_pair_v2_5/es8_vectors_pair_draft.json`. No other source changed.

Rerun from a clean extraction before committing, with Go 1.24 and no network access: `go vet` clean; `go test -count=1 ./...` 23/23 PASS; `go run . .` output byte-identical to `runs/STAGE_A_RUN.txt` (SHA-256 `7313d68d…`); the 35 pair-vector result lines byte-identical to `runs/PAIR_VECTOR_SUMMARY.txt`.

The implementation was written from the specification and vectors only, through stages A and B, and was never given the Python prototype. No person has reviewed this code. It uses `math/big` for secp256k1, is not constant-time, and is for verification only.

## Exposure after delivery

After delivering this archive, the implementer's chat was sent, by mistake, the v2.5.1 diff and git bundle (17 December 2026), which contain prototype code (`es8.py`, its tests and its mutation list). It was told to disregard them and made no change: the archive it re-checked afterwards has the same SHA-256 (`7f3ab41e…`), and no commit after `758ba6b` changes this directory. The independence claim above describes how this code was produced. It does not hold for that author's later work, so any further independent implementation starts in a new chat that has never seen the prototype.

`runs/` holds the implementer's own outputs, against the v2.5 pair vectors (35 attempts). The repository's rerun against the v2.5.1 vectors, with this code unchanged, is `runs/REPO_RERUN_v2_5_1.txt`.
