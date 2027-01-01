# ES8 revision 8.6 — hand-back

## Result

Installed the supplied `es8_vectors.json` (MD5 `aaf9a9e89c40bd7282fb2c8a900a04f4`; SHA-256 `a9d3436dbd19b6c86694f0ecd94be8240747f8433ded31fa5d4ede8f1cac6965`) before the initial check.

- Before changes: `go vet ./...` passed; `go test -count=1 ./...` passed; `go run . .` exited 0 but reported 6 failures (three distinct failing attempts, with the direct-spend checks duplicating two of those reason mismatches).
- After changes: all three commands passed; `go run . .` reports **1194 PASS, 0 FAIL**, and **252/252 scenario attempts PASS**.
- No ES8.md / VECTORS.md discrepancy was found in the exercised vectors. No vector or specification text was changed.

## Changes and normative basis

1. **Preserved full-width `W` and `k` values.** Changed validation parameters and their comparisons from `uint32` to `uint64`, including the call sites. The `reason_alloc_reescrow_height_range` vector uses `W = 2^32`; the old conversion truncated it to zero, causing the challenge to be rejected as `ESCROW.LATE_CHALLENGE` instead of reaching the re-escrow height-range rule.

   ES8.md §7, “Height range”: “If that derived s exceeds 2³² − 1, no 0x13 descriptor can record it, so an E3 challenge of that escrow is invalid (`ALLOC.REESCROW_HEIGHT_RANGE`); E1 and E2 challenges and settlement remain valid under the ordinary height rules, using the full derived s.”

   VECTORS.md, “Scenario format”: “`W` and `k` are plain non-negative integers and are not limited to 32 bits: scenario `reason_alloc_reescrow_height_range` uses W = 2³², so an implementation must not store them in a 32-bit type.”

2. **Normalized the P2WSH bad-opcode reason.** Removed the opcode-specific suffix from the returned reason so it is exactly the §17 reason ID.

   ES8.md §17: “`SIG.P2WSH_BAD_OPCODE` | P2WSH: an executed opcode 0xba or above, the SHRINCS opcodes included (8.6)”.

3. **Distinguished Taproot `SIGHASH_SINGLE` without a matching output from an invalid hash type.** The key-path verifier now maps the BIP341 message-construction error `SIGHASH_SINGLE without output` to `SIG.TAPROOT_SINGLE`; genuinely invalid hash types remain `SIG.TAPROOT_HASHTYPE`.

   ES8.md §17: “`SIG.TAPROOT_HASHTYPE` | Invalid Taproot hash type” and “`SIG.TAPROOT_SINGLE` | SIGHASH_SINGLE without a matching output”.

4. **Removed stale fixed scenario-count expectations from the chain replay self-check.** It now derives the expected attempt count from the supplied scenarios rather than expecting the original 59 scenarios / 172 attempts. This makes the check cover the added reason-coverage scenarios instead of falsely failing the harness count.

   VECTORS.md, “Reason coverage”: “The 59 scenarios you already reproduce are unchanged, byte for byte. 80 scenarios have been added, all with names beginning `reason_`.” The “Scenario format” section defines the attempt records the replay count is derived from.

## Files

`BEFORE_FULL_CHECK.txt` and `AFTER_FULL_CHECK.txt` contain the complete output of all three requested commands. The six individual command outputs are also retained.
