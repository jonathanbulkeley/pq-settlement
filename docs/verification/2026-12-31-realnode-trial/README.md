# Verification record, 31 December 2026: trial real-node run with the revision 8.6 steps

A trial run of `realnode_check.py` with the steps added for revision 8.6 (1b, 1c and 8 to 11).
It is a trial, not the real-node check of ES8 §13: the node was built from source in the
working environment, not taken from the official release tarball checked against its
`SHA256SUMS`, because that environment cannot reach the release site. The official run on a
clean machine is still to be done; `realnode_results.json` at the top of the repository stays
the revision 8.5.2 run of 17 December 2026.

| Item | Value |
| --- | --- |
| Node | Bitcoin Core v32.1 (`/Satoshi:32.1.0/`), built from `bitcoin/bitcoin` tag `v32.1`, commit `f0de87f`, `bitcoind` only, no wallet, Release build |
| Binary SHA-256 | `25e72a220831c32ecc56c85f4823fd839c579e0b532077df81bf6b121d905c96` |
| Repository | `main` at `d263843`, with the 8.6 steps added to `realnode_check.py` |
| Command | `python3 realnode_check.py /path/to/bitcoind`, run in a scratch directory |
| Log | `realnode_run.txt` |
| Results | `realnode_results.json` |

Funding ends at block 121, so the trigger T is 127. Step 1b (an invalid SHRINCS signature) was
mined at 123 and step 1c's anchor at 124, both before T; the 8.6 steps 8 to 11 were mined at 143 to
146. Every earlier step gave the same verdict as the revision 8.5.2 run.

| Step (revision 8.6) | New rules | Unmodified Core |
| --- | --- | --- |
| 1b. Invalid SHRINCS signature in a P2TR leaf, before T | rejected: `SIG.TAPSCRIPT_SHRINCS` | accepted |
| 8. Qualifying SHRINCS script-path spend after T, no evidence | accepted (E0) | accepted |
| 9. Non-qualifying script-path spend after T, no evidence | rejected: `EV.MISSING_BUNDLE` | accepted |
| 10. Non-qualifying script-path spend after T, with an E5 bundle | accepted (escrowed) | accepted |
| 11. Pre-trigger rescue with a script-path U, after T | rejected: `EV.U_SCRIPT_PATH` | accepted |

An unmodified node reads the SHRINCS opcodes as `OP_SUCCESS`, so it accepts every such leaf. The
run shows, for these cases, that the revision 8.6 rules accept a qualifying leaf without evidence,
escrow a non-qualifying one, and refuse only transactions that the unmodified node accepts, so
they only tighten.

Later the same day the official run was done against the v32.1.0 release tarball on a Google Cloud VM, and its results file is byte-identical to this one; it is now `realnode_results.json` at the top of the repository (`docs/verification/2026-12-31-realnode/`).
