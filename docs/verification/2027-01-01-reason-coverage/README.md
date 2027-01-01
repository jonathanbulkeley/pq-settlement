# Reason coverage: run record, 1 January 2027

The vectors were extended with 80 `reason_*` scenarios (`VECTORS.md`, "Reason coverage"). The 59 earlier scenarios and every static vector are byte-identical to md5 `606ddc2f84b0c9a93972bd789035aa07`. The new file is md5 `aaf9a9e89c40bd7282fb2c8a900a04f4`, SHA-256 `a9d3436dbd19b6c86694f0ecd94be8240747f8433ded31fa5d4ede8f1cac6965`.

## Prototype

| Check | Result |
|---|---|
| `pytest` (whole repository) | 449 passed |
| `replay_vectors.py` | 139 scenarios, 252 attempts, 0 mismatches |
| vector regeneration | byte-identical |
| `mutate_es.py` | 33/33 killed |
| `mutate_es8.py` | 108/108 killed (one added: the pre-fork check's duplicate-input rule) |

## The independent Go implementation, unmodified

This run is not a verification of the Go implementation. Its code in `independent_go/` was not changed. It was copied to a scratch directory, given the new `es8_vectors.json`, and run with `go run . .`. The output is `go_run_scratch.txt`: 249 of 252 attempts pass, every outcome and fee agrees, and three reasons differ.

| Scenario | Expected | Go | Cause |
|---|---|---|---|
| `reason_alloc_reescrow_height_range` | `ALLOC.REESCROW_HEIGHT_RANGE` | `ESCROW.LATE_CHALLENGE` | `stage8.go` lines 581 and 693 convert W with `uint32(...)`, so W = 2³² becomes 0 and the settlement height becomes e |
| `reason_sig_p2wsh_bad_opcode` | `SIG.P2WSH_BAD_OPCODE` | `SIG.P2WSH_BAD_OPCODE 0xd2` | the opcode is appended to the reason ID |
| `reason_sig_taproot_single` | `SIG.TAPROOT_SINGLE` | `SIG.TAPROOT_HASHTYPE` | a key-path `SIGHASH_SINGLE` at an index with no output is reported as an invalid hash type |

The first run also failed the pre-fork verdict of `reason_tx_duplicate_input`. There the Go implementation was right: Bitcoin rejects a transaction that spends one outpoint twice, and the prototype's pre-fork check did not. The prototype and `ES8.md` §18 were corrected, and the later run shown here agrees on every pre-fork verdict.

## The updated Go implementation

The Go implementation was then updated in a new session that had not seen the prototype, given only a short brief, `ES8.md`, `VECTORS.md`, the new vectors and its own code. It received no diagnosis of the failures. Its hand-back zip has SHA-256 `1b44c3433dc4d40abeccb77941a61dce73556d8a7fd91d3f56e26f152a3f76a9`. It changed `chain.go`, `stage7.go` and `stage8.go` only. W and k are now 64-bit, the two reason IDs are named as in §17, and the replay self-check counts attempts from the file instead of expecting 172. Its change note cites the passage behind each change (`independent_go/CHANGE_NOTE.md`). Its run before any change is identical, line for line, to `go_run_scratch.txt`.

The hand-back was rerun here before it replaced `independent_go/`, which is now byte-identical to it.

| Check | Result |
|---|---|
| `go vet ./...`, `go test -count=1 ./...` | pass |
| `go run . .` | 1,194 checks, none failing; 252/252 attempts with matching outcomes, fees and single-violation reasons. Identical, line for line, to the implementer's `AFTER_GO_RUN.txt` (`go_run_handback.txt`) |
| Core's `script_assets_test.json` | 1,119/1,119 successes and 359/359 final failures (`core_taproot_full_rerun.txt`) |
| `OP_CHECKSHRINCS` reference vectors, per-pair draft vectors | pass |
| Differential round 7 | 7 seeds, 142,884 rows, no verdict or fee disagreement (`diff_round7.txt`) |
| P2WSH differential | 2 seeds, 49,750 scripts, no verdict disagreement (`diff_p2wsh.txt`) |

