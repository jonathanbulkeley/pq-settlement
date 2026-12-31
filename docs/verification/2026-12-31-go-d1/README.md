# Go implementation after the canary offset change (31 December 2026)

This records the check of the independent Go implementation's update for the rule that a canary-derived trigger needs d ≥ 1 (`ES8.md` §7, §15; commit `6566e15`).

## What was handed back

The update was made in a new session of the implementing model, given only a short brief, `ES8.md`, `VECTORS.md`, the new `es8_vectors.json` (md5 `606ddc2f84b0c9a93972bd789035aa07`) and its own `independent_go/` folder. It was not given the prototype. The returned zip has SHA-256 `902eedaa013129a9fd37ffc2e76bc0f2761ea3f25d390a0d73c6173298fe688e`, and `independent_go/` in this repository is that folder byte for byte. Its own run records are in `independent_go/runs/D1_*`, and its account of the step is the last section of `independent_go/PROVENANCE.md`. It reported no unclear passages.

The code change is one check in `ChainState.init` that rejects d < 1 when T is null, updated scenario and attempt counts, one expected trigger height moved from 105 to 106, and a new `revision86_test.go`.

## What was rerun here

All runs used a copy of the handed-back folder, with Go 1.24.7 on Linux.

| Run | Result | Record |
|---|---|---|
| `go vet ./...` | no diagnostics | |
| `go test -count=1 ./...` | pass | |
| `go run . .` | 968 checks, none failing; 59 scenarios; 172/172 attempts with matching outcomes, fees and single-violation reasons. Identical, line for line, to the implementer's own run | `go_run_main.txt` |
| Bitcoin Core `script_assets_test.json`, Taproot entries, in five ranges | 1,119/1,119 successes accepted, 359/359 final failures rejected | `core_taproot_full_rerun.txt` |
| `diff_round.sh` (round 6), with the handed-back folder in place of `independent_go/` in a scratch copy of the repository at `6566e15` | 7 seeds, 13,932 rows each, 97,524 in all, 1,481 valid; no verdict or fee disagreement | `diff_round6.txt` |

The implementer's own fresh Core rerun stopped at the range [750:800] in its session, and it recorded that run as partial rather than complete. The full rerun above completed every range.

In round 6, as in round 4, about 100 rows per seed differ in reason only, all on mutants that break more than one rule, and on two rows the Go implementation reports "anchor path too long" rather than a reason ID (`DIFFERENTIAL.md`).
