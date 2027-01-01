# Revision 8.7 (bundle size): run record, 1 January 2027

Revision 8.7 adds one rule, a 6,000-byte maximum bundle size (`ES8.md` §6, `EV.BUNDLE_SIZE`), and two vector scenarios. The 139 scenarios of revision 8.6 are byte-identical. The vectors are md5 `4288d24d70e6a89f8588a6d51b86a83b`, SHA-256 `a81d8b34313da7a787e70621d79b1b17f6d6b24b124078c38c3c04963e9a8948`.

## Prototype

| Check | Result |
|---|---|
| `pytest` (whole repository) | 456 passed |
| `replay_vectors.py` | 141 scenarios, 261 attempts, 0 mismatches |
| vector regeneration | byte-identical |
| `mutate_es.py`, `mutate_es8.py` | 33/33, 109/109 killed |

## The Go implementation

It was updated in a new session that had not seen the prototype, given a short brief, `ES8.md`, `VECTORS.md`, the vectors and its own code. The hand-back zip has SHA-256 `9b0a6426310635b9917941e2e1c239b68d68cd3367b77f764950415549651c61` and changes one file, `stage4.go`: a carrier's second witness item longer than 6,000 bytes is rejected with `EV.BUNDLE_SIZE` before the bundle is parsed. The implementer's note and full before and after runs are kept here (`implementer_*`). It applies the check to any carrier that presents a second item, where the prototype first requires the lowest-index carrier; a bundle on another carrier is invalid either way, so only the reason can differ, and only on attempts that break two rules.

The hand-back was rerun here before it replaced `independent_go/`, which is now byte-identical to it. Both implementer runs contain, verbatim, the `go run . .` output produced here from the same code.

| Check | Result |
|---|---|
| `go vet ./...`, `go test -count=1 ./...` | pass |
| `go run . .` | 1,220 checks, none failing; 261/261 attempts with matching outcomes, fees and single-violation reasons (`go_run_handback.txt`). Before the change, 259/261, failing exactly the 6,001-byte bundle and the oversized direct E1 spend |
| Core's `script_assets_test.json` | 1,119/1,119 successes and 359/359 final failures (`core_taproot_full_rerun.txt`) |
| `OP_CHECKSHRINCS` reference vectors, per-pair draft vectors | pass |
| Differential round 8 | 7 seeds, 147,987 rows, no verdict or fee disagreement (`diff_round8.txt`) |
| P2WSH differential | 2 seeds, 49,750 scripts, no verdict disagreement (`diff_p2wsh.txt`) |
