# Verification record, 30 December 2026

Run logs behind the verification statements in docs/MINIMAL\_CORE.md (draft 3.3, section 6). The inputs were the repository's main branch with the eleven scenarios added that day, so ES8.md revision 8.5.2 with no rule changed.

## Inputs

| File | md5 |
| --- | --- |
| `es8_vectors.json` (43 scenarios, 105 attempts) | `1db79458724a1ca11e62a996bd886ce5` |
| `vectors_bip341_wallet_test_vectors.json` | `d6046883f3a8f11135d5eb7e540526f5` |
| `vectors_core_sighash.json` | `a39386736500d51b2f0680963d751589` |

The 32 scenarios of the revision 8.5.2 file (md5 `1a55e6fea145c6256e91f64a3c57c351`) and every other section are byte-identical in the new file. Running `python3 es8_vectors.py` twice gives the same md5.

## Logs

| Log | Command | Result |
| --- | --- | --- |
| `pytest_run.txt` | `python3 -m pytest -v -p no:cacheprovider` from the repository root, Python 3.13.18, pytest 9.1.1 | 335 passed, exit status 0 |
| `replay_vectors_run.txt` | `python3 replay_vectors.py` | 43 scenarios, 105 attempts, 0 mismatches, exit status 0 |
| `mutate_es8_run.txt` | `python3 mutate_es8.py` | 68 of 68 mutants killed, exit status 0 |
| `go_run_fc36759.txt` | `go run . <dir>` in `independent_go/` at commit `fc36759` (branch `draft/per-pair-e1`), Go 1.24.7, where `<dir>` holds the three input files above | 105 of 105 attempts match; 103 of 103 pre-fork verdicts match; 789 checks pass and 1 fails |
| `go_run_fc36759_counts_corrected_copy.txt` | The same, in a copy of that commit with two numbers changed in `chain.go`: `len(all) == 32` to `43` (line 358) and `totalAttempts == 83` to `105` (line 369) | 790 checks pass, none fail |

The run without changes is the result. The corrected copy shows that the one failing check, the fifth chain-replay smoke check, fails only on its fixed count of the earlier vector file. That copy was not committed, and the Go implementation is unchanged.

## What each kind of evidence shows

- The Python tests show the prototype's behaviour.
- The shared vectors are reproducible cases that any implementation can replay.
- The Go replay shows agreement between two implementations on those cases.
- None of these is human review. The Go implementation was written by a separate AI model from the specification and vectors, and no person has reviewed it (`independent_go/PROVENANCE.md` at `fc36759`).
