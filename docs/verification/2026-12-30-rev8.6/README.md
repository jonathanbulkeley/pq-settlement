# Verification record, 30 December 2026, ES8 revision 8.6 (draft)

Run logs for the Taproot script path and the authorizing SHRINCS predicate (ES8 §1, §18; docs/MINIMAL\_CORE.md draft 3.15). The inputs were the main branch with this commit's changes: `es8_vectors.json` md5 `c603f53f96f169d82ea15b472652cedb`, in which the 43 scenarios of md5 `1db79458724a1ca11e62a996bd886ce5` are byte-identical and 15 are added.

| Log | Command | Result |
| --- | --- | --- |
| `pytest_run.txt` | `python3 -m pytest -v -p no:cacheprovider` from the repository root | 393 passed, exit status 0 |
| `replay_vectors_run.txt` | `python3 replay_vectors.py` | 58 scenarios, 170 attempts, 0 mismatches |
| `mutate_es8_run.txt` | `python3 mutate_es8.py` | 88 of 88 mutants killed |
| `go_run_fc36759_on_rev8_6_vectors.txt` | `go run . <dir>` with the unmodified Go implementation at `fc36759` | 136 of 170 attempts; every failure is in a Taproot script-path scenario, which that implementation does not cover |

The pytest run includes conformance against the seven script-path cases of the BIP341 wallet vectors and every Taproot entry of Bitcoin Core's `script_assets_test.json` (qa-assets `0742ab8`, vendored as `vectors/core_script_assets_taproot.json.gz`). Those cases test existing Bitcoin rules only; the SHRINCS opcode rules are tested against the pinned draft through a stand-in signature scheme, not against the Hashcover reference implementation. The Go run is a diagnostic in a throwaway copy; the Go code was not changed. The real-node check (ES8 §13) was not repeated.
