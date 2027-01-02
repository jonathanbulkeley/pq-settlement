# Model and ES8 prototype: files and expected results (revision 8.8, draft)

The normative texts are `ES8.md` (byte level) and `SPEC_ES.md` (settlement rules). Everything else is
an implementation of them; where the code and the texts disagree, that is a bug to report.

## Run

    pip install pytest              # coincurve is optional
    python3 -m pytest -q test_model_es.py test_es8.py test_es88.py
    python3 mutate_es.py            # model rule mutations
    python3 mutate_es8.py           # prototype rule mutations
    python3 es8_vectors.py          # regenerates es8_vectors.json
    python3 replay_vectors.py       # replays every scenario from the JSON alone
    python3 carrier_vectors.py      # regenerates vectors/es8_88_carrier.json (8.8)
    md5sum es8_vectors.json
    python3 diff_fuzz.py 1 30 /tmp/mutants.json   # differential corpus for another implementation (in-house)

No network access is needed. `secp.py` uses coincurve when installed and otherwise a pure-Python
secp256k1 (slow, not constant-time, test use only). `ES8_PURE=1` forces the fallback.
`python3 -c "import secp; secp.check_fallback()"` compares the two when coincurve is present.

Expected results for revision 8.8 (draft, 2 January 2027), with either backend:

| Check | Result |
|---|---|
| `test_model_es.py` | 102 passed |
| `test_es8.py` | 298 passed |
| `test_es88.py` | 53 passed |
| `mutate_es.py` | 33/33 killed |
| `mutate_es8.py` | 123/123 killed |
| `replay_vectors.py` | 155 scenarios, 319 attempts, 0 mismatches |
| `es8_vectors.json` md5 | a55cfc62260de9b1e689c987b40cbfa3 (revision 8.8: every scenario changes, because the carrier coins every chain is funded with are now P2MR; three 0xc2 reason scenarios replace `reason_sig_tapscript_checkshrincsverify`; twelve `8.8` scenarios are added for the carrier and the deployment gate; the 8.7 file was md5 4288d24d70e6a89f8588a6d51b86a83b, revision 8.7: the 139 scenarios of md5 aaf9a9e89c40bd7282fb2c8a900a04f4 unchanged and two bundle-size scenarios added; that file, 1 January 2027: 80 reason-coverage scenarios added to the 59 of md5 606ddc2f84b0c9a93972bd789035aa07, which are unchanged; that file, revision 8.6 draft: of the 43 scenarios of md5 1db79458724a1ca11e62a996bd886ce5, 42 unchanged and one with d moved from 0 to 1; 15 Taproot script-path scenarios and one canary-block scenario added) |

Revision 8.4.5 (tag `v8.4.5`) gave 82, 105, 27/27, 51/51 and md5 b1d5ba385b671f9f9f9bff1ebab3081e.
The abstract model represents a committed transaction as spending U alone; multi-input committed
transactions are tested only in `test_es8.py`.

`realnode_check.py <path to bitcoind>` runs an unmodified Bitcoin Core node on regtest; results
from v32.1 are in `realnode_results.json`, from revision 8.6 (31 December 2026, against the official
v32.1.0 tarball). Revision 8.8 was checked on 2 January 2027 against v32.1 built from the `v32.1`
source tag, with the same verdicts; that run's output is not recorded in `realnode_results.json`.

## Files

| File | What it is |
|---|---|
| `ES8.md` | Byte-level specification, normative |
| `SPEC_ES.md` | Settlement rules ES0–ES8, normative where ES8 does not speak |
| `model_es.py`, `test_model_es.py`, `mutate_es.py` | Abstract model |
| `es8.py`, `test_es8.py`, `mutate_es8.py` | Serialized-transaction prototype |
| `test_es88.py`, `carrier_vectors.py` | Tests of the revision 8.8 carrier, predicate and activation, and the generator of `vectors/es8_88_carrier.json` |
| `REVIEWER.md` | Start here: what to read, how to check, what is and is not shown |
| `DIFFERENTIAL.md`, `independent_go/` | Second implementation (Go, from the specification alone, revision 8.7; not yet updated for 8.8) and the differential tests against it |
| `diff_round.sh`, `diff_p2wsh.sh`, `diff_p2wsh.py`, `diff_p2wsh_harness.go.txt` | Differential rounds against the Go implementation (`diff_round.sh` was round 4 and, on the current vectors, is round 6; the P2WSH files are round 5), each run in a scratch copy (`DIFFERENTIAL.md`) |
| `diff_fuzz.py` | Differential corpus: mutated attempts judged by `es8.py`, for comparing another implementation (not part of the implementer kit) |
| `secp.py` | secp256k1 backend selection and pure-Python fallback |
| `es8_vectors.py`, `es8_vectors.json`, `replay_vectors.py`, `VECTORS.md` | Replayable vectors, their format and pass criteria; `must_reproduce` is mandatory for a second implementation |
| `realnode_check.py`, `realnode_results.json` | Unmodified-node check |
| `carrier_cost.py` | Carrier cost after the trigger: transaction sizes with SHRINCS carrier signatures (strawman open question 12) |
| `vectors/` | External vectors: BIP341 wallet vectors, Bitcoin Core `sighash.json`, the Taproot entries of Core's `script_assets_test.json`, Hashstone's 200 leaf version 0xc2 vectors, and the revision 8.8 carrier vectors (`VECTORS.md`); the `OP_CHECKSHRINCS` reference vectors of 8.6 and 8.7 are kept but no longer run |
| `vendor/` | The pinned BIP363 SHRINCS reference and Hashstone's P-521 reference, used for real signatures, with their provenance; the SHRINCS 0.2.0 reference of 8.6 and 8.7 is kept but no longer used |
| `docs/`, `model/` | Design notes, the threat model, verification records, and the scenario model with its studies |
