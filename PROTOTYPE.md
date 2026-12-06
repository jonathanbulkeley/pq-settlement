# Model and ES8 prototype: files and expected results (revision 8.4.4)

The normative texts are `ES8.md` (byte level) and `SPEC_ES.md` (settlement rules). Everything else is
an implementation of them; where the code and the texts disagree, that is a bug to report.

## Run

    pip install pytest              # coincurve is optional
    python3 -m pytest -q test_model_es.py test_es8.py
    python3 mutate_es.py            # model rule mutations
    python3 mutate_es8.py           # prototype rule mutations
    python3 es8_vectors.py          # regenerates es8_vectors.json
    python3 replay_vectors.py       # replays every scenario from the JSON alone
    md5sum es8_vectors.json
    python3 diff_fuzz.py 1 30 /tmp/mutants.json   # differential corpus for another implementation (in-house)

No network access is needed. `secp.py` uses coincurve when installed and otherwise a pure-Python
secp256k1 (slow, not constant-time, test use only). `ES8_PURE=1` forces the fallback.
`python3 -c "import secp; secp.check_fallback()"` compares the two when coincurve is present.

Expected results on 6 December 2026, with either backend:

| Check | Result |
|---|---|
| `test_model_es.py` | 82 passed |
| `test_es8.py` | 105 passed |
| `mutate_es.py` | 27/27 killed |
| `mutate_es8.py` | 51/51 killed |
| `es8_vectors.json` md5 | b1d5ba385b671f9f9f9bff1ebab3081e |

`realnode_check.py <path to bitcoind>` runs an unmodified Bitcoin Core node on regtest; results
from v32.1 are in `realnode_results.json`.

## Files

| File | What it is |
|---|---|
| `ES8.md` | Byte-level specification, normative |
| `SPEC_ES.md` | Settlement rules ES0–ES8, normative where ES8 does not speak |
| `model_es.py`, `test_model_es.py`, `mutate_es.py` | Abstract model |
| `es8.py`, `test_es8.py`, `mutate_es8.py` | Serialized-transaction prototype |
| `REVIEWER.md` | Start here: what to read, how to check, what is and is not shown |
| `DIFFERENTIAL.md`, `independent_go/` | Second implementation (Go, from the specification alone) and the differential test against it |
| `diff_fuzz.py` | Differential corpus: mutated attempts judged by `es8.py`, for comparing another implementation (not part of the implementer kit) |
| `secp.py` | secp256k1 backend selection and pure-Python fallback |
| `es8_vectors.py`, `es8_vectors.json`, `replay_vectors.py`, `VECTORS.md` | Replayable vectors, their format and pass criteria; `must_reproduce` is mandatory for a second implementation |
| `realnode_check.py`, `realnode_results.json` | Unmodified-node check |
| `vectors/` | External vectors: BIP341 wallet vectors, Bitcoin Core `sighash.json` |
