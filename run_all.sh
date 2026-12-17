#!/usr/bin/env bash
# Reproduce every number in RESULTS.md from this folder. Python 3.10+; pytest.
# secp.py is a pure-Python fallback, so no other package is needed (requirements.txt is optional).
# Any failing step stops the run with a non-zero exit (pipefail: a failure before "| tail -1" counts),
# and a regenerated vector file that differs from the shipped one is a failure.
set -euo pipefail
tmp=$(mktemp -d)                      # shipped copies of the vectors, removed on exit
trap 'rm -rf "$tmp"' EXIT
echo "== tests";                 python3 -m pytest -q -p no:cacheprovider | tail -1
echo "== vector replay";         python3 replay_vectors.py | tail -1
echo "== vector regeneration";   cp es8_vectors.json $tmp/es8_vectors.shipped.json
                                 python3 es8_vectors.py >/dev/null
                                 md5sum es8_vectors.json $tmp/es8_vectors.shipped.json
                                 cmp es8_vectors.json $tmp/es8_vectors.shipped.json
echo "== model mutations";       python3 mutate_es.py | tail -1
echo "== prototype mutations";   python3 mutate_es8.py | tail -1
echo "== pair vector replay (draft, ES8 §19)";       python3 replay_vectors.py es8_vectors_pair_draft.json | tail -1
echo "== pair vector regeneration (draft)";          cp es8_vectors_pair_draft.json $tmp/es8_vectors_pair.shipped.json
                                                     python3 es8_vectors_pair.py >/dev/null
                                                     md5sum es8_vectors_pair_draft.json $tmp/es8_vectors_pair.shipped.json
                                                     cmp es8_vectors_pair_draft.json $tmp/es8_vectors_pair.shipped.json
echo "== all steps passed"
