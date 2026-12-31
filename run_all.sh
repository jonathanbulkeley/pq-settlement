#!/bin/sh
# Reproduce the prototype's test, vector and mutation results (PROTOTYPE.md) from this folder. Python 3.10+; pytest.
# secp.py is a pure-Python fallback, so no other package is needed (requirements.txt is optional).
set -u
echo "== tests";                 python3 -m pytest -q -p no:cacheprovider | tail -1
echo "== vector replay";         python3 replay_vectors.py | tail -1
echo "== vector regeneration";   cp es8_vectors.json /tmp/es8_vectors.shipped.json
                                 python3 es8_vectors.py >/dev/null
                                 md5sum es8_vectors.json /tmp/es8_vectors.shipped.json
echo "== model mutations";       python3 mutate_es.py | tail -1
echo "== prototype mutations";   python3 mutate_es8.py | tail -1
