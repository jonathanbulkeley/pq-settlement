#!/usr/bin/env bash
# One differential round (DIFFERENTIAL.md): seeds 11-17, 80 mutants per attempt, judged by es8.py
# and replayed by the Go implementation, in a scratch copy so nothing here is overwritten.
#
#   ./diff_round.sh main                              # es8_vectors.json
#   ./diff_round.sh pair es8_vectors_pair_draft.json  # current pair vectors
#   git show 758ba6b:es8_vectors_pair_draft.json > /tmp/pair_v2_5.json
#   ./diff_round.sh pair /tmp/pair_v2_5.json          # the v2.5 pair vectors of round 3
#
# Prints, per seed: rows replayed (originals included), valid rows, verdict and fee
# disagreements, and the Go runner's FAIL lines. Needs Go 1.22+ and Python 3.10+; no network.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mode=${1:?main or pair}
src=$(realpath "${2:-$here/es8_vectors.json}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$here/independent_go" "$work/"
export GOFLAGS=-mod=mod GOPROXY=off
(cd "$work/independent_go" && go build -o "$work/es8go" .)

count() {   # $1 = Go output; ATTEMPT_RESULT rows carry expected/actual verdict and fee
    python3 - "$1" "$2" <<'EOF'
import sys
n = v = verdict = fee = 0
for l in open(sys.argv[1]):
    if not l.startswith("ATTEMPT_RESULT\t"):
        continue
    d = dict(x.split("=", 1) for x in l.rstrip("\n").split("\t") if "=" in x)
    n += 1
    v += d["expected"] == "valid"
    if d["expected"] != d["actual"]:
        verdict += 1
    elif d["expected_fee"] != d["actual_fee"]:
        fee += 1
fails = sum(1 for l in open(sys.argv[1]) if l.rstrip("\n").endswith("\tFAIL"))
print(f"seed {sys.argv[2]}: rows {n}, valid {v}, verdict disagreements {verdict}, fee disagreements {fee}, Go FAIL lines {fails}")
EOF
}

for seed in 11 12 13 14 15 16 17; do
    if [ "$mode" = main ]; then
        python3 "$here/diff_fuzz.py" "$seed" 80 "$work/independent_go/es8_vectors.json" "$src" >/dev/null
        (cd "$work/independent_go" && "$work/es8go" . > "$work/out.txt" 2>&1) || true
    else
        python3 "$here/diff_fuzz.py" "$seed" 80 "$work/es8_vectors_pair_draft.json" "$src" >/dev/null
        (cd "$work/independent_go" && go test -count=1 -v -run TestStageBStep3PairVectorAttempts ./... > "$work/out.txt" 2>&1) || true
    fi
    count "$work/out.txt" "$seed"
done
