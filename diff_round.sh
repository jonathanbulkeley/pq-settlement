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
# disagreements, and the Go runner's FAIL lines. Fails closed: the run stops with exit 1 if a
# seed replays fewer or more rows than (attempts x 81), if any disagreement or FAIL line appears,
# or if the Go command exits non-zero. Needs Go 1.22+ and Python 3.10+; no network.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mode=${1:?main or pair}
src=$(realpath "${2:-$here/es8_vectors.json}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$here/independent_go" "$work/"
export GOFLAGS=-mod=mod GOPROXY=off
(cd "$work/independent_go" && go build -o "$work/es8go" .)

attempts=$(python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); print(sum(1 for s in v["scenarios"] for t in s["steps"] if "attempt" in t))' "$src")
expected=$((attempts * 81))
echo "source $src: $attempts attempts, $expected rows expected per seed"

count() {   # $1 = Go output, $2 = seed, $3 = Go exit code; ATTEMPT_RESULT rows carry verdict and fee
    python3 - "$1" "$2" "$3" "$expected" <<'EOF'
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
rc, want = int(sys.argv[3]), int(sys.argv[4])
print(f"seed {sys.argv[2]}: rows {n}, valid {v}, verdict disagreements {verdict}, fee disagreements {fee}, Go FAIL lines {fails}, Go exit {rc}")
if n != want or verdict or fee or fails or rc:
    print(f"seed {sys.argv[2]}: FAILED (expected {want} rows, no disagreement, no FAIL line, exit 0)")
    sys.exit(1)
EOF
}

for seed in 11 12 13 14 15 16 17; do
    if [ "$mode" = main ]; then
        python3 "$here/diff_fuzz.py" "$seed" 80 "$work/independent_go/es8_vectors.json" "$src" >/dev/null
        if (cd "$work/independent_go" && "$work/es8go" . > "$work/out.txt" 2>&1); then rc=0; else rc=$?; fi
    else
        python3 "$here/diff_fuzz.py" "$seed" 80 "$work/es8_vectors_pair_draft.json" "$src" >/dev/null
        if (cd "$work/independent_go" && go test -count=1 -v -run TestStageBStep3PairVectorAttempts ./... > "$work/out.txt" 2>&1); then rc=0; else rc=$?; fi
    fi
    count "$work/out.txt" "$seed" "$rc"
done
echo "all seeds passed"
