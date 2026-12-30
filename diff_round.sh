#!/usr/bin/env bash
# One differential round (DIFFERENTIAL.md, round 4): seeds 11-17, 80 mutants per attempt, judged by
# es8.py and replayed by the Go implementation, in a scratch copy so nothing here is overwritten.
#
#   ./diff_round.sh            # mutants of es8_vectors.json
#
# Prints, per seed: rows replayed (originals included), valid rows, verdict and fee disagreements,
# reason-only differences, and any reason that is not a §17 ID. Fails closed: the run stops with
# exit 1 if a seed replays fewer or more rows than (attempts x 81), if any verdict or fee
# disagreement appears, or if the Go command exits non-zero. Reason-only differences are reported,
# not failed: every mutant is marked single_violation, but most break several rules, and check
# order is not normative then (ES8 §17). Needs Go 1.22+ and Python 3.10+; no network.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$here/independent_go" "$work/"
export GOFLAGS=-mod=mod GOPROXY=off
(cd "$work/independent_go" && go build -o "$work/es8go" .)
grep -oE '`[A-Z]+\.[A-Z0-9_]+`' "$here/ES8.md" | tr -d '`' | sort -u > "$work/ids.txt"

attempts=$(python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); print(sum(1 for s in v["scenarios"] for t in s["steps"] if "attempt" in t))' "$here/es8_vectors.json")
expected=$((attempts * 81))
echo "$attempts attempts, $expected rows expected per seed"

for seed in 11 12 13 14 15 16 17; do
    python3 "$here/diff_fuzz.py" "$seed" 80 "$work/independent_go/es8_vectors.json" >/dev/null
    if (cd "$work/independent_go" && "$work/es8go" . > "$work/out.txt" 2>&1); then rc=0; else rc=$?; fi
    python3 - "$work/out.txt" "$seed" "$rc" "$expected" "$work/ids.txt" <<'PY'
import sys
out, seed, rc, want, idf = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
ids = set(open(idf).read().split())
n = v = verdict = fee = reason = 0
nonid = {}
for l in open(out):
    if not l.startswith("ATTEMPT_RESULT\t"):
        continue
    d = dict(x.split("=", 1) for x in l.rstrip("\n").split("\t") if "=" in x)
    n += 1
    v += d["expected"] == "valid"
    if d["expected"] != d["actual"]:
        verdict += 1
    elif d["expected_fee"] != d["actual_fee"]:
        fee += 1
    elif d.get("expected_reason", "") != d.get("actual_reason", "") and d["expected"] == "invalid":
        reason += 1
    a = d.get("actual_reason", "")
    if a not in ("", "—") and a.split(" ")[0] not in ids:
        nonid[a] = nonid.get(a, 0) + 1
print(f"seed {seed}: rows {n}, valid {v}, verdict disagreements {verdict}, fee disagreements {fee}, "
      f"reason-only differences {reason}, non-ID reasons {nonid or 'none'}, Go exit {rc}")
if n != want or verdict or fee or rc:
    print(f"seed {seed}: FAILED (expected {want} rows, no verdict or fee disagreement, exit 0)")
    sys.exit(1)
PY
done
echo "all seeds passed"
