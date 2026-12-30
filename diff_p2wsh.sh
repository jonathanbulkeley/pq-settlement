#!/usr/bin/env bash
# P2WSH differential (DIFFERENTIAL.md, round 5): seed 1 with 20,000 cases and seed 2 with 30,000,
# judged by es8.py and by the Go implementation through a test harness added to a scratch copy, so
# nothing in independent_go/ is changed. Fails closed on any verdict disagreement.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$here/independent_go" "$work/"
cp "$here/diff_p2wsh_harness.go.txt" "$work/independent_go/zz_p2wsh_diff_test.go"
export GOFLAGS=-mod=mod GOPROXY=off
for spec in "1 20000" "2 30000"; do
    set -- $spec
    python3 "$here/diff_p2wsh.py" gen "$1" "$2" "$work/cases.json"
    python3 "$here/diff_p2wsh.py" judge "$work/cases.json" "$work/py.json"
    (cd "$work/independent_go" && P2FZ_IN="$work/cases.json" P2FZ_OUT="$work/go.json" \
        go test -count=1 -run TestZZP2WSHDiff . >/dev/null)
    echo -n "seed $1: "
    python3 "$here/diff_p2wsh.py" compare "$work/cases.json" "$work/py.json" "$work/go.json"
done
echo "all seeds passed"
