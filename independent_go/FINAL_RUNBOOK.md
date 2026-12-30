# Final ES8 revision 8.6 rerun instructions

Run from this directory (`your_8_5_2_code/`). It requires Go and no third-party modules.

## Required checks

```sh
go vet ./...
go test -count=1 ./...
go run . .
ES8_RUN_HASHCOVER=1 go test -count=1 -run '^TestHashcoverPQScriptAssets$' -v ./...
go test -count=1 -run '^TestStageBStep3PairVectorAttempts$' -v ./...
```

## Core Taproot corpus

The Core test accepts `CORE_START` and `CORE_LIMIT` to run bounded contiguous ranges. The final validation used these intervals, in order, covering the 1,119 vector entries exactly once:

```sh
for spec in '0 300' '300 300' '600 50' '650 50' '700 50' '750 50' '800 50' '850 50' '900 50' '950 25' '975 25' '1000 50' '1050 50' '1100 50'; do
  set -- $spec
  CORE_START=$1 CORE_LIMIT=$2 ES8_RUN_CORE_ASSETS=1 \
    go test -count=1 -run '^TestCoreScriptAssets$' -v ./...
done
```

The final aggregate was 1,119/1,119 success witnesses accepted and 359/359 final failure witnesses rejected. Exact per-range output is in `CORE_FINAL_RUN.txt`.

## Reports

- `STEP7_RESULTS.md`: final validation summary.
- `PROVENANCE.md`: complete source provenance, verbatim ES8 passages, and all unclear/underspecified passages identified across steps.
- `ES8_COVERAGE_MATRIX.md`: every ES8 numbered section and all 121 §17 reason IDs, including explicit no-direct-exercise markers.
- `HASHCOVER_FINAL_RESULTS.txt`: all 47 successes and all 28 failures with actual expected-matching reasons.
- `PAIR_FINAL_RESULTS.txt`: all 37 pair-vector attempts.
- `GO_RUN_FINAL.txt`, `GO_TEST_FINAL.txt`, `GO_VET_FINAL.txt`, `CORE_FINAL_RUN.txt`, and `HASHCOVER_FINAL_RUN.txt`: captured command output.
