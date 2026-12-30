# Step 5/6 rerun instructions

Run from `your_8_5_2_code/`:

```sh
go vet ./...
go test -count=1 ./...
go run . .
ES8_RUN_HASHCOVER=1 go test -run '^TestHashcoverPQScriptAssets$' -count=1 -v
```

The Core Taproot corpus is split into bounded ranges because some ranges can run for a long time. Run every range below; the combined index coverage is exactly 0–1118:

```sh
for spec in '0 200' '200 200' '400 200' '600 100' '700 100' '800 100' '900 25' '925 25' '950 25' '975 25' '1000 25' '1025 5'; do
  set -- $spec
  CORE_START=$1 CORE_LIMIT=$2 ES8_RUN_CORE_ASSETS=1 go test -run '^TestCoreScriptAssets$' -count=1 -v || exit 1
done
for start in $(seq 1030 5 1115); do
  CORE_START=$start CORE_LIMIT=5 ES8_RUN_CORE_ASSETS=1 go test -run '^TestCoreScriptAssets$' -count=1 -v || exit 1
done
CORE_START=1118 CORE_LIMIT=1 ES8_RUN_CORE_ASSETS=1 go test -run '^TestCoreScriptAssets$' -count=1 -v
```

The archived `CORE_STEP5_RUN.txt` contains the completed ranges and aggregate totals. Reports and exact quoted source passages are in `STEP5_RESULTS.md` and `PROVENANCE.md`.
