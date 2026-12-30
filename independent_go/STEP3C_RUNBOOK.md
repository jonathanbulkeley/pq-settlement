# Step 3c rerun instructions

Run from `your_8_5_2_code/` (the directory containing `go.mod`). The archive includes the required `stage_86` vector files and vendored source reference in the parent directory.

```sh
go vet ./...
go test -count=1 ./...
go run . .

ES8_RUN_HASHCOVER=1 go test -count=1 -run 'TestHashcoverPQScriptAssets|TestHashcoverStatefulSignatureTampering|TestHashcoverStatelessSignatureTampering|TestHashcoverStatefulInvalidSignaturesUseVerifier' -v
```

The full Core Taproot corpus is intentionally run in bounded ranges. The exact successful ranges and totals are in `CORE_STEP3C_RUN.txt`. To rerun an individual range:

```sh
ES8_RUN_CORE_ASSETS=1 CORE_START=0 CORE_LIMIT=500 go test -count=1 -run TestCoreScriptAssets -v
```

Change `CORE_START` and `CORE_LIMIT` to any desired slice of the 1,119-entry corpus. Use the same executable and source tree for each range.
