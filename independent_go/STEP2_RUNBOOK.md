# Step-2 rerun commands

Run from `your_8_5_2_code/` with Go 1.22 or later:

```sh
go vet ./...
go test ./...
go run . .
ES8_RUN_HASHCOVER=1 go test -run TestHashcoverPQScriptAssets -count=1 -v
```

The full Core Taproot corpus is opt-in and split into deterministic ranges to keep each run bounded:

```sh
ES8_RUN_CORE_ASSETS=1 CORE_START=0    CORE_LIMIT=500 go test -run TestCoreScriptAssets -count=1 -v
ES8_RUN_CORE_ASSETS=1 CORE_START=500  CORE_LIMIT=300 go test -run TestCoreScriptAssets -count=1 -v
ES8_RUN_CORE_ASSETS=1 CORE_START=800  CORE_LIMIT=100 go test -run TestCoreScriptAssets -count=1 -v
ES8_RUN_CORE_ASSETS=1 CORE_START=900  CORE_LIMIT=100 go test -run TestCoreScriptAssets -count=1 -v
ES8_RUN_CORE_ASSETS=1 CORE_START=1000 CORE_LIMIT=119 go test -run TestCoreScriptAssets -count=1 -v
```

The Core corpus test uses pre-fork rules. The hashcover test uses each vector's `CHECKSHRINCS` flag and marks cryptographic outcomes dependent on the step-3 verifier as `WAIT_STEP3`.
