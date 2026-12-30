# Step 4 runbook

The ZIP is self-contained at the `your_8_5_2_code/` directory level. Required Go test fixtures are under `testdata/`.

```sh
go vet ./...
go test -count=1 ./...
go run . .
ES8_RUN_HASHCOVER=1 go test -run 'TestHashcover' -count=1 -v
ES8_RUN_CORE_ASSETS=1 go test -run '^TestCoreScriptAssets$' -count=1 -v
```

If the full Core corpus run exceeds the machine's time budget, split it into adjacent ranges. For example:

```sh
CORE_START=0 CORE_LIMIT=200 ES8_RUN_CORE_ASSETS=1 go test -run '^TestCoreScriptAssets$' -count=1 -v
CORE_START=200 CORE_LIMIT=200 ES8_RUN_CORE_ASSETS=1 go test -run '^TestCoreScriptAssets$' -count=1 -v
```

Continue with adjacent ranges until `[0,1119)` is covered exactly once. `CORE_STEP4_RUN.txt` records the successful range partition used for this release.
