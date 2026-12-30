# Step 3b rerun instructions

Run from `your_8_5_2_code/`:

```sh
go vet ./...
go test -count=1 ./...
go run . .
ES8_RUN_HASHCOVER=1 go test -count=1 -run '^TestHashcoverPQScriptAssets$' -v
ES8_RUN_HASHCOVER=1 go test -count=1 -run '^TestHashcoverStatefulSignatureTampering$' -v
```

Core Taproot corpus: run bounded ranges to avoid the long tail exceeding a single execution window:

```sh
for spec in '0 500' '500 300' '800 50' '850 50' '900 50' '950 10' '960 10' '970 10' '980 10' '990 10' '1000 10' '1010 10' '1020 10' '1030 10' '1040 1' '1041 1' '1042 1' '1043 1' '1044 1' '1045 1' '1046 1' '1047 1' '1048 1' '1049 1' '1050 10' '1060 10' '1070 10' '1080 1' '1081 1' '1082 1' '1083 1' '1084 1' '1085 1' '1086 1' '1087 1' '1088 1' '1089 1' '1090 10' '1100 10' '1110 9'; do
  set -- $spec
  CORE_START="$1" CORE_LIMIT="$2" ES8_RUN_CORE_ASSETS=1 go test -count=1 -run '^TestCoreScriptAssets$' -v || exit 1
done
```

The corpus is in `../stage_86/vectors/core_script_assets_taproot.json.gz`.
