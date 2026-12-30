# Step 3a rerun instructions

Run from `your_8_5_2_code/`:

```sh
go vet ./...
go test -count=1 ./...
go run . .
ES8_RUN_HASHCOVER=1 go test -count=1 -run '^TestHashcoverPQScriptAssets$' -v
```

Core Taproot corpus (bounded ranges avoid long single-process runs):

```sh
for start in 0 500 550 600 650 700 750 800 850 900 910 920 930 940 950 960 970 980 981 982 983 984 985 986 987 988 989 990 1000 1010 1020 1030 1040 1050 1060 1070 1080 1081 1082 1083 1084 1085 1086 1087 1088 1089 1090 1100 1110; do
  case "$start" in
    0) limit=500 ;;
    500|550|600|650|700|750|800|850) limit=50 ;;
    980|981|982|983|984|985|986|987|988|989|1080|1081|1082|1083|1084|1085|1086|1087|1088|1089) limit=1 ;;
    1110) limit=9 ;;
    *) limit=10 ;;
  esac
  CORE_START="$start" CORE_LIMIT="$limit" ES8_RUN_CORE_ASSETS=1 go test -count=1 -run '^TestCoreScriptAssets$' -v || exit 1
done
```

The test assets are included in the sibling `stage_86/` directory in this archive.
