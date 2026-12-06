# Provenance of this implementation

Written by a separate AI model (ChatGPT, in a temporary chat with no memory) from `ES8.md`,
`VECTORS.md`, `es8_vectors.json` and the two external vector files only. It never saw `es8.py`
or any other part of the prototype. It was built in stages, and every stage was rerun
independently before the next: the printed output reproduced byte for byte each time.

Its outputs were checked against the prototype beyond the vectors (end-of-scenario chain state,
evidence parsing, and the differential test in `../DIFFERENTIAL.md`). No person has reviewed
this code. It uses `math/big` for secp256k1 and is not constant-time; it is for verification
only.

    go test ./...
    go run . .        # 681 PASS, 0 FAIL; output identical to run_stage1_4.txt

Packaging note: `go.mod` was lowered from `go 1.23` to `go 1.22` so that Ubuntu 24.04's Go 1.22
builds it without a toolchain download (Go 1.22 cannot fetch a toolchain named plain `go1.23`).
No source changed; the code compiles at language version 1.22 and the output is unchanged.
