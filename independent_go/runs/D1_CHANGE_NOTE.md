# ES8 Go canary-offset update

- Enforced `d >= 1` for canary-derived triggers; fixed-height `T` ignores `d`.
- Added a configuration regression test and updated the reorg trigger expectation to 106.
- Installed the supplied 59-scenario / 172-attempt vector file.
- Main run: 968 PASS, 0 FAIL; 172/172 attempts pass.
- `go test` and `go vet` pass; Hashcover 75/75 and pair vectors 37/37 pass.
- Core Taproot's previously completed baseline is 1,119/1,119 accepted and 359/359 final failures rejected. Fresh rerun reached [0:750] and stalled at [750:800]; both prior full and current partial logs are preserved.
- Unclear passages: none. `d >= 1` applies only when `T` is null; fixed-height `T` ignores `d`.
