# Verification record, 31 December 2026: real-node check, ES8 revision 8.6 (draft)

The real-node check of ES8 §13, run with the steps added for revision 8.6 (1b, 1c and 8 to 11:
P2TR script-path spends of SHRINCS leaves) against the official Bitcoin Core v32.1.0 release.

| Item | Value |
| --- | --- |
| Machine | Google Cloud VM `btc-census`, n2d-standard-8, x86\_64, Ubuntu 24.04.5 LTS, Python 3.12.3, git 2.43.0 |
| Other software on it | A mainnet Bitcoin Core node, left running. The check started its own regtest node from the binary below, with a temporary data directory, RPC port 18665 and listening off |
| Node | `bitcoin-32.1-x86_64-linux-gnu.tar.gz` from `bitcoincore.org/bin/bitcoin-core-32.1/`, checked with `sha256sum --ignore-missing -c SHA256SUMS` (OK); `bitcoind -version` gives v32.1.0, subversion `/Satoshi:32.1.0/` |
| `bitcoind` SHA-256 | `580ac61190154da31aac3f82d13c4254ef453d70e1bf2c39d338dac5129c92ac` |
| Repository | A fresh clone of `jonathanbulkeley/pq-settlement` at `bf54b2a`, with no local changes |
| Command | `python3 realnode_check.py ~/es8rn86/bitcoin-32.1/bin/bitcoind`, exit status 0 |
| Results | `realnode_results.json` at the top of the repository, SHA-256 `2a94cb5a58ef852c8383246e483703348e22d75b409bcd634c0ae3d6b4442103` |

The results file is byte-identical to the one from the trial run the same day on v32.1 built from
source (`docs/verification/2026-12-31-realnode-trial/`). Funding ends at block 121, so T is 127;
step 1b was mined at 123 and step 1c's anchor at 124, before T.

| Step (revision 8.6) | New rules | Unmodified Core |
| --- | --- | --- |
| 1b. Invalid SHRINCS signature in a P2TR leaf, before T | rejected: `SIG.TAPSCRIPT_SHRINCS` | accepted |
| 8. Qualifying SHRINCS script-path spend after T, no evidence | accepted (E0) | accepted |
| 9. Non-qualifying script-path spend after T, no evidence | rejected: `EV.MISSING_BUNDLE` | accepted |
| 10. Non-qualifying script-path spend after T, with an E5 bundle | accepted (escrowed) | accepted |
| 11. Pre-trigger rescue with a script-path U, after T | rejected: `EV.U_SCRIPT_PATH` | accepted |

Every earlier step gave the same verdict as the revision 8.5.2 run of 17 December 2026. The check
shows only that the tested transactions are valid in blocks under an unmodified node's consensus
rules; it does not show relay, package relay, miner inclusion or readiness to deploy (ES8 §13).
