# Census reference: exposed bitcoin at block 981,699

Reference page, 29 December 2026, draft 1. The headline figures from the UTXO census of exposed coins, with where each comes from, for use in replies and notes. Every figure is at block 981,699 unless stated otherwise.

## 1. How the census works

- **Basis.** The UTXO set at height 981,699, taken with Bitcoin Core's `dumptxoutset`.
- **Tools.**
  - **btc-indexer:** scans the full chain for every public key that has appeared on chain.
  - **utxo-census:** reads the snapshot coin by coin and matches each output against those keys. It runs at commit 85be9f3 of the btc-exposure-index repository.
- **Exposed** means the output's public key is already known from the chain. That can be because the output type shows the key (bare P2PK, Taproot, bare multisig), or because the key appeared in an earlier spend from any address of that key.
- **Exposure is judged per key, not per output.** Keys are matched by x-coordinate across formats: P2PKH, P2WPKH, wrapped, compressed and uncompressed. So an output that looks hash-only counts as exposed if its key has appeared in any other form.
- **Age bands,** in blocks since the output was created:
  - b1: 0 to 52,559, under one year.
  - b2: 52,560 to 262,799, one to five years.
  - b3: 262,800 to 525,599, five to ten years.
  - b4: 525,600 or more, ten years or older.
- **Outputs.** A totals file per run, and per-key dump files per age band (`addr981699_b1.tsv` to `_b4.tsv`). Each dump row is one exposed key with its class, its number of unspent outputs and their total amount. The dumps are aggregated per key, not per output.

## 2. Headline figures

| Measure | Value |
| --- | --- |
| BTC at keys already revealed on chain | 5,461,501.26 BTC, 27.13% of supply |
| Change since block 981,048 | down 155,516 BTC |
| Exposed by a past spend (active and reused addresses) | about 3.60M BTC |
| Exposed by output type | about 1.86M BTC |
| of which bare P2PK | about 1.69M BTC |
| BTC behind hashes whose keys have never appeared | about 14.67M BTC |
| Exposed outputs ten years or older (band b4) | 2,023,598.79 BTC |
| Exposed (class, key) pairs / exposed outputs | 17,356,594 pairs / 97,843,380 outputs; a key exposed in two formats is counted once per format |

An independent count by ChainQuery agrees with the exposed total to within 0.15%, and gives 2,023,164 BTC for the ten-year band.

## 3. Cross-format matching

The census matches keys by x-coordinate across formats, so an output whose own type shows only a hash counts as exposed whenever its key is public in any form. The census tool's cross-format counter (`exposed_in_cross_format_diff`, extraction rules §6) reads as follows at block 981,699.

| Output type | BTC |
| --- | --- |
| P2PKH | 162,444.76 |
| P2WPKH | 53,237.81 |
| P2WSH | 7,484.00 |
| Total | 223,166.56 |

By its own rules the counter includes every funded hash of a qualifying key, even one whose own spend revealed the key, so most of this value is also exposed under an address-level count. The part that only cross-format matching finds, outputs whose key is public only through another format, is not counted separately. At block 975,019 the whole census was 5,036 BTC above ChainQuery's address-level count, which suggests that part is in the thousands of BTC rather than the hundreds of thousands. ChainQuery pointed this out.

## 4. Exposed outputs by size

The per-key dumps give exact sizes for keys with one output, and bounds for keys with several. A key with n outputs and total A has between 1, if A exceeds n·X (otherwise 0), and min(n, ⌊A / X⌋) outputs above a size X. Ranges:

| Exposed outputs | All: outputs | All: BTC | Ten years or older: outputs | Ten years or older: BTC |
| --- | --- | --- | --- | --- |
| above 50 BTC | 2,398 – 22,282 | 2.09M – 3.14M | 635 – 2,576 | 139k – 246k |
| above 100 BTC | 1,225 – 12,922 | 1.75M – 2.99M | 129 – 1,159 | 89k – 203k |
| 500 BTC or more | 168 – 3,243 | 0.86M – 2.52M | 11 – 217 | 20k – 137k |

The largest exposed key with a single output holds 23,866.33 BTC. The ten-year band is mostly early coinbase outputs of exactly 50 BTC, and its large-output tail is small. Most exposed value in large outputs sits in younger outputs. The calculation is `docs/settlement_cap_bounds.py`.

## 5. The Patoshi coins

Reconstructions of the Patoshi mining pattern attribute about 22,000 early blocks, roughly 1.1M BTC originally mined, to a single miner (Lerner 2013 and 2019). About 1.02M BTC was estimated unspent on 1 September 2026 (Bitquery). At 50 BTC per output, that is about 20,400 outputs, each with its own key. These are an attribution of a mining operation, not a proven identity, and they fall within the census's bare P2PK and ten-year figures.

## 6. Notes and known gaps

- **P2PK reconciliation.** The census's P2PK total differs from a direct count by about 256 BTC; linking keys to addresses accounts for 135.75 BTC of the gap.
- **Per-output exact counts** are not available from the 981,699 run, because the snapshot was not kept. The next run should either keep its snapshot or write a per-output size summary.
- **Totals by type within each age band** are in the run's output files but not reproduced here.
- **Earlier runs** exist at blocks 975,019 and 981,048.

## 7. Sources

- Census posts and discussion: [Delving 3834, "Unmigrated coins: getting the data on the table"](https://delvingbitcoin.org/t/3834)
- Size-distribution method and results: `docs/SETTLEMENT_CAP.md` §4 and `docs/settlement_cap_bounds.py` in this repository
- Patoshi estimate: [Bitquery, Satoshi Nakamoto net worth investigation](https://bitquery.io/investigations/satoshi-nakamoto-net-worth); [Cointelegraph, "Does Satoshi actually own 1.1 million Bitcoin?"](https://cointelegraph.com/news/big-questions-does-satoshi-actually-own-1-million-bitcoin)
