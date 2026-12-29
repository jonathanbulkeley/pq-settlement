#!/usr/bin/env python3
"""Bounds on the per-output size distribution of exposed coins (docs/SETTLEMENT_CAP.md §4).

Input: the per-key census dumps written by utxo-census with CENSUS_DUMP set, one file per
age band, each a TSV with header `class key_hex utxo_count amount_sats`, listing exposed keys
only. For a key with one output, its amount is that output's size exactly. For a key with n
outputs and total A, the number of outputs above a size X lies between 1 if A > n*X (else 0)
and min(n, floor((A-1)/X)); for "X or more", between 1 if A >= n*X and min(n, floor(A/X)).

Usage: settlement_cap_bounds.py OLD_BAND_FILE OTHER_BAND_FILE [OTHER_BAND_FILE ...]
The first file is reported separately as the oldest band (ten years or older at 981,699).
"""
import sys

SAT = 100_000_000


def bounds(paths, x_btc, strict):
    X = x_btc * SAT
    exact_n = exact_v = lo_n = lo_v = hi_n = hi_v = 0
    total_keys = total_outputs = total_sats = largest_single = 0
    for path in paths:
        with open(path) as f:
            next(f)
            for line in f:
                fields = line.rstrip("\n").split("\t")
                n, a = int(fields[2]), int(fields[3])
                total_keys += 1; total_outputs += n; total_sats += a
                if n == 1:
                    largest_single = max(largest_single, a)
                    if (a > X) if strict else (a >= X):
                        exact_n += 1; exact_v += a
                    continue
                if (a > n * X) if strict else (a >= n * X):
                    lo_n += 1
                    lo_v += a - (n - 1) * (X if strict else X - 1)
                k = min(n, (a - 1) // X if strict else a // X) if a >= X else 0
                if k:
                    hi_n += k; hi_v += a
    return (exact_n + lo_n, exact_n + hi_n, exact_v + lo_v, exact_v + hi_v,
            total_keys, total_outputs, total_sats, largest_single)


def main(argv):
    if len(argv) < 3:
        sys.exit(__doc__)
    old, every = argv[1:2], argv[1:]
    for label, paths in (("all bands", every), ("oldest band", old)):
        t = bounds(paths, 1, False)
        print(f"== {label}: keys {t[4]:,} outputs {t[5]:,} BTC {t[6] / SAT:,.2f} "
              f"largest single-output key {t[7] / SAT:,.2f}")
        for x, strict in ((50, True), (100, True), (500, False)):
            n_lo, n_hi, v_lo, v_hi = bounds(paths, x, strict)[:4]
            rel = "above" if strict else "at or above"
            print(f"  {rel} {x} BTC: outputs {n_lo:,} - {n_hi:,}   BTC {v_lo / SAT:,.0f} - {v_hi / SAT:,.0f}")


if __name__ == "__main__":
    main(sys.argv)
