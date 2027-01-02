# vendor/

## shrincs_0_2_0.py

The Python reference implementation of SHRINCS version 0.2.0, copied unmodified.

- Source: bitcoin/bips pull request #2407, commit `7bfbd444` ("BIP SHRINCS: a hash-based
  semi-stateful signature scheme"), file `bip-XXXX/impl/shrincs.py`. The BIP's header gives
  Version 0.2.0 and License CC0-1.0 OR MIT.
- This is the version the pinned `OP_CHECKSHRINCS` draft names (bitcoin-hashcover/bips `d8af116`,
  "SHRINCS public keys": version 0.2.0, commit `7bfbd44` of bitcoin/bips#2407).
- sha256 `37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020`.
- The upstream file warns that it is for test vectors and as an executable specification only:
  naive, slow and not constant-time. The prototype uses it only to verify signatures and to make
  deterministic test signatures.

The pull request has moved on since 0.2.0. It was assigned BIP-363, and later commits include
breaking parameter changes (`c2072ddc` "modify FXMSS_INDEX_BITS and BXMSS_MAX_DEPTH to match
security proof"; `b64529ea` "use 32-bit FXMSS node indexes"). The pinned draft's signature-length
formula, ⌈min(D, 64)/8⌉ index bytes, is the 0.2.0 one. Re-pin when the draft does.

Cross-check: the reference implementation of the draft (bitcoin-hashcover/bitcoin `a1ccb975`)
ships `src/test/data/pq_script_assets.json`; its SHRINCS signatures verify under this file, and
its P2TR and P2WSH entries are vendored as `vectors/hashcover_pq_script_assets.json.gz` (sha256
`0f144a345e550e0bdfd07a27e404076db3cf5d255763cf072b01e98c60391360`) and run by
`test_es8.test_hashcover_pq_script_assets`.

## shrincs_bip363_19e39029.py (revision 8.8)

The Python reference implementation of SHRINCS as BIP363 stands at the commit Hashstone's leaf
version 0xc2 draft pins, copied unmodified.

- Source: `SHRINCS/bips`, commit `19e39029f73ff8a1b096ec67798d8d9675955406`, file
  `bip-0363/impl/shrincs.py` (Git blob `f689306aeefdbe5c51a369e7f2bfc8ea143f0a76`). The BIP's
  License is CC0-1.0 OR MIT.
- sha256 `cd481acc116bab3ada824498389e76735ca4a8f0beccfa7ee0fb8ab22228778a`.
- Its header still says Version 0.2.0, but it is not the file above: `FXMSS_INDEX_BITS` and
  `BXMSS_MAX_DEPTH` are 32 here and 64 in `shrincs_0_2_0.py`, so a stateful signature deeper than 32
  levels is up to 4 bytes shorter. Pin SHRINCS by commit and blob, never by version number.
- Same warning as upstream: for test vectors and as an executable specification only.

## p521_schnorr_8d59a4c3.py (revision 8.8)

The Python reference for P-521 Schnorr signatures (the `libp521/v4` profile, `packed66` keys) that
Hashstone's leaf version 0xc2 draft uses for 66-byte keys, copied unmodified.

- Source: `bitcoin-hashstone/bips`, commit `8d59a4c3c6c27efced5787d1cfd1ecf293539473`, file
  `bip-p521-schnorr/reference.py` (Git blob `f8549c2b698a3d6dee4823cface43ef8db81880c`). The BIP's
  License is BSD-2-Clause.
- sha256 `1daa299e9b276140f3237819ba4f6c69e01d608b7fd903c35f13059c6b2ab938`.
- Upstream warning: pure Python, variable-time, for specification and test vectors only.

## vectors/hashstone_c2_vectors.json (revision 8.8)

`bip-tapscript-c2/test-vectors.json` from `bitcoin-hashstone/bips` at `8d59a4c3` (Git blob
`b7628a82a6104fbcc7d814d78d48ead724e7b524`, sha256
`d65614c00c2aa321d211c12dec489df85a81a50c908e3627d5cba26cababcb62`), 200 entries, copied
unmodified under the MIT license in `vectors/hashstone_c2_vectors.LICENSE`.
