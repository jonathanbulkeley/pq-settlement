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
