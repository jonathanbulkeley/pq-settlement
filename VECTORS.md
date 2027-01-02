# ES8 vectors: format and pass criteria (revision 8.8, draft)

This kit is for writing a second, independent implementation of ES8. Work from `ES8.md` and the
pinned normative specifications it relies on (BIP340, BIP341 and BIP342, BIP360, the leaf version
0xc2 draft and BIP363, pinned in `docs/HASHSTONE_PINS.txt`; revision 8.8). Do not read or adapt another ES8 implementation. The kit contains:

| File | What it is |
|---|---|
| `ES8.md` | The normative byte-level specification |
| `es8_vectors.json` | The vectors described below |
| `vectors/bip341_wallet_test_vectors.json` | BIP341 reference vectors (key-path sighash) |
| `vectors/core_sighash.json` | Bitcoin Core's legacy sighash vectors |
| `vectors/core_script_assets_taproot.json.gz` | The 1,119 Taproot entries of Bitcoin Core's `script_assets_test.json` (qa-assets `0742ab8d`), revision 8.6 |
| `vectors/hashstone_c2_vectors.json` | Hashstone's 200 leaf version 0xc2 and P2MR vectors (`bitcoin-hashstone/bips` `8d59a4c3`), revision 8.8 |
| `vectors/es8_88_carrier.json` | The carrier's signature message byte for byte for both hash types, and the largest carrier witness, revision 8.8 |
| `VECTORS.md` | This file |

## Pass criteria

1. **Static vectors.** Reproduce every hex value in `leaf_preimage`, `batching`,
   `batching_adversarial`, `walkthrough_E3_U_to_E`, `walkthrough_E1_rescue_with_fee` and
   `walkthrough_85_self_challenge` (revision 8.5) byte for byte,
   and every hash in the two external vector files.
2. **Scenarios.** Replay every scenario in `scenarios` (below). Every `attempt` must give the
   recorded outcome: `valid` with exactly the recorded `fee`, or `invalid`.
3. **Reasons.** Every `invalid` attempt marked `"single_violation": true` breaks exactly one rule;
   your implementation must report the same reason ID (ES8 §17). Where `single_violation` is false
   or absent, the transaction breaks more than one rule and any applicable reason is acceptable.
   Report a reason for every rejection, not just `false`.
4. **Must reproduce, without exception:** every entry in `must_reproduce`: the forged-prevout
   attempts and the destination-collision attempts. These are the two attacks revision 8 closes.
   For revision 8.5, every attempt in the scenarios whose names begin `8.5` must also be
   reproduced: they pin the self-challenge flaw that 8.5 closes.
5. **Pre-fork rules.** Where an attempt records `pre_fork_rules`, the transaction must also be
   accepted (or rejected) by Bitcoin's existing consensus rules as recorded.
6. **Core's Taproot script assets (8.6).** Under pre-fork rules, every success witness in
   `vectors/core_script_assets_taproot.json.gz` verifies (1,119) and every failure witness of an
   entry marked `final` fails (359).
7. **Hashstone's vectors (8.8).** Under Hashstone's rules, every entry of
   `vectors/hashstone_c2_vectors.json` gives its recorded outcome: 118 valid and 82 invalid. (This
   replaces the `OP_CHECKSHRINCS` reference vectors of revisions 8.6 and 8.7.)
8. **The carrier vectors (8.8).** For both records in `vectors/es8_88_carrier.json`, rebuild
   *tapleaf_hash* and *msg* from the recorded transaction and prevouts as ES8 §8 defines them, and
   verify the recorded signature; check that the largest carrier witness is valid within the
   element limit and the sigops budget.

Report any case where `ES8.md` and the vectors disagree. That is a specification bug, and finding
it is the point of the exercise.

The reviewer may also send a larger corpus in the same format: mutated attempts judged by another
implementation, all marked `single_violation`. There, a different outcome or fee is a finding; a
different reason on a mutant that breaks several rules is not, because the order of checks is not
normative (ES8 §17).

## Reason coverage (1 January 2027)

The scenarios whose names begin `reason_` were added so that every §17 reason that can be broken alone is named by at least one single-violation attempt. Each ends in one rejected attempt. The 23 for ES8's own rules build the situation each rule governs; the 57 for the unchanged script and signature rules (`reason_sig_*`) fund one coin and spend it at height 11, before the trigger, so the script or signature is the only rule the transaction breaks. Two scenarios fund an escrow-form coin at height 0, standing for an output created before activation, so that a settlement can present a descriptor of an unknown class (`DESC.CLASS`) or a 0x13 descriptor without a bound (`DESC.E13_BOUND`).

After this addition, 111 of the 121 reason IDs of revision 8.6 are named by a single-violation attempt; revision 8.7 adds a 122nd, `EV.BUNDLE_SIZE`, which its own scenario names (below). The other ten are the four `PROTO.*` prototype limits, which are not rules; `ANCHOR.INNER_POSITION`, which the static `batching_adversarial` vector names; `CHANGE.CAP`, `CHANGE.NOT_CARRIER` and `EV.NOT_LOWEST_CARRIER`, which appear only in attempts that break more than one rule; `ANCHOR.NO_HEADER`, which cannot be broken alone, because an anchor with no header is above the tip and so, after the trigger, also at or above T or above its bound; and `LEAF.PREVOUT_COUNT`, which validation cannot reach, because a challenge's prevout count is checked first under another reason.

## The Hashstone carrier (revision 8.8)

Every chain in the scenarios is funded with carrier coins, which are now P2MR outputs spent through the carrier leaf (ES8 §1), so none of the 141 scenarios of revision 8.7 is byte-identical here. Every shared attempt keeps its outcome and fee. Five keep their outcome with a new reason: in `carrier_selection`, a bundle moved to the second carrier is now `CARRIER.PLACEHOLDER` (that carrier's second element must be empty), replacing `EV.NOT_LOWEST_CARRIER`, which no longer exists; in the 8.5.2 scenario, the holder's second leaf that relabels the owner's destination is now `CHAL.CARRIER_LEAF`, because the declared carrier prevout does not match the carrier's leaf, which is checked before the signature; in `shrincs_v12_weak_mode_carrier`, carriers signed SIGHASH\_NONE are `CARRIER.SIGHASH` and `CHAL.CARRIER_SIGHASH`; and the v10 malformed SHRINCS signature is one byte short of S instead of 63 bytes, since a 63-byte signature would now fail on the sigops budget first, charged before the signature is read. In the reason scenarios, `reason_sig_tapscript_checkshrincsverify` is removed with its reason, and `reason_sig_tapscript_c2_size`, `reason_sig_tapscript_c2_push_size` and `reason_sig_tapscript_c2_checksigverify` are added for leaf version 0xc2 (a 6,001-byte element, a 6,001-byte push, and `OP_CHECKSIGVERIFY` of a SHRINCS key with an empty signature). The other tapscript reason scenarios stay in leaf version 0xc0; `reason_sig_tapscript_shrincs_encoding` and `reason_sig_tapscript_shrincs` move to 0xc2. Twelve scenarios whose names begin `8.8` cover the carrier's own rules and the deployment gate, with 56 attempts:

| Scenario | What it checks |
| --- | --- |
| `8.8 carrier depth` | A carrier leaf at depth 1 and 2 is valid; at depth 0 it is not a carrier (`CARRIER.LEAF`) |
| `8.8 second carrier placeholder` | A second carrier's placeholder must be empty (`CARRIER.PLACEHOLDER`) and present (`CARRIER.WITNESS`) |
| `8.8 challenge with two committed carriers` | A challenge verifies both committed carriers of a two-carrier rescue |
| `8.8 carrier form failures` | Each way the carrier form of ES8 §1 can fail, with its reason |
| `8.8 carrier hash types` | Hash types 0x02, 0x03, 0x81 to 0x83, an explicit 0x00, an empty signature and S + 2 bytes ending 0x01 are refused (`CARRIER.SIGHASH`); SIGHASH\_ALL is valid |
| `8.8 challenge carrier checks` | The same hash types in a committed carrier, S + 2 aside (`CHAL.CARRIER_SIGHASH`); another party's P2MR output declared (`CHAL.CARRIER_LEAF`); the carrier's amount declared one sat more in the anchored leaf (`CHAL.CARRIER_SIGNATURE`); a prevout other than the anchored one (`ANCHOR.LEAF_MISMATCH`) |
| `8.8 largest carrier witness` | A 6,000-byte bundle with a 5,778-byte stateless SIGHASH\_ALL signature is valid |
| `8.8 predicate execution` | The key reaching `OP_CHECKSIGVERIFY` through `OP_SWAP` does not qualify; only an executed qualifying check sets the record; a leaf that fails after one is invalid |
| `8.8 activation: …` (three) | Where Hashstone is inactive, where ES8 is scheduled but Hashstone is not, and where Hashstone is active but ES8 is not: no ES8 rule applies; a broken SHRINCS signature is invalid only where Hashstone is active; value is still conserved |
| `8.8 activation height` | ES8 applies from the first height at which both deployments are active |

Scenario parameters gain two fields, `hashstone_h` and `es8_h`, recorded only when not 0; absent, each is 0, so both deployments are active from height 0. ES8 is in force at a height h only if h is at least both.

The pre-fork verdict now also rejects a transaction whose outputs are worth more than its inputs, as Bitcoin's `CheckTxInputs` does. Four attempts earlier in the file, all invalid under ES8, change their `pre_fork_rules` from accepted to rejected: in `byte_identical_outputs_from_two_escrows`, the two `change_list` scenarios on an out-of-range list and an empty one, and `reason_chal_other_ec_input`. No other byte of those scenarios changes.

## Bundle size (revision 8.7)

Two scenarios, whose names begin `8.7 bundle size`, test the 6,000-byte bundle limit (ES8 §6). The first makes E5 spends of U whose bundles are 5,778, 5,779 and 6,000 bytes, all valid, and 6,001 bytes, rejected with `EV.BUNDLE_SIZE` as a single violation. The size is set by padding the one entry's destination, a script led by `OP_RETURN`, which has no escrow form and is valid to create, so nothing else differs between the attempts. It also has a 6,001-byte bundle with a wrong tag, which breaks two rules and is not single-violation, and a 6,000-byte bundle whose entry has kind 0x7f, rejected as `EV.KIND`. The second anchors a rescue through a commitment transaction with a 6,000-byte extra output, so its E1 entry is too large for a direct spend (`EV.BUNDLE_SIZE`). The owner then spends U as E5 to her own destination and challenges that escrow with the same evidence, which is valid, because escrow evidence is not in the bundle.

## Scenario format

```
{ "name": str, "note": str,
  "params": { "T": int | null, "W": int, "k": int, "d": int },
  "funding": [ { "txid": hex (display order), "vout": int, "amount": int, "spk": hex } ],
  "steps": [ step, ... ] }
```

`T` null means the trigger is the first canary header plus `d` (ES0), and then `d` is at least 1 (ES8 §7, revision 8.6). `W` and `k` are plain non-negative integers and are not limited to 32 bits: scenario `reason_alloc_reescrow_height_range` uses W = 2³², so an implementation must not store them in a 32-bit type. When `T` is a number, `d` is unused and is ignored; the fixed-height scenarios record it as 0. Funded coins exist in the
UTXO set before the first block, at height 0. The chain starts empty: the first block is height 0.

Each step is one of:

- `{"empty_blocks": n}`: connect n blocks with no transactions and no canary.
- `{"block": B, "height": h}`: connect block B at height h. Every transaction in `B.txs` is
  validated in order and applied (inputs removed, outputs added at height h). The recorded blocks
  are all valid.
- `{"reorg": {"disconnect": n, "connect": [B, ...]}, "height_after": h}`: remove the last n
  blocks, then connect the given blocks. Implementations may simply rebuild from the funding and
  the surviving blocks; the result must be the same.
- `{"attempt": label, "height": h, "tx": hex, "txid": hex, "expect": "valid" | "invalid", ...}`:
  validate `tx` as if it were the first transaction of a block at height h (the next block).
  Nothing is applied. A valid attempt records `fee`; an invalid one records `reason`, `message`
  and `single_violation`.

A block B is `{"txs": [hex], "commit_txs": [hex], "canary": bool}`. The vectors use a simplified
block, not Bitcoin's: there is no coinbase; `commit_txs` are commitment transactions whose inputs
are not modelled and are never validated; the header's merkle root is the Bitcoin merkle root
(double SHA-256, duplicating the last node on odd levels) over the txids of `commit_txs` followed by
`txs`, in that order; an empty block's root is 32 zero bytes. `canary` marks a header carrying the
canary (ES0). Anchor proofs in the transactions refer to these roots.

## Keys

`keys` gives the private keys behind the coins, so signatures can be checked and, if wanted,
reproduced. ECDSA signatures use RFC 6979 nonces as libsecp256k1 computes them and are low-S;
BIP340 signatures use 32 zero bytes of auxiliary randomness. Reproducing signatures is optional;
verifying them is not.
