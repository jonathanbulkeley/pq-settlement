# ES8 vectors: format and pass criteria (revision 8.5.2)

This kit is for writing a second, independent implementation of ES8. Work from `ES8.md` alone.
Do not read or adapt any other implementation. The kit contains:

| File | What it is |
|---|---|
| `ES8.md` | The normative byte-level specification |
| `es8_vectors.json` | The vectors described below |
| `vectors/bip341_wallet_test_vectors.json` | BIP341 reference vectors (key-path sighash) |
| `vectors/core_sighash.json` | Bitcoin Core's legacy sighash vectors |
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

Report any case where `ES8.md` and the vectors disagree. That is a specification bug, and finding
it is the point of the exercise.

The reviewer may also send a larger corpus in the same format: mutated attempts judged by another
implementation, all marked `single_violation`. There, a different outcome or fee is a finding; a
different reason on a mutant that breaks several rules is not, because the order of checks is not
normative (ES8 §17).

## Scenario format

```
{ "name": str, "note": str,
  "params": { "T": int | null, "W": int, "k": int, "d": int },
  "funding": [ { "txid": hex (display order), "vout": int, "amount": int, "spk": hex } ],
  "steps": [ step, ... ] }
```

`T` null means the trigger is the first canary header plus `d` (ES0). Funded coins exist in the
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
