# Draft, for review: escrowed releases with fixed slices

**Status: text only, not implemented.** This draft is not part of revision 8.5. It builds on the held bounded-release draft (`REMAINDER_DRAFT.md`) and on per-pair E1 (ES8 §19). It writes down direction (a) from `REMAINDER_DRAFT.md`, using the cap that Faycal calls `L`. Faycal's with-evidence model (`FF-GardenFn/shrincs-plus-research`, `proposal/background/migration/rate-limit/with-evidence`, commit `27f88e4`) found no case in range where `L+` loses more than its expected loss `e`. Bruce (bruce-104) compared `L` with the running-allowance cap `C` in his own model and reached the same preference (Delving 3637).

## What changes, and why

A release in the held draft pays its amount out at once and moves the remainder to a successor under the old script. An owner's pre-trigger rescue signs the original outpoint, so one release by someone else orphans the rescue. This draft fixes that in three ways:

- **Every release goes to an escrow.** The released amount goes to an escrow that settles to the releaser after W blocks unless it is challenged first.
- **The remainder becomes a successor in escrow form.** The successor records the original coin U and the cap, so the owner's evidence can still reach it under a soft fork.
- **Each escrow records the slice of U it holds.** A challenge pays the signed destination only the part of that slice that lies below the signed amount. The rest of the slice is fee.

The slice is fixed when the escrow is created. A challenge of one piece never changes what a challenge of another piece must pay, and nothing depends on the order in which challenges confirm. No record is shared between pieces, which keeps the property stated in the Delving 3615 post: nodes check everything from the transaction, the UTXO set and headers.

## Slices

U's value V is divided into units 0 to V − 1. A slice is a half-open range [lo, hi) with 0 ≤ lo < hi ≤ V.

- **The original U** holds [0, V).
- **A successor** holds [lo, V). It always ends at V.
- **A release of x units** from a coin holding [lo, V) creates a release escrow holding [lo, lo + x) and, if lo + x < V, a successor holding [lo + x, V).

Releases therefore always take the lowest units, and the pieces of one coin never overlap. Nodes check both new descriptors when they are created, against the coin being spent (below). That check is what establishes common origin and non-overlap, so no other record is needed.

## Descriptors

Two new escrow classes use the escrow descriptor of ES8 §4. In both, the U fields (txid, output index, amount, scriptPubKey) are U's own values, and the commit\_h field is 0.

| Class | Meaning | Fields after commit\_h | Value of the output |
| --- | --- | --- | --- |
| 0x15 | Release escrow | D\_s (compact + bytes), lo (8), hi (8) | hi − lo |
| 0x16 | Successor | cap (8), lo (8) | V − lo |

D\_s is the releaser's destination. Its position follows the existing descriptor layout, and in the table it is listed with the fields of class 0x15. All integers are little-endian. A 0x15 descriptor needs lo < hi ≤ V. A 0x16 descriptor needs 0 < lo < V and 0 < cap ≤ V.

A 0x15 escrow settles at e + W, where e is its creation height, through the settlement evidence 0x11. A 0x16 successor never settles.

## A release

A release is the bundle entry `EV_RELEASE` (0x06) at input position i. The spent coin is either U itself, confirmed before T, or a successor of U. A release is valid only if all of the following hold:

1. **Authorization.**
   - Releasing U itself: U's own signature, validated as today (ES8 §7 step 2).
   - Releasing a successor: the successor's witness carries its descriptor, which must hash to its program, and a signature by U's key. The node verifies that signature as data. The message is the legacy SIGHASH\_ALL hash of this transaction's input i, with U's recorded scriptPubKey as the script code. This is the same reading of a signature as data that §19 step 5 uses. U must be P2PK or P2PKH, as in §19.
2. **Amount and timing.** The payload carries x, out\_index and D\_s. x must be positive and at most the cap. The cap is ceil(V/N) for U, and the recorded cap for a successor. The period rule of the held draft is unchanged.
3. **The release escrow.** The output at out\_index must equal (x, the program of a 0x15 descriptor built from U's fields, D\_s, lo and lo + x). Here lo is 0 for U and the recorded lo for a successor.
4. **The successor.** If lo + x < V, output i must equal (V − lo − x, the program of a 0x16 descriptor built from U's fields, the cap and lo + x). If lo + x = V, there is no successor.
5. **No fee from the coin.** The coin funds exactly these two outputs. The release's fee comes from other inputs, as ES4 already requires of an input that escrows. A fee taken from the coin would fall outside every window, as Faycal's `I-` row shows.

A protected coin may still be spent by an E1 rescue, either whole-transaction or per-pair, while it is U itself. A successor's E5 or E3 entry is refused, as for U in the held draft.

## A challenge of a slice

The per-pair challenge 0x12 (§19) is extended to classes 0x15 and 0x16. A release escrow can be challenged only at heights h < e + W, like any escrow. A successor has no settlement height, so it can be challenged at any height. Steps 1 to 6 of §19 are unchanged. Steps 5 and 6 already use the U fields in E's descriptor, so the same anchored pair reaches every piece of U.

Steps 7 and 8 are replaced, for these two classes only, by:

7. out\_i may not have escrow form (`CHAL.E1_ESCROW`). The signed amount is v = out\_i.value, and v may not exceed V (`CHAL.OUTPUTS_EXCEED`).
8. The piece holds [lo, hi). For a successor, hi is V. The output this evidence fixes pays p = max(0, min(v, hi) − lo) to out\_i.scriptPubKey. The rest of the piece's value, (hi − lo) − p, is fee. If p is 0, the evidence fixes no output and the whole piece is fee.

For a whole-coin escrow (classes 0x03, 0x05 and 0x13), the piece is [0, V), so p = v. That is the rule §19 has today, which this draft leaves unchanged.

**The total is capped at v.** The pieces of one coin are disjoint and lie inside [0, V), so the payments to out\_i add up to at most v, whichever pieces are challenged and in whatever order. If every piece is challenged, the total is exactly min(v, V), with nothing to the releaser. A piece that settles before it is challenged is lost by exactly its own share below v.

**Bruce's example.** V = 100 and v = 75. A release of 80 creates [0, 80), and a later release of 10 creates [80, 90). A challenge of [0, 80) pays 75, with 5 to fee. A challenge of [80, 90) pays nothing, with 10 to fee, whether it is claimed first or second. The successor [90, 100) also pays nothing, with 10 to fee. The destination gets 75 in every order.

## Parameters

Faycal's model needs W ≥ k + 2, where k is the number of consecutive blocks a valid challenge can be kept out. A reorg that drops a challenge counts as keeping it out, so W must also cover the reorg depth that is expected. The loss is zero only when the evidence is included inside the first release's window.

## New rejection reasons

| Reason ID | Rule broken |
| --- | --- |
| `REL.ESCROW_OUTPUT` | The output at out\_index is not the required 0x15 escrow |
| `REL.SUCCESSOR_OUTPUT` | Output i is not the required 0x16 successor, or a successor exists when lo + x = V |
| `REL.COIN_FEE` | The coin funds anything other than the release escrow and the successor |
| `REL.SIG` | A successor's release signature does not verify against U's recorded key |
| `DESC.SLICE_RANGE` | A 0x15 or 0x16 descriptor violates its range constraints |

## Open questions

1. **E3 against pieces.** This draft refuses E3 challenges of classes 0x15 and 0x16, so only pre-trigger evidence reaches the pieces. Should a post-trigger commitment with a lower bound be able to challenge a release escrow, as it can a whole-coin escrow today?
2. **Whole-transaction E1 against pieces.** Only per-pair E1 reaches a successor or a release escrow here. A whole-transaction rescue signs U's outpoint under SIGHASH\_ALL, together with the other inputs. Should it be readable against a piece in the same way, or is per-pair E1 the only form that should reach a piece?
3. **Class numbers.** 0x15 and 0x16 are descriptor classes, not evidence kinds. They are chosen to sit beside 0x13 and to avoid 0x14 and below.

## What this draft does not do

It has no code and no tests yet. The next step, after review, is to implement it in `es8.py` with tests. The tests would cover Bruce's example in both orders, the stale-quote case under a fixed slice, a settled piece, a full challenge, a successor release signed with the wrong key, and the range checks. Mutations would remove each rule.
