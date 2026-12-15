# Draft, held: a bounded release for coins that bring no evidence

**Status: held. Not part of revision 8.5, and not part of the per-pair E1 draft (ES8 §19) it is built on.** Published for review on request (Delving 3637). The rule is off unless `Params.N` is set, so nothing else in the prototype changes.

## The known conflict, first

**A release orphans the owner's rescue.** A release moves a protected coin to a new outpoint, and an owner's pre-trigger rescue, whether a whole-transaction E1 or a per-pair E1 (§19), signs the old outpoint. A thief who releases even part of the coin at the trigger therefore makes that rescue unusable. Without the rule, the same thief's spend would be an E5 escrow, which the rescue can challenge for the whole window. As written, the rule trades the owner's challenge window for a rate limit. `test_finding_a_release_orphans_the_owners_rescue` records this, and `test_control_the_same_rescue_settles_when_no_release_came_first` is its control.

Two directions could keep the destination fixed without a new signature from the owner. Neither is implemented here:

- **(a)** Send the released amount to an escrow that can be challenged within the window, as E5 does today, and let a successor refer to its original outpoint, so that a rescue of U can reclaim the successor chain.
- **(b)** Let E1 evidence for U spend any successor of U.

Both need state or rules that this draft does not have. Neither yet prevents a second claim, since a release can repeat in each period.

## The rule (Faycal's candidate `Pair`)

Source: `FF-GardenFn/shrincs-plus-research`, `proposal/background/migration/rate-limit` at `70f3021`. Its two exhaustive models were rerun here before implementing, and both searches match their records. This is an independent implementation written from that page, not a port of its code.

- **Enabling.** The rule is on when `Params.N` is set; `N` and `Params.P` must be positive integers (a Boolean is not accepted as one), and other values are rejected when `Params` is created. Periods are `P` blocks long, aligned to T: period(h) = floor((h − T) / P).
- **What N does and does not guarantee.** N sets the per-period cap ceil(V/N). It is not a minimum number of periods: when the cap rounds up, a coin can be emptied in fewer than N periods (V = 4, N = 3: a cap of 2, so two periods). The fastest exit is ceil(V / ceil(V/N)) periods, which is at most N. Because periods are aligned, two allowances can also fall in two consecutive blocks, one on each side of a period boundary.
- **Protected coins.** An *original* is an elliptic-curve coin confirmed before T. Its cap is ceil(V/N), derived from its own amount, so nothing is marked at activation. A *successor* carries the cap it inherited. After T, a protected coin may be spent only by an E1 rescue (whole-transaction or pair) or by a bundle entry of kind **`EV_RELEASE` = 0x06** with an empty payload. A protected coin's E5 or E3 entry is refused, because either would escrow the whole coin and bypass the limit.
- **A release at input position i:**
  - **The successor.** It is output i if that output has the identical script; its value is c. If not, there is no successor and c = 0.
  - **The loss.** The loss x − c must be positive and at most the cap. Only the loss counts as free value, so it pays for every output and fee that other inputs do not cover.
  - **Timing.** The coin's birth period must be strictly earlier than the current period. An original counts as born in period −1.
  - **The cap.** The successor is created with the old cap. A successor's output cannot also be named as another coin's escrow output.
- **Other inputs stay ordinary.** A carrier is counted once and never enlarges a cap.

The kind was 0x04 in the first version of this draft. 0x04 is now per-pair E1's `EV_PAIR`, so the release is 0x06. 0x05 is avoided so it is not confused with the escrow class 0x05.

## Tests and mutations

`test_draft_release.py` has 30 tests:

- **Faycal's counterexample traces:** `A`, `F0`, `Back`, `Waive`, `Paper`, `Key` and `C0`, each refused, and the `Pair` trace admitted.
- **The rounding bound:** a key's release per period exceeds its own ceiling by less than one unit per output, checked on 20,000 random cases.
- **Aligned periods:** two allowances in two consecutive blocks, which his page also notes.
- **The remaining rules:** refusal of E5 and, separately, of an anchored E3 for protected coins (with the same E3 spend accepted when the rule is off), rejection of a non-positive, non-integer or Boolean `N` or `P`, a coin emptied in fewer than N periods when its cap rounds up, the successor and escrow guard, the rule being unavailable before T, ordinary post-trigger coins being unprotected, and the rule being off by default.
- **The finding** and its control.

`mutate_es8.py` adds fourteen mutations for the rule, and all are killed. In this branch `sh run_all.sh` gives 413 tests passing (with the real-node results file present), 33/33 model and 110/110 prototype mutations killed, and both vector files regenerated byte-identical. The published vectors and the pair vectors are unchanged.

## What this does not show

- It is a model of the rule, not a check of Bitcoin Core behaviour. Signatures are P2PK and P2PKH only.
- Amounts are test-sized. There is no relay or policy.
- Directions (a) and (b) above are not implemented.
