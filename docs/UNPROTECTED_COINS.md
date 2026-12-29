# ES8 position note: a combined treatment of unprotected coins

Position note, 29 December 2026, draft 2 (accepted after two reviews). Not part of the specification. It brings together rules ES8 already has (revision 8.5.2) and two open design questions (docs/TIME\_GRADED\_SHARE.md and docs/SETTLEMENT\_CAP.md) into one treatment, and names the one decision the combination leaves open.

## 1. Who holds the unprotected coins

Figures are from the census at block 981,699 (Delving 3834) and the per-output bounds in SETTLEMENT\_CAP.md §4.

- **Coins at keys already revealed on chain: 5.46M BTC.** 3.60M BTC were exposed by a past spend, from active and reused addresses, and 1.86M BTC by their output type, 1.69M BTC of it bare P2PK.
- **Coins behind hashes whose keys have never appeared: about 14.67M BTC.** They are safe from a key-breaking attacker until the owner's own spend reveals the key.
- **The old cohort: 2.02M BTC in exposed outputs ten years old or older,** mostly 50 BTC early coinbase outputs. Only 139k–246k BTC of it is in outputs above 50 BTC. A large share may belong to one holder: reconstructions of the Patoshi mining pattern attribute about 22,000 early blocks, roughly 1.1M BTC originally mined, to a single miner, with about 1.02M BTC estimated unspent in September 2026, about 20,400 outputs at 50 BTC each.
- **The large-output tail is mostly younger.** 1.75M–2.99M BTC of exposed value is in outputs above 100 BTC, but only 89k–203k BTC of that is ten years or older. These outputs were created by owners who controlled their keys at the time, but their present ownership, control and liveness cannot be inferred from output age.

These describe two different problems. Owners who can still act need a way to keep their coins without racing a thief. Coins whose owner will never claim them, lost or dormant, need a rule for what a claimant without evidence receives and how fast. No single mechanism serves both, and the chain cannot tell which coins belong to which group: output age shows who held a key when an output was created, not who holds it now.

## 2. Layer one: owners who can act

ES8 already provides this layer; nothing here changes it.

- **Migration before the trigger** takes a coin out of the problem entirely.
- **Pre-trigger evidence (E1).** A rescue signed by U and anchored on chain before the trigger spends the coin in full after it, and wins any challenge against an escrow. It cannot be made after the trigger by someone who breaks the key then, because its anchor must lie below T.
- **Post-trigger commitments (E3).** An owner who prepared nothing can commit to a signed spend after the trigger and spend once the commitment is k blocks deep. The earlier eligible bound has priority, and a thief must break a key before he can commit to spending it (SPEC\_ES.md). For keys never revealed, the commitment hides the key until the spend.
- **Recovery keys (E2, PACT).** Reserved until the post-quantum recovery-key scheme is chosen.

The cap and the share below do not apply to E1. E3 escrows are settled like any other escrow, because the protocol cannot tell a prompt owner from a prompt thief.

## 3. Layer two: claims without pre-trigger evidence

Every post-trigger spend without E1 evidence goes into escrow and settles to its creator after W blocks unless displaced (ES8 §7–§9). Two open design questions would change what settlement pays and how fast.

- **The time-graded share** (TIME\_GRADED\_SHARE.md) pays the destination a share of the escrowed amount that rises with time since the trigger, and burns the rest. It lowers the value of early theft.
- **The settlement cap** (SETTLEMENT\_CAP.md) limits the total value settled out of escrow in each block to C, counting E's full amount, including any portion burned under the time-graded share. With option 1, one oversized escrow may settle alone in a block. At C = 50 BTC it bounds most of the old cohort's value, and the Patoshi outputs would settle at most one per block, about 20,400 blocks or roughly 142 days for all of them. It does not bound the large-output tail, which is mostly younger; whether those owners can still act through layer one cannot be told from the chain.

Because the cap counts E's full amount, it limits what leaves escrow, including the burned part, and stays independent of the share's schedule (SETTLEMENT\_CAP.md §3).

## 4. The open decision: is an evidence-free claim ever paid in full?

As drafted, the share rises to 100% at the end of its ramp. The combination then slows theft but does not limit it: a lone, patient attacker who breaks the keys of coins nobody else claims still receives them in full, later and more slowly. For the old cohort that could be most of 2.02M BTC, including the Patoshi coins.

Three positions:

1. **No ceiling.** The share reaches 100%. ES8 never permanently reduces any claim. Theft of unclaimed coins is delayed by the ramp and throttled by the cap, not reduced.
2. **A permanent ceiling.** Settlements of classes 0x03, 0x05 and 0x13 never pay more than a fixed share s\_max of the escrowed amount, and the rest is burned. Through the evidence-free settlement pathway, a patient attacker's take from unclaimed coins is at most s\_max of their value; E1 and a covert pre-trigger break remain outside that limit (§5). The schedule converges to s\_max rather than reaching 10,000 basis points and being cut afterwards:

   f\_bps(Δ) = min(s\_max, s₀ + ⌊(s\_max − s₀) × Δ / L⌋), with 0 ≤ s₀ ≤ s\_max ≤ 10,000,

   using the notation of TIME\_GRADED\_SHARE.md §6. Its full-share exception (§5 of that note) becomes a maximum-share exception: once the schedule reaches s\_max, the claimant receives s\_max of the amount even where the minimum-payout rule would otherwise burn it, and never 100%.

   **Who bears the cost.** Every claim settled through escrow is cut, including an owner's successful E3 claim: an owner who is not a thief and establishes a valid claim still loses 1 − s\_max of its value, permanently. The choice is therefore not between protecting lost coins and punishing thieves. It is between preserving full recovery for every owner who can establish an eligible claim, and limiting the eventual extraction available through evidence-free claims, even when the claimant is the legitimate owner.
3. **A freeze, for comparison** (BIP-361). Legacy spends are disabled after a sunset, apart from an optional later recovery by zero-knowledge proof of the seed. An attacker receives nothing; an owner who did not migrate receives nothing without that recovery.

Position 2 lies between the other two. It never makes a coin unspendable, and it limits what a thief can extract through settlement by a constant the protocol fixes. Its cost falls on owners who did not migrate or prepare evidence before the trigger. The argument that they had time to do so holds only if deployment gives them a real multi-year window between activation and any trigger; if the trigger can fire soon after activation, or unexpectedly, the fairness case changes materially. Which position is right is a judgement about property and theft, not a technical result, and this note does not settle it. It does show that among the mechanisms ES8 has, the ceiling is the only one that changes how much of the unclaimed supply a patient thief ends up with.

## 5. What the combination does not do

- **A covert break before the trigger.** Someone who breaks keys before T and anchors E1 evidence then is exempt from both the share and the cap. This residue is common to every part of ES8.
- **Censorship.** Sustained exclusion by miners can block an owner's challenge or delay a settlement indefinitely (docs/FEASIBILITY.md models censorship of challenges).
- **The first-spend race for live but unprepared owners of exposed keys.** Against a thief holding only E5 evidence, such an owner must win the first spend after the trigger or commit early enough for an eligible bound (TIME\_GRADED\_SHARE.md §8).
- **Large escrows above C under option 1.** These settle through the exception. Under option 2 they would drain at up to C per block; partial settlement is deferred to a separate design study and is not part of this combination.

## 6. Next steps

1. Build a combined scenario model before choosing a position. An initial grid: C of 10, 50 and 100 BTC; maximum share of 25%, 50%, 75% and 100%; ramps of one, two and five years; a starting share of zero and one non-zero alternative; owner behaviour that is immediate, delayed, by E3 commitment, or absent; attacker behaviour that is immediate, competing, patient, or concentrated. Include the Patoshi concentration case and a large-output case. For each scenario report separately the maximum value leaving escrow per block, what a patient attacker ultimately receives, what an owner making an E3 claim recovers, and what remains unrecovered or burned. The aim is to show who bears the cost under each policy, not to optimise one number.

   The model should also: treat owners who can act (migrating, holding E1 evidence, committing by E3, racing, or claiming late) and holdings with no effective owner response (lost, dormant, abandoned, or owners who simply do not act) as scenario assumptions, since the chain cannot identify them; separate an owner's nominal entitlement from the amount actually recovered after bound priority, competing commitments, challenges and settlement capacity; test activation-to-trigger intervals of one, three, five and ten years, because the ceiling's fairness case depends on the warning owners actually get; model the three positions of §4 as separate architectures, with the freeze including its recovery route and the owners who cannot use it, rather than treating 100% as one more ceiling value; and include a baseline with no capacity pressure, so that the share's effect can be separated from the cap's. The share is graded at g, the escrow's creation height for E5 or the declared bound for E3 and 0x13, both fixed before settlement (TIME\_GRADED\_SHARE.md §4), so waiting in the cap's queue does not raise a claimant's share; the model must keep that property.
2. Decide among the positions in §4, and if position 2, choose s\_max.
3. Only then write consensus rules for the share, the ceiling and the cap, with vectors and differential tests.

## 7. Credits

The aggregate cap follows overdoingism (Delving 4062); per-block P2PK limits appear earlier in Hourglass, Hourglass V2 and PWLR. A fixed split for quantum claimants was suggested by Nadav Ivgi (bitcoindev, April 2025). The freeze is BIP-361 (Lopp et al.). Prior work on the share is set out in TIME\_GRADED\_SHARE.md §9.
