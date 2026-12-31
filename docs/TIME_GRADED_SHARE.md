# ES8 design note: a time-graded settlement share

Design note, 20 December 2026. Not part of the specification. The share was considered and not adopted on 29 December 2026 (§12 summarises the results), for the reasons recorded with the scenario modelling in docs/UNPROTECTED\_COINS.md (draft 3.2), and ES8 §15 lists it as such. This note is kept as the record of the design and of its reasoning. References are to ES8.md at revision 8.5.2.

## 1. The objection it answers

The strongest objection to a no-freeze design is that it lets a thief keep coins he could not have spent before a break. ES8 gives priority to owners with evidence, but an escrow that nobody challenges settles in full to whoever created it, and nothing scales an evidence-free claimant's share by how long after the trigger the claim is made.

## 2. The proposal in one paragraph

When an escrow of class 0x05 (E5), 0x03 (E3) or 0x13 settles, its destination D\_s receives only a share f(g − T) of the escrowed amount, and the rest is paid to a fixed, provably unspendable output. T is the trigger height and g is the escrow's grading height (§4). The share rises linearly with g − T, reaching 100% after a fixed period. E1 evidence, anchored before the trigger, is untouched: a pre-signed rescue still spends the coin in full.

## 3. Why the remainder is burned

Burning removes the withheld amount from spendable supply instead of transferring it to another party. Any benefit to the remaining holders is indirect and depends on market valuation; it is not a pro-rata payment and no consensus rule guarantees it.

The alternative of paying the remainder to miners, as PWLR does, creates a direct miner reward from the withheld share. Burning avoids that specific incentive. It does not remove every incentive around timing: claimants still gain by waiting for a higher share, a miner who controls inclusion can influence an E5 escrow's creation height, censorship of an owner's challenge remains possible, and a miner holding bitcoin may still benefit indirectly from a burn.

A literal payout to all other holders would need consensus state beyond the UTXO set (a claimable pool, a balance snapshot and a record of claims), which ES8 was redesigned to avoid.

## 4. The grading height

The share must depend on the same quantity that decides priority, and that quantity must not lie in the future.

- **E5 (class 0x05).** E5 evidence cannot challenge an escrow, so priority goes to whoever first spends U after the trigger. The grading height is the escrow's creation height e.
- **E3 and its re-escrow (classes 0x03 and 0x13).** Priority goes to the lowest eligible declared bound commit\_h, and an escrow can be created at any time after the commitment is anchored. Grading by e would let a claimant anchor early, keep priority and spend only when the share reaches 100%. So the grading height is commit\_h.

**New rule: the bound must have passed.** Today ES8 requires T ≤ a ≤ commit\_h and a ≤ h − k, but nothing stops commit\_h lying years in the future. Graded by commit\_h, a claimant could anchor just after the trigger, declare a bound five years ahead, and settle at 100% after the ordinary window. So, under this proposal, an E3 entry spending U in a block at height h is valid only if commit\_h ≤ h (proposed reason code `ALLOC.BOUND_IN_FUTURE`).

- This costs an honest wallet nothing. §12 already tells wallets to declare the tightest bound they can meet, a block or two ahead, and the spend must in any case wait until the anchor is k blocks deep.
- Every 0x13 re-escrow then satisfies the same condition without a further check. Its bound is the challenger's commit\_h, which is below the challenged escrow's bound (and, against an E5 escrow, at or below e − k). The challenged escrow's bound is at or below its own creation height under the new rule, and that is below the challenge's height. The specification should still check it explicitly when RD is built, so that the rule is locally readable and a later change to the eligibility rules cannot silently break it: the bound in RD must not exceed the height of the block that creates the re-escrow (`ALLOC.BOUND_IN_FUTURE`).
- With the rule in place, g ≤ e for every class, so no class can be graded later than the block in which its escrow was created. To receive the full share, a claimant must actually wait until the end of the schedule to create the escrow, and accept that any lower eligible bound outranks him in the meantime.

Both commit\_h (in the descriptor) and e (the escrow's coin height) are available at settlement without new state.

**Which T.** The grading calculation uses the trigger height on the active chain. When T is set by the canary as the first canary header's height c plus an offset d, and d ≥ 0, every escrow is created at or after c. A reorganisation that changes the first canary header must fork at or before c, so it also removes every escrow created after it. Any escrow recreated on the replacement chain is graded against that chain's T and its own grading height, and its share and settlement height are recalculated there. An escrow never stays in place while T moves under it. This reasoning needs d ≥ 0, which ES8 §7 does not currently state and should. It also needs no new descriptor field.

**Why the clock starts at the trigger, not at activation.** Escrows, and so shares, exist only after the trigger. A clock started at the soft fork's activation would only set the share in force when the trigger fires: with a five-year ramp and a trigger six years after activation, every claim would receive 100% from the first day of the break. Starting at the trigger gives the same protection whenever the break comes. A schedule that falls with time since activation would instead penalise owners for not migrating before a break; that is a migration deadline, close to a freeze in effect, and is not proposed here. A fixed-height T, which ES8 already allows, removes the reorganisation question entirely.

ES8 §12 already tells wallets not to treat an escrow as settled until the first canary header is deeply buried; that warning would extend to the expected share.

## 5. How settlement would change

Today a settlement fixes one required pair, (E's amount, D\_s). Under this rule:

- P = floor(amount × f\_bps(g − T) / 10,000), using integer arithmetic only.
- If P ≥ M, where M is a fixed protocol constant (a minimum payout), the settlement fixes two required pairs: (P, D\_s) and (amount − P, B), the second omitted when amount − P is zero.
- If P < M, including P = 0, the settlement fixes a single pair (amount, B): the whole amount is burned.
- **The payout threshold.** M makes the claimant's payout jump rather than rise smoothly: nothing until P reaches M, then P. For a coin smaller than M, the claimant receives nothing until the share reaches 100%, and then the whole amount. This is an economic feature of the rule, not only dust handling, and the scenario analysis should measure how many coins it affects.
- **Full-share exception.** When f\_bps(g − T) = 10,000, the settlement fixes (amount, D\_s) whatever the amount. Without this, a coin smaller than M would be burned at every point on the schedule, including after the ramp ends.
- B is one fixed script, `OP_RETURN` followed by a short fixed tag.

These pairs go into the existing output matching of §9 unchanged; each escrow's burn is matched to its own output. M is a consensus constant, not each node's local dust threshold, so every node computes the same pairs. It would be chosen with reference to the largest default dust threshold among common destination types, but it cannot guarantee that every claimant output relays under every node's policy or for every destination script. Consensus does not check whether D\_s is spendable; a claimant who names an unspendable destination burns his own share as well, which harms nobody else. A challenge is unaffected, and a successful E3 challenge creates a 0x13 re-escrow graded by the challenger's own bound.

**Relay.** A valued `OP_RETURN` output is consensus-valid and has a zero dust threshold. Since Bitcoin Core 30.0, multiple `OP_RETURN` outputs in one transaction are standard by default, with `-datacarriersize` applying to their aggregate script size, so a transaction settling several escrows can carry one burn output per escrow. Core 30 and later nodes configured with `-datacarriersize=83` may refuse a transaction whose combined data-carrier script size exceeds 83 bytes; older Core nodes and other implementations that keep the one-output rule may refuse more than one burn output. Aggregating all burns in a transaction into a single output remains an alternative for those environments, at the cost of an amendment to §9's per-escrow matching, but default Core 30 and later relay does not need it. `sendrawtransaction` and `submitpackage` refuse transactions that burn value unless the caller raises `maxburnamount` from its default of zero, and the limit applies to the transaction's total burn. More broadly, ES8's escrow outputs and carrier spends are not standard under today's relay policy at all; relay policy for settlements would be set together with the soft fork, and these notes describe current defaults only.

## 6. The schedule

Step schedules, including a reverse halving, jump at band boundaries and would bunch settlements just after each jump. A linear schedule avoids that. Exactly:

f\_bps(Δ) = min(10,000, s₀ + floor((10,000 − s₀) × Δ / L))

where Δ = g − T in blocks, s₀ is the starting share in basis points and L is the length of the ramp in blocks. With s₀ = 0 and L = 262,800 (about five years), the share is 20% after one year, 60% after three and 100% after five. These values are an illustrative baseline, not a recommendation: no cryptographic or consensus argument makes zero the right starting share or five years the right length, and five years assumes ten-minute blocks on average. A higher s₀ treats immediate claimants less harshly but gives an attacker more at once; a longer L delays a patient attacker longer but also makes owners without evidence wait longer for their full amount. Both constants would be fixed in the soft fork; changing them later would need another fork. A linear schedule still rewards waiting continuously; it only avoids a rush at a boundary. The minimum payout M still creates one discrete threshold.

**The case for a shorter ramp.** The trigger proves that a capable attacker exists. From then on, an owner without evidence must choose between waiting for a higher share, at the risk of theft, and claiming now at a low share; a long ramp prolongs that dilemma. Most of the schedule's deterrence also comes early, when breaking a key is most expensive and a low share may make theft uneconomic for most coins. Later, as the cost of breaking keys falls, even a modest share pays for stealing large coins, so a long low tail deters little while still costing honest owners. Against this, a shorter ramp lets a patient attacker reach the full share on an unclaimed coin sooner. The scenario analysis should therefore test ramps of about one, two and five years (L of about 52,560, 105,120 and 262,800 blocks).

## 7. What it does to a thief's arithmetic

A thief attacks a key only if his share is worth more than the cost of breaking it, so a share f raises the smallest coin worth stealing by a factor of 1/f. This is a fixed-cost break-even illustration, assuming the claimant receives the stated share with certainty; it does not model challenge risk, fees or the time value of delayed recovery. Using the STRAWMAN's two illustrations at $50,000 per BTC:

| Claimant share | Early hardware (about 2,800 BTC per key) | Fast hardware (about 1 BTC per key) |
| --- | --- | --- |
| 100% (no schedule) | above 2,800 BTC | above 1 BTC |
| 50% | above 5,600 BTC | above 2 BTC |
| 25% | above 11,200 BTC | above 4 BTC |
| 10% | above 28,000 BTC | above 10 BTC |
| 5% | above 56,000 BTC | above 20 BTC |

## 8. Who ends up with what

These cases are reasoned, not modelled. Competition works through two mechanisms in ES8: the race to be first to spend U after the trigger, which decides who holds an E5 escrow, and E3 priority by the lowest eligible bound, with the first confirmed challenge standing between equal bounds. A rival holding only E5 evidence cannot displace an escrow that already exists.

1. **A live owner with pre-trigger evidence** receives everything, as today.
2. **A live owner whose coin nobody else is after** can wait, creating an E5 escrow late or declaring a late bound, and receives close to 100%.
3. **A live owner whose coin a thief is after** must hold eligible priority. Against an E5 thief, that can mean winning the first-spend race, or having E1 or E2 evidence, or an E3 commitment with a bound at or below e − k, where e is the E5 escrow's creation height (impossible if the E5 escrow was created fewer than k blocks after T). Against an E3 thief, it means having E1 or E2 evidence, or securing a lower eligible bound, with confirmation order deciding equal bounds. These routes usually require preparation or early action, which gives a low share. Priority is not final when first won: a later claimant with a strictly lower eligible bound can challenge the resulting 0x13 re-escrow, until settlement, so an owner's bound must hold against every later challenge. If a rival already holds the lowest possible bound and confirms first, the owner may not be able to displace him. This is the rule's real cost, and it falls on owners of large coins who prepared nothing before the trigger.
4. **A lost coin wanted by several attackers** is decided in two stages. It first goes into the escrow created by whichever claimant's spend of U confirms. An eligible challenge can then displace that escrow: E3 evidence must meet the bound rule against the active escrow. If all rivals hold only E5 evidence, the first spend wins outright; if E3 claimants compete, the lowest bound among the eligible challenges that reach the active escrow before settlement wins, with confirmation order deciding equal bounds. An early E3 challenge does not make the outcome irrevocable. Because waiting risks losing either stage, the winner tends to act early, and most of the coin is burned. That last step is a behavioural prediction, not a property of the rules.
5. **A lost coin wanted by a single patient attacker** is taken late at a high share. The rule delays this theft by years but does not reduce it.

So the rule is a competition-dependent haircut with an escape for a patient, uncontested claimant. It caps what a thief gains wherever a rival with eligible priority, owner or thief, exists or is feared, and it makes early attacks uneconomic for all but very large keys. It does not stop a lone attacker who is willing to wait from eventually taking a coin nobody else claims.

## 9. Prior work

- **A fixed split.** Nadav Ivgi, in Jameson Lopp's thread "Against Allowing Quantum Recovery of Bitcoin" (bitcoindev, April 2025), suggested letting a quantum attacker keep a small fixed share, for example 1%, with the rest sent to outputs timelocked 10 to 100 years for future miners.
- **Rate limits.** Hourglass (April 2025) and Hourglass V2 (February 2026), by Hunter Beast and Michael Casey, limit P2PK spending to one output and 1 BTC per block. They change the rate, not what the spender receives.
- **PWLR.** Doug Ellsley's draft (bitcoindev, 6 December 2026) builds on Hourglass V2, releases coins at an initial cap of 1 BTC per block and routes the value through mining. A Delving summary describes at least three quarters going to miners, including when an owner redeems his own coins; that detail has not been checked against the draft.

This note differs in three ways: the share depends on time since the trigger, the withheld share is burned rather than paid to miners, and evidence anchored before the trigger is exempt. A search of the mailing list and press coverage found no earlier proposal combining these; Delving was not searched separately.

## 10. Objections already on record

- "Bitcoin should not have an in-protocol plunge protection mechanism, and certainly not one that artificially restricts people's ability to spend their coins" (reply to Hourglass V2, February 2026). This rule restricts nothing about when a coin may be spent; it changes what an evidence-free claimant receives.
- Special treatment of recovered coins "begins to distinguish between 'legitimate' and 'quantum-recovered'" coins (reply in the Lopp thread, April 2026). The rule makes no judgement about who is a thief. It treats every claimant the protocol cannot tell apart identically, and evidence alone decides who is exempt.
- **It is a partial loss for late owners without evidence.** Critics may call it a partial freeze or a tax. The answer is that it applies only to claims the protocol cannot distinguish from theft, that any owner can avoid it by preparing evidence before the trigger, and that the withheld amount goes to no one.

## 11. Answers from the first review, and remaining questions

Settled in the first review:

- E3 should be graded; exempting it would give a thief a full-share route through a post-trigger commitment. Owners who prepare only after the trigger are treated like any other evidence-free claimant.
- With the bound cap, choosing E5 over E3 gives no share advantage: E5 is graded at e = h and E3 at commit\_h ≤ h. E3 may give a lower share in return for bound priority.
- A third party cannot create a low-bound commitment without U's signature. ES8 requires U's signature in E1 and E3 evidence to be SIGHASH\_ALL (revision 8.5.2, `EV.U_SIGHASH`), so a signature cannot be reused with different outputs.
- A linear schedule minimises bunching.

Settled in the second review:

- The induction that every 0x13 bound is below its creation height holds, for re-escrows of E3, 0x13 and E5 escrows alike; an explicit check is added anyway.
- No other route to an early full share was found once the cap applies. Waiting until late to create an escrow remains possible; that is the intended patient-claimant escape.

Remaining questions:

1. Should burns stay one output per escrow, which Bitcoin Core 30.0 and later relay by default, or be aggregated into one output per transaction for nodes with stricter policy?
2. What value of M is appropriate?
3. Should D\_s be restricted to standard, spendable script types, which would make claimant outputs relay predictably but is a larger protocol decision?
4. Is the active-chain T at settlement acceptable, or should T be fixed in the descriptor?
5. What values of s₀ and L survive the scenario analysis in §12?

## 12. The simulation, and why the share was not adopted

The simulation this section proposed was run as the scenario model in `model/` (drafts 10 to 10.3; results in `model/DRAFT10_3.md`). It used the census's old cohort, assumed that 5% to 20% of keys have a living owner who acts on the trigger, placed those owners in a stress case, a midpoint case and 100 random arrangements, and started the share at 20%.

- A patient attacker is not affected. He waits until the ramp reaches 100% and takes the same amount as with no share.
- Living owners are hurt. Their early claims are graded at the start of the ramp, so under random placement they recover 19.1% to 23.3% on average with the share. Without it they recover 82.5% to 91.3% when attacks begin at once, and 100% when attacks begin some years after the trigger.
- ES8 without a share did better for living owners in all 900 combinations of seed and setting tested, by at least 36 percentage points.

The share therefore misses its purpose. It was meant to reduce what a thief keeps, and in the model it reduces only what honest late claimants recover. It was considered and not adopted on 29 December 2026 (`docs/UNPROTECTED_COINS.md` §4). Only a ceiling or a freeze reduces a patient attacker's take, and ES8 adopts neither. The model's assumptions and limits are stated in `model/DRAFT10_3.md`, and the plan this section originally set out remains in the repository history.
