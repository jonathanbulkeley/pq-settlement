# ES8 design note: a per-block cap on escrow settlements

Design note, 29 December 2026 (draft 3, after three reviews; frozen as the current design note). Not part of the specification: ES8 §15 would list it as an open design question. References are to ES8.md at revision 8.5.2.

## 1. The gap it closes

ES8 sends every post-trigger elliptic-curve spend without pre-trigger evidence into an escrow, and the escrow settles to its destination D\_s at height s, W blocks after it was created, unless an eligible challenge displaces it first (§7, §8). That delays each claim but bounds nothing in aggregate. If many keys are broken in a short period, every escrow created in that period reaches its settlement height within the same short period, W blocks later, and nothing limits the total value released to claimants the protocol cannot distinguish from thieves.

The census at block 981,699 puts about 5.46M BTC at keys already revealed on chain, about 2.02M BTC of it in outputs older than ten years (Delving 3834). Those are the amounts a fast break could put into escrow, and later into settlement, in a few weeks.

## 2. The proposal in one paragraph

In each block, the sum of the amounts paid out by escrow settlements (spends of E under §8 step 2, for classes 0x03, 0x05 and 0x13) may not exceed a fixed constant C. The check reads only the block being validated: for each settlement input, the node already has E's amount from the descriptor it verifies (§8 step 1), and it sums those amounts across the block. No state is carried between blocks, in the same way as the block weight and signature-operation limits. Challenges are not counted, E1 spends of U are not counted, and spends of post-quantum outputs are outside ES8 and not counted.

**What it bounds, and what it does not.** The cap limits the rate at which value leaves escrow through settlement. It does not limit every post-trigger release: E1 evidence, in a challenge or a direct spend of U, moves coins without using settlement capacity (§3). Nor does it limit anything that happens to coins after they settle, such as later transfers or sales. It is a limit on one on-chain pathway, not a market-wide control.

The idea of bounding the network-wide total rather than each output was set out by overdoingism in Delving 4062, for exposed-key outputs generally. Per-block limits on P2PK spending already appear in Hourglass and Hourglass V2 (Hunter Beast and Michael Casey; one output and 1 BTC per block) and in PWLR (Doug Ellsley; an initial cap of 1 BTC per block). This note applies the aggregate form to ES8's escrow settlements only.

## 3. What is counted, and why there

- **Settlements, not escrow creation.** Escrow creation already holds the coin for W blocks and can be challenged. Value reaches a claimant only at settlement, so that is where market impact happens and where the cap belongs. Capping creation instead would delay owners' E3 spends as well, and would let a thief who fills the cap early block other claims from entering escrow at all.
- **Challenges are exempt.** An owner reclaims through a challenge, not a settlement. A challenge with E1 evidence is final and uncapped. An E3 challenge creates a 0x13 re-escrow, which is capped when it settles.
- **E1 is exempt, both as a direct spend of U and in a challenge.** E1 evidence is anchored before the trigger and signed SIGHASH\_ALL by U (§7, §8), so after the trigger it cannot be created by someone who breaks the key then. The exemption is open only to someone who broke the key covertly before the trigger and anchored evidence at that time; that residue is the same in every part of ES8 and is not changed by the cap.
- **E3 and E5 settlements are capped alike.** The protocol cannot tell an owner who committed promptly after the trigger from a thief who did the same once he had broken the key (SPEC\_ES.md, on E3 priority). Owners who prepared nothing before the trigger therefore wait in the same queue as thieves.
- **The amount counted is E's amount.** A settlement fixes one required pair, (E's amount, D\_s) (§9), and its fee comes from other inputs. That is the baseline. If the time-graded share (docs/TIME\_GRADED\_SHARE.md) were also adopted, the two measures would differ: E's amount limits the total value released from escrow, while the amount paid to D\_s limits the value delivered to claimants, since the burned part reaches no one. Which to count depends on which of those is the security objective, and that would be a separate decision with its own amendment, not a consequence of adopting the share.

## 4. Coins larger than C

ES8 settles an escrow whole: E's value equals U's amount (§4), and a settlement pays all of it to D\_s. Under a plain per-block sum, an escrow larger than C could never settle, which turns the cap into a freeze for every coin above it. That would contradict the reason ES8 does not freeze. Three options:

1. **An oversized settlement alone in its block.** A block whose counted settlement inputs sum to more than C is valid only if it contains exactly one counted settlement input. That input's amount may exceed C; no other settlement input is allowed anywhere in the block, including in the same transaction. Ordinary inputs, challenges and direct E1 spends are unaffected. The unit is the settlement input, not the transaction, as in §8. This keeps the rule block-local and changes no output form. The per-block bound becomes C or one escrow, whichever is larger, so the aggregate is no longer bounded by value: a chain of large coins can still settle one per block. Under option 1 the rule is a cap on ordinary settlement throughput with a one-escrow exception, not a strict bound on value released per block, and it has to be modelled separately from a strict cap; how much it weakens the bound depends on the tail of large exposed outputs.
2. **Partial settlement.** A settlement of an escrow larger than C pays at most C to D\_s and creates a new escrow-form output for the remainder, with the same U fields, D\_s and bound, and settlement height h + 1. This keeps the aggregate bound exact but breaks the invariant that E's value equals U's amount. The remainder's descriptor would need an explicit amount, the escrow-output accounting of §4 would need a third permitted origin, and §9's matching would need the remainder pair. It is the largest change of the three.
3. **A per-escrow ceiling on C.** Choose C at or above the largest exposed coin. This is simplest, but at current balances it makes C large enough that the bound protects little.

Options 1 and 3 keep ES8's escrow invariants and challenge rules unchanged, so they should be modelled first. Option 2 is a separate protocol extension: it needs amount accounting in the descriptor, remainder descriptors, a third origin for escrow-form outputs and a change to output matching, and it should get its own review if options 1 and 3 turn out not to give a useful bound.

**The challenge window of a remainder.** Under option 2 a remainder is created by a settlement, which is valid only at or after the parent's settlement height s, and under the baseline reading of §6 the parent can no longer be challenged at that point. A remainder that inherits the parent's closed window therefore takes nothing from owners. If challenges were kept open after s (§6, reading 2), a remainder would need its own challenge rules, and a settlement height of h + 1 would not provide them.

**What has to be measured.** The cap applies per escrow, and an escrow holds one output, so the distribution that matters is of individual exposed unspent outputs by amount: the count and total value above candidate values of C (1, 10, 50, 100 and 500 BTC), overall and for outputs older than ten years. The census summaries in Delving 3834 are aggregated per key, not per output, so this needs a separate pass over the UTXO snapshot; it has not yet been made.

## 5. What it costs

- **A scarce resource with no fairness rule.** Once more than C of settleable escrows exist at one height, the right to settle in a block becomes a second scarce resource alongside block weight. The proposal guarantees a maximum throughput. It guarantees neither fair allocation of that capacity nor a maximum time until an eligible escrow settles. A claimant whose coins cost him nothing can bid up to their full value, so an honest owner waiting on an E3 or E5 escrow may wait behind thieves. The cap protects the market, not the individual owner; owners are protected by E1 evidence, which is exempt, and by challenges, which are uncounted.
- **How long an escrow can wait.** Let V be the total value of the other settlements confirmed after an escrow reaches s and before it settles itself. Under a plain cap or option 3, every block in which it is passed over because the block is full consumes at most C of V, so it can be passed over for capacity in at most ⌈V / C⌉ blocks. This bounds capacity-induced postponements, not elapsed time: blocks with no settlements, and any delay in broadcasting or fee-bumping, add to the wait without being counted. Under option 1, each block holding a single oversized settlement is one further block in which it cannot settle, so the count of such blocks must be added. Later escrows that bid higher can join V, so the wait is not fixed in advance, but V can never exceed the escrowed supply, since each coin settles once. This bound assumes that eligible settlements are eventually included and that miners do not indefinitely exclude this escrow; a miner preferring a higher fee in one block is not exclusion, but a sustained refusal is. Under option 1 an oversized escrow additionally needs a block with no other settlement. Under sustained censorship by miners there is no bound, which is ES8's existing censorship question (docs/FEASIBILITY.md models censorship of challenges); the cap adds settlements to what can be censored but does not create the problem.
- **A miner who is also the attacker.** He can fill C with his own settlements in the blocks he mines, at no fee cost to himself. The aggregate bound still holds; what he gains is priority in the queue, not a faster total.
- **Settlement time becomes unpredictable.** Today an escrow is final at s. Under the cap, it is settleable from s but may wait an unknown number of blocks for space. Wallets and monitors would need to treat settlement as pending rather than scheduled.
- **Template building and relay.** A settlement that is valid alone can be invalid together with others, as with transactions near the signature-operation limit. Mining software must enforce the sum when building a template; mempool policy would need to tolerate settleable escrows that cannot all be mined at once. ES8's escrow outputs are not standard under today's relay policy in any case (ES8 §15; TIME\_GRADED\_SHARE.md §5), so relay policy would be set with the soft fork.

## 6. The challenge window while an escrow waits

Today a challenge is valid only at h < s and a settlement only at h ≥ s, so the two are never valid at one height (§7). Under the cap, an escrow may sit unsettled well past s. Two readings:

1. **Unchanged.** The challenge window still closes at s. The cap delays payout but gives owners no extra time. This changes no rule outside the new block check.
2. **Challenges stay open until settlement.** An escrow past s could still be challenged until a settlement of it confirms, with the first to confirm standing. Owners who find their E1 evidence late could still use it. This removes the property that a challenge and a settlement are never both valid at one height, and lets a challenger and a settler race for the same escrow at every height after s.

The baseline in this note is reading 1.

## 7. Parameter C

C is a consensus constant, like W and k. Illustrations from Delving 4062, at an average of 144 blocks a day: C = 100 BTC releases at most 14,400 BTC a day and would take about 140 days to release 2.02M BTC; C = 10 BTC releases at most 1,440 BTC a day, about 3.8 years for the same amount. These figures assume every block is filled to C and are upper bounds on release, not forecasts. A smaller C bounds release more tightly but lengthens every evidence-free owner's wait and, without option 2 in §4, freezes more coins.

## 8. Exact definitions a specification would need

- **Counted inputs.** Every input of every transaction in the block that spends an escrow of class 0x03, 0x05 or 0x13 under §8 step 2 (settlement). Each such input is counted separately, including several in one transaction.
- **Counted amount.** E's amount, as authenticated by its descriptor, which under the current rules is also the amount paid to D\_s. Adopting the time-graded share would require an explicit amendment to this definition; it must not change the cap's meaning implicitly.
- **Not counted.** Challenge inputs of any evidence kind, direct E1 spends of U, ordinary inputs, and the fee inputs of a settlement transaction.
- **Aggregation and limit.** The sum over all counted inputs in the block, in satoshis, with integers wide enough not to overflow. The block is invalid if the sum exceeds C (and, under option 1, unless it contains exactly one counted input).
- **Reorganisation.** The sum is a property of a block alone and is recomputed for every block connected; nothing is carried from one block to the next.
- **Rejection.** A block-validation failure, not a transaction failure, with a stable identifier (proposed `BLOCK.SETTLEMENT_CAP`). Every reason in §17 today is per transaction.

## 9. Open questions

1. Which treatment of coins larger than C (§4)?
2. Should challenges stay open after s while an escrow waits (§6)?
3. What value of C, given the census distribution of exposed outputs by amount?
4. With the time-graded share, should the cap count the full amount or only the amount paid to D\_s?
5. Is a cap on settlements alone sufficient, or should E1 direct spends after the trigger also count, closing the covert pre-trigger break path at the cost of capping owners who prepared?

## 10. Tests a specification would need

- A block whose settlements sum to exactly C (valid) and to C plus one satoshi (invalid), with the settlements in one transaction and spread over several.
- A single transaction with several settlement inputs whose combined amount exceeds C.
- A settlement transaction with several fee inputs, confirming that fees do not change the counted amount.
- A mixture of 0x03, 0x05 and 0x13 settlements, including several classes in one transaction.
- A block in which one transaction carries several settlement inputs and another carries a single oversized settlement, at and around the cap, under options 1 and 3, showing that batching inputs into transactions cannot bypass the block-level sum.
- A block mixing settlements with E1 and E3 challenges, and with E1 direct spends of U; only settlements count.
- A 0x13 re-escrow settling in the same block as 0x03 and 0x05 settlements.
- A coin larger than C, under whichever option of §4 is chosen: for option 1, a run of consecutive oversized settlements showing the actual maximum release rate; for option 2, its remainder chain and a challenge attempted against a remainder.
- A reorganisation across T, and reorganisations replacing a block at C with one at C plus one satoshi and the reverse.
- A sequence of blocks in which settleable value exceeds C throughout, measuring how long an honest escrow waits behind an attacker who bids higher.
- A miner-built block filled to C with its own settlements, and a template builder that drops settlements beyond C.
- The differential test against the independent Go implementation, with the rule implemented from the revised written specification rather than from the prototype, including mutated blocks near the cap.

## 11. Order of work

1. Measure the per-output distribution of exposed unspent outputs (§4).
2. Model options 1 and 3 against it, and establish whether either gives a meaningful bound.
3. Model adversarial queue behaviour: fee bidding, miner preference for its own settlements, prolonged demand above C, and censorship.
4. Only then choose C and write the consensus rule; treat option 2 as a separate extension if it is still needed.
5. Add vectors, differential tests and the real-node check once the semantics are settled.

Nothing in ES8.md, the prototype or the vectors implements this.
