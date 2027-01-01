# ES8 position note: a combined treatment of unprotected coins

Position note, 29 December 2026, draft 3.5. Not part of the specification. Draft 2 brought together the rules ES8 already has (revision 8.5.2) and two open design questions (docs/TIME\_GRADED\_SHARE.md and docs/SETTLEMENT\_CAP.md), and named the one decision the combination left open. Draft 3 takes that decision, using the scenario model in `model/` (drafts 1 to 10.3).

**Position.** ES8's base rules, with the settlement cap of SETTLEMENT\_CAP.md under option 1 at C = 50 BTC. There is no time-graded share and no ceiling. Every winning claim is settled in full under ES8's evidence and priority rules. The cap governs the pace of ordinary escrow settlement, subject to a one-escrow exception for inputs larger than C. It does not cover E1 spends, challenges or other inputs, so it is not a limit on all value moving after the trigger.

## 1. Who holds the unprotected coins

Figures are from the census at block 981,699 (Delving 3834; docs/CENSUS\_REFERENCE.md), its per-key dump of outputs ten years or older (`model/census_b4/`), and the per-output bounds in SETTLEMENT\_CAP.md §4.

- **Coins at keys already revealed on chain: 5.46M BTC.** An output counts as exposed when its public key is already known from the chain, by one of two routes. Its output type can show the key (bare P2PK, Taproot, bare multisig), or the key can have appeared in an earlier spend from any address of that key. The census reports 3.60M BTC exposed by a past spend, from active and reused addresses, and 1.86M BTC by output type, 1.69M BTC of it bare P2PK. The two figures sum to the 5.46M total.
- **Coins behind hashes whose keys have never appeared: about 14.67M BTC.** They are safe from a key-breaking attacker until the owner's own spend reveals the key.
- **The old cohort: 2,023,598.79 BTC at 1,881,058 exposed keys ten years old or older.**
  - Value is concentrated in a few keys. 34,345 keys of 50 BTC or more hold 94.3% of the cohort's value, and the 1.84M keys under 10 BTC hold 3.3%.
  - 33,232 P2PK keys hold exactly one 50 BTC output each, 1,661,600 BTC in all. Reconstructions of the Patoshi mining pattern attribute about 22,000 early blocks, roughly 1.1M BTC originally mined, to a single miner, with about 1.02M BTC estimated unspent in September 2026, about 20,400 of those outputs. The census cannot tell which keys they are.
  - The largest keys in the cohort are reused P2PKH addresses holding many outputs. The largest holds 31,000 BTC in 43 outputs, and the 35 keys above 1,000 BTC hold 100,775 BTC. The largest key with a single output holds 3,233 BTC. Because the census reports each key's total rather than the size of each output, it cannot establish the largest individual output among keys with several outputs.
- **The large-output tail is mostly younger.** 1.75M–2.99M BTC of exposed value is in outputs above 100 BTC, but only 89k–203k BTC of that is ten years or older. These outputs were created by owners who controlled their keys at the time, but their present ownership, control and liveness cannot be inferred from output age.

These describe two different problems. Owners who can still act need a way to keep their coins without racing a thief. Coins whose owner will never claim them, lost or dormant, need a rule for what a claimant without evidence receives and how fast. The chain cannot tell which coins belong to which group: output age shows who held a key when an output was created, not who holds it now.

## 2. Layer one: owners who can act

ES8 already provides this layer; nothing here changes it.

- **Migration before the trigger** takes a coin out of the problem entirely.
- **Pre-trigger evidence (E1).** A rescue signed by U and anchored on chain before the trigger spends the coin in full after it, and wins any challenge against an escrow. It cannot be made after the trigger by someone who breaks the key then, because its anchor must lie below T.
- **Post-trigger commitments (E3).** An owner who prepared nothing can commit to a signed spend after the trigger and spend once the commitment is k blocks deep. The earlier eligible bound has priority, and a thief must break a key before he can commit to spending it (SPEC\_ES.md). For keys never revealed, the commitment hides the key until the spend.
- **Recovery keys (E2, PACT).** Reserved until the post-quantum recovery-key scheme is chosen.

The cap does not apply to E1. E3 escrows are settled like any other escrow, because the protocol cannot tell a prompt owner from a prompt thief.

## 3. Layer two: claims without pre-trigger evidence

Every post-trigger spend without E1 evidence goes into escrow. Unless displaced, the escrow settles in full after W blocks to the destination D\_s committed in its descriptor (ES8 §7–§9).

**The settlement cap** (SETTLEMENT\_CAP.md) limits the value of settlement inputs in each block to C = 50 BTC. Under option 1, a block whose settlement inputs exceed C may hold exactly one settlement input, so an escrow larger than C settles alone in its own block. The cap is therefore a limit on ordinary settlement throughput with a one-escrow exception, not a strict bound on value per block.
- At C = 50 BTC the Patoshi outputs would settle at most one per block, about 20,400 blocks or roughly 142 days for all of them.
- In the model on the census cohort, the cap cuts the busiest settlement day from up to about 108,000 BTC to 30,000–60,000 BTC. The range depends on how a key's value is split across its outputs, which the census does not record.
- Under the base rules, escrows above 50 BTC wait up to 11 days, in either queue order and for every output split modelled. The longer delays in `model/DRAFT10_3.md`, up to 63 days, arise only under a share or ceiling, which makes attackers hold escrows back and release them together (table below). The two queue orders are deterministic bounds, not predictions of miner ordering.
- One block can still carry a whole large escrow. That is 3,233 BTC for the largest key with a single output. The model's figure of up to 27,900 BTC assumes most of the largest key's value sits in one output; it is a concentrated-output scenario, not a census observation.
- The cap changes settlement timing and concentration, but not who is paid or how much, in any modelled case, and it never delays the last settlement. It does not impose a strict bound on value per block or per day.

The longest wait past settlement height for escrows above 50 BTC under the cap, in days, across the modelled settings, is shown below. The source is `model/draft10_3.csv`, rows with `cap` 50.0, column `big_key_max_delay`.

| Policy | Output split | Break-order queue | Smallest-first queue |
| --- | --- | --- | --- |
| Base rules (this position) | even | 0–11 | 0–11 |
| Base rules (this position) | skewed | 0–5 | 0–5 |
| Base rules (this position) | concentrated | 0–3 | 0–3 |
| Share, no ceiling | even | 8–20 | 8–63 |
| Share, no ceiling | skewed | 4–14 | 4–57 |
| Share, no ceiling | concentrated | 2–12 | 2–55 |
| Ceiling of 50% | even | 8–20 | 8–63 |
| Ceiling of 50% | skewed | 4–14 | 4–57 |
| Ceiling of 50% | concentrated | 2–12 | 2–55 |

Whether a slower release reduces the harm of theft is a separate question. It may reduce immediate market impact, and it may give exchanges, custodians and others more time to respond. Neither effect is measured here. A congested settlement queue also delays honest owners' escrows. The cap is kept as a guard against a sudden release, without assuming that benefit.

## 4. The decision: claims are paid in full

Draft 2 left one question open: is an evidence-free claim ever paid in full? It set out three positions, no ceiling, a permanent ceiling s\_max on what escrow settlements pay, and a freeze for comparison (BIP-361). The scenario model was built to show who bears the cost under each. Its results on the census's old cohort (`model/DRAFT10_3.md`), with 5% to 20% of keys assumed to have a living owner who acts on the trigger, are as follows.

- **Living owners do best under the base rules, in every case modelled.** They recover 100% of their coins if attacks begin some years after the trigger. If attacks begin at once, they recover 82% to 91% on average over random owner placements. The base rules beat the alternatives in all 900 placements and settings tested, by at least 36 percentage points.
- **The time-graded share protects no one.** A patient attacker waits for the ramp to top out and takes the same amount as with no share. Living owners' early claims are graded at the start of the ramp, so under a share they recover 19% to 23% on average, and under a ceiling of 50% about 2%. The share is therefore not adopted.
- **Only a ceiling or a freeze reduces what an attacker takes.** Under the base rules, a patient attacker who breaks the keys of coins nobody claims takes about 1.78M–1.96M BTC of the old cohort in the model, at full value.
  - A ceiling cuts that take in proportion and burns the rest. Its cost falls on every owner who claims through escrow, since the protocol cannot tell their claims from a thief's.
  - A freeze gives the attacker nothing only if its sunset falls before attacks begin, and owners who had not migrated by then recover nothing beyond any seed-proof route.

ES8 takes the position that every winning claim is settled in full under its evidence and priority rules. The alternatives all decide, at activation, that some owners' coins are worth less or nothing, and the owners they penalise are those who act only after the trigger, whom the protocol cannot distinguish from thieves. Draft 2 called the choice a judgement about property and theft, not a technical result. This position makes no such judgement. The rule that whoever proves control of a key may spend it continues, with ES8's evidence classes deciding priority between competing claims.

**What the position does not guarantee.** The finding that living owners do best under the base rules is conditional on the model's assumptions about how owners respond. It does not mean every living owner is protected. An owner who has neither migrated nor prepared E1 evidence must still win priority after the trigger. Against a thief holding only E5 evidence, that owner must win the first spend or commit early enough for an eligible bound (TIME\_GRADED\_SHARE.md §8). Under the model's assumption that the attacker breaks the largest keys first and is ready at the trigger, the largest keys are reached on the first day. That is a modelled ordering, not a prediction of actual attack timing. The figures above model only owners who act on the trigger itself. Owners who act only on the first theft they see are a different population, and for them the attacker can delay that theft by committing silently. In the wallet-level model, owners' recovery under the base rules then falls at 10 keys a day from 52.4% to 0% when none act on the trigger and to 40.4% when half do, and against that attacker a freeze recovers at least as much for owners in every setting modelled, by up to 8.5 points (`model/DRAFT11.md`, held-out seeds). In the model, the trigger is the only warning an attacker cannot delay. The cap gives such an owner no protected waiting period in which to establish priority. Against an escrow of class 0x05, the class a spend without evidence (E5) creates, a challenger with E3 evidence must have a bound at or below e − k, where e is the height at which the escrow was created, and every challenge must come before the settlement height s = e + W (ES8 §7). Both limits are fixed when the escrow is created. Under the cap's baseline reading, the challenge window still closes at s however long the escrow then waits (SETTLEMENT\_CAP.md §6), so settlement capacity and claim priority are separate.

**The price, stated openly.** A patient attacker can collect most of the dormant old cohort, including the Patoshi coins, at full value. Option 1 spreads settlement over time and limits ordinary throughput, but it does not reduce the attacker's final entitlement under the winning-claim rules.

## 5. What this position does not do

- **It does not reduce what a patient attacker collects** from coins nobody claims. Only a ceiling or a freeze would, at the costs set out in §4.
- **It does not protect the largest keys after the trigger.** Their owners must migrate or prepare E1 evidence before the trigger (§4). No option modelled protects them afterwards.
- **A covert break before the trigger.** Someone who breaks keys before T and anchors E1 evidence then is exempt from the cap. This residue is common to every part of ES8.
- **Censorship.** Sustained exclusion by miners can block an owner's challenge or delay a settlement indefinitely (docs/FEASIBILITY.md models censorship of challenges).
- **The first-spend race for live but unprepared owners of exposed keys** (§4).
- **It does not bound value per block.** Large escrows settle through option 1's exception. A strict bound would need option 2, partial settlement, which is deferred to a separate design study (SETTLEMENT\_CAP.md §11). Ordinary inputs, challenges and E1 spends are outside the cap.

## 6. Next steps

The work continues on three tracks.

**Consensus rules for the cap.**
1. Settle the cap's open questions (SETTLEMENT\_CAP.md §9).
2. Write its consensus rules under option 1 from the definitions in §8, with the treatment of oversized inputs and the block accounting stated exactly.
3. Add the tests of §10, with vectors and differential tests.
4. Mark TIME\_GRADED\_SHARE.md as considered and not adopted, keeping it as the record of the design and of the reasons.

**Economic effectiveness.** None of these bears on the position as stated. Each is to be studied with explicit assumptions.
1. Whether intervention during the settlement delay can change what an attacker extracts.
2. Market impact, modelled separately from extraction, on the assumption that the attacker sells.
3. How much the cap delays honest owners' E3 claims during a sustained attack.
4. Fast attack rates other than 100 keys a day, including rates above 144 a day, staged bursts and mixed strategies.
5. A living-owner probability that varies with key size, and a flat ceiling without a ramp, for the record of the alternatives.

**Evidence and census.**
1. Verify against the census tool's source whether the 3.60M BTC exposed by a past spend excludes every coin counted in the 1.86M BTC exposed by output type, at the key level as well as per output. The note states only that the figures sum to the total.
2. Repeat the census in January with a per-output size summary, so that how the cap packs large keys rests on observed output sizes rather than assumed splits.
3. Reassess the large-key and Patoshi estimates against that census.

## 7. Credits

The aggregate cap follows overdoingism (Delving 4062); per-block P2PK limits appear earlier in Hourglass, Hourglass V2 and PWLR. A fixed split for quantum claimants was suggested by Nadav Ivgi (bitcoindev, April 2025). The freeze is BIP-361 (Lopp et al.). Prior work on the share is set out in TIME\_GRADED\_SHARE.md §9.
