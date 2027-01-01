# Scenario model: unprotected coins under ES8 positions and a freeze

Results note, 29 December 2026, draft 6. Draft 5 was accepted as the baseline after five reviews; draft 6 changes only the freeze's seed-proof fraction. Companion to docs/UNPROTECTED\_COINS.md §6. Not part of the specification. Code: `model/scenario_model.py`; tests: `model/test_scenario_model.py` (29 hand-checkable cases, including the priority, challenge-timing and freeze rules); full output: `model/results.csv`, 11,200 rows.

Changes in draft 6:
- The freeze's baseline seed-proof recovery fraction is 25%, down from 50%. Only freeze runs with a trigger at or after the sunset change: 32 of 11,200 rows. The 50% results are kept in `model/results_zk50.csv` for comparison, and SENSITIVITY.md compares 10%, 25%, 50% and 90%.

Changes in draft 5:
- The freeze comparator now distinguishes attacker types. Draft 4 treated immediate, e3\_early and patient identically under the freeze, so its patient-attacker comparison in §6 mixed a waiting ES8 attacker with a non-waiting freeze attacker. §6 now compares each policy against its rational attacker and shows both attacker types in full.

Changes in draft 4:
- The freeze comparator now gives exact ties to the attacker, as the ES8 resolver does. Draft 3 gave them to the owner.
- Under the freeze, a watching owner moves at the day-365 fallback. A freeze has no commitments or escrow, and a spend before the sunset is final at once, so there is nothing for a watcher to react to in time; draft 3 wrongly treated the watcher as a day-7 spender there.

Changes in draft 3:
- A challenge is now tested at the challenger's actual spend, which must come before the settlement height. Draft 2 tested the commitment day plus k, and accepted a challenge 363 days after an escrow had become settleable; its test passed because of that defect, and its statement about deferred committers was not established.
- A fifth owner behaviour, e3\_watch, commits early and challenges only when a thief's escrow appears.

Changes in draft 2:
- ES8's priority rules replace "first claim wins".
- The share's grading height is separated from escrow creation.
- Attackers are split by evidence class.
- A variant that exempts E3 from the share is added.
- With no cap, the per-block figure is now reported as not applicable. Draft 1 wrongly compared a daily total with a block figure.

## 1. What is modelled

**Policies.**

| Label | Rule |
| --- | --- |
| es8\_today | ES8 revision 8.5.2: escrow and W, no share, no cap |
| no\_ceiling | Time-graded share rising to 100%, remainder burned |
| ceiling\_75 / \_50 / \_25 | Share rising to s\_max = 75%, 50% or 25%, never above |
| no\_ceiling\_e3\_exempt | As no\_ceiling, but escrows held by E3 evidence (classes 0x03 and 0x13) are paid in full |
| freeze | BIP-361-style: legacy spending open until a sunset 5 years after activation, then frozen; owners who had acted recover a fixed fraction later by seed proof (25% baseline) |

Each share policy is run with no cap and with C = 10, 50 and 100 BTC (option 1), ramps L of one, two and five years, and starting shares s₀ of 0 and 20%.

**Coins.**
- **patoshi:** 20,400 outputs of 50 BTC, with no owner response.
- **large:** 1,000 outputs of 1,000 BTC, 80% held by owners who can act.
- **both:** the two together, sharing the cap.

**Owners who can act.** A share p(I) = 1 − e^(−I/3 years) has migrated or holds E1 evidence by the trigger, where I is the time from activation to the trigger (one, three, five or ten years). They recover in full. The rest split evenly into five behaviours: an E5 spend at day 1 (race); an E3 commitment at day 7, spent k blocks later; e3\_watch, an E3 commitment at day 7 spent only one day after an attacker's escrow appears, or at day 365 if none does; an E3 commitment at day 365 (delayed); and no action.

**Attackers.** Keys are broken at a constant rate, largest coins first, from the trigger: 100 keys a day (10 and 1,000 in the sensitivity runs). For scale, one re-costing of 2026's published attack circuits on a common fault-tolerant model (Karagiannis, arXiv:2612.44965, December 2026) gives expected times of about 8 to 40 minutes per key for the single-run circuits on its densest stack at a physical error rate of 10⁻³, on roughly 530,000 to 770,000 physical qubits, so one such machine would break about 35 to 175 keys a day. The rates modelled here correspond roughly to a fraction of one early machine (10 a day), about one machine (100) and several machines (1,000). The paper makes no timeline forecast, and its times exclude the algorithm's own failure rate. Four types:
- **immediate:** an E5 spend as each key is broken.
- **e3\_early:** an E3 commitment as each key is broken, spent k blocks later.
- **patient:** an E5 spend, or equivalently a late E3 commitment, at the end of the ramp.
- **competing:** two immediate attackers, each claiming at once.

This patient type does not commit early to secure priority, and the results for it should be read with that restriction.

**Priority rules** (`resolve()`, ES8 §7–§9):
- The first spend of U creates the escrow at height e, settling at s = e + W, with W = 4,032 blocks.
- Before s, an E3 actor whose commitment is eligible challenges, and the challenge counts only if the actor's actual spend confirms before s: against class 0x05, a bound at most e − k; against 0x03 or 0x13, a strictly lower bound. The challenge re-escrows with the challenger's bound and the same s.
- E5 evidence cannot challenge.
- The share is graded at e for an E5 holder and at the declared bound for an E3 holder, both fixed before settlement. Waiting in the cap's queue therefore does not raise it.
- Exact ties in time go to the attacker.

**Settlement.** Settlement runs through a daily queue of 144 blocks, with the cap counting E's full amount. The queue order is a miner-policy assumption: attacker escrows first by default, and first-in-first-out as a sensitivity run.

**The freeze.** Legacy spending before the sunset is unrestricted and final, with no escrow, share or cap, and exact ties go to the attacker. Owners spend at their behaviour's day; a watching owner has no commitment to make and no escrow to challenge, so it moves at its day-365 fallback, and only if no attacker has taken the coin first. Attackers under the freeze: immediate and competing spend as each key is broken; e3\_early has no commitment to make and is the same as immediate; patient waits until one day before the sunset and takes whatever owners have not moved by then.

**Outputs.** The maximum value settled in a block (capped runs only) and in a day; the release horizon; the days until the attacker has 90% of his proceeds; BTC to attackers, to owners, burned, and unsettled or frozen; and, for each owner behaviour, the value actually recovered beside the nominal entitlement.

## 2. What the priority rules do in these scenarios

When each actor spends k blocks after committing, an older commitment always spends first. The escrow then goes to the first spend, and later challenges are never eligible. The one exception is the k-block window: a thief who spends between an owner's commitment and that commitment's spend wins, because the owner's bound is not k blocks older than his escrow (test `test_e3_commitment_too_recent_cannot_challenge`).

Challenge displacement arises when a commitment's spend is deferred. It succeeds only if the deferred spend confirms before the escrow's settlement height. A day-7 commitment challenging a day-9 escrow at day 10 wins; the same commitment challenging at day 400 fails (tests `test_older_e3_commitment_displaces_e5_escrow` and `test_deferred_challenge_after_settlement_height_fails`).

The e3\_watch behaviour exercises this path in the main grid. In the both case at 10 keys a day with an immediate attacker, 50 of the 59 watching owners won by challenging a thief's escrow. Each recovered exactly what a prompt E3 owner did: 84.7% under es8\_today, 0.8% under no\_ceiling with s₀ = 0, and 17.6% with s₀ = 20%. A watching owner's grade is his commitment's bound whether he spends at once or challenges later, so deferring changes the path but not the amount. At 100 keys a day, both behaviours recover nothing against a fast attacker, because every targeted large coin is broken before day 7.

These conclusions hold for the strategies modelled. Other deferred strategies, such as commitments made long before any threat, or repeated challenges between several committers, are not modelled.

## 3. Coins with no owner response (patoshi case)

Trigger five years after activation, two-year ramp, s₀ = 0, C = 50 BTC, 100 keys a day. BTC to attackers, of 1.02M:

| Policy | immediate | e3\_early | patient | competing |
| --- | --- | --- | --- | --- |
| es8\_today | 1,020,000 | 1,020,000 | 1,020,000 | 1,020,000 |
| no\_ceiling | 142,463 | 142,463 | 1,020,000 | 71,206 |
| ceiling\_75 | 106,834 | 106,834 | 765,000 | 53,392 |
| ceiling\_50 | 71,206 | 71,206 | 510,000 | 35,577 |
| ceiling\_25 | 35,577 | 35,577 | 255,000 | 17,763 |
| no\_ceiling\_e3\_exempt | 142,463 | 1,020,000 | 1,020,000 | 71,206 |
| freeze | 0 | 0 | 0 | 0 |

- **ES8 without a share pays the first attacker everything,** delayed by W.
- **The share defeats hurried attackers, not a patient one.** The patient type waits for the end of the ramp and takes the full amount, about 2.5 years after the trigger.
- **A ceiling is the only lever on the patient type.** It pays exactly s\_max.
- **Exempting E3 from the share defeats the share.** An attacker who commits by E3 as he breaks each key takes the full value at once. The protocol cannot tell an owner's E3 claim from a thief's, so it cannot treat owners' E3 claims more generously without treating thieves' alike.
- **The freeze pays nothing here only because the trigger comes at or after its sunset.** With the trigger one year after activation, legacy spending is open for four years, and every attacker type takes all 1.02M BTC.
- **The cap changes timing only.** At C = 50 no block settles more than 50 BTC. Without a cap, the patient type's 20,400 escrows all mature on one day, 1.02M BTC; that figure is a daily total, not a block. The release horizon moves from 758 to 899 days, which is 142 days of queue.
- **A longer ramp lowers competing attackers' take.** It falls from 142,463 at one year to 71,206 at two and 28,452 at five, under no ceiling.

## 4. Coins whose owners can act (large case)

Trigger three years after activation, two-year ramp, C = 50 BTC, 100 keys a day. Value recovered by owners who had not prepared, by behaviour (nominal entitlement in brackets):

| Policy, s₀ | Attacker | E3 at day 7 | e3\_watch | E5 at day 1 | E3 at day 365 |
| --- | --- | --- | --- | --- | --- |
| es8\_today | immediate | 0% (100%) | 0% (100%) | 84.7% (100%) | 0% (100%) |
| no\_ceiling, 0 | patient | 0.9% (0.9%) | 0.9% (0.9%) | 0.1% | 50.0% (50.0%) |
| ceiling\_50, 0 | patient | 0.5% (0.5%) | 0.5% (0.5%) | 0.1% | 25.0% (25.0%) |
| no\_ceiling, 20% | patient | 20.8% (20.8%) | 20.8% (20.8%) | 20.1% | 60.0% (60.0%) |
| ceiling\_50, 20% | patient | 20.3% (20.3%) | 20.3% (20.3%) | 20.0% | 35.0% (35.0%) |
| no\_ceiling\_e3\_exempt, 0 | patient | 100% (0.9%) | 100% (0.9%) | 0.1% | 100% (50.0%) |
| no\_ceiling, 0 | immediate | 0% (0.9%) | 0% (0.9%) | 0.1% | 0% (50.0%) |
| no\_ceiling, 20% | immediate | 0% (20.8%) | 0% (20.8%) | 17.0% | 0% (60.0%) |

Owners who had migrated or held E1 evidence, 63% of those who can act in this run, recovered in full under every ES8 policy. Under option 1 the cap is not a strict bound on a block in this case: each 1,000 BTC escrow settles alone in its block, so the largest block settles 1,000 BTC at C = 50.

- **The share, not the ceiling, sets an unprepared owner's recovery.** A prompt claim that wins is graded at its own height: about 1% with s₀ = 0, about 20% with s₀ = 20%. That holds whatever s\_max is, because a prompt claim is graded long before the schedule nears any ceiling. The ceiling binds only on late claims; the day-365 claim drops from 50% to 25% at s\_max = 50%.
- **Without a share, an owner who claims before the attacker keeps everything.** The day-1 E5 racers recovered 85%. The day-7 committers recovered nothing, because 100 keys a day breaks all 494 targeted large coins within about five days.
- **Nominal and actual entitlement diverge against a fast attacker.** With an immediate attacker, owners entitled to 50% at day 365 receive nothing.
- **A patient attacker leaves room for owners,** at their claims' share.

## 5. The starting share is the central dial

Raising s₀ from 0 to 20% (two-year ramp, no ceiling, C = 50):

| | s₀ = 0 | s₀ = 20% |
| --- | --- | --- |
| Unprepared owner, prompt E3 claim that wins (large, patient attacker) | 0.9% | 20.8% |
| Attacker take from patoshi coins, immediate | 142,463 | 317,960 |
| Attacker take from patoshi coins, competing | 71,206 | 260,955 |
| Attacker take from patoshi coins, patient | 1,020,000 | 1,020,000 |

The share grades an owner's prompt claim and a thief's prompt claim identically. Every point of s₀ given to a prompt honest owner is also given to every prompt thief. A ceiling acts only on the late end of the schedule. A higher s₀ acts on the early end, where unprepared owners actually claim. The two are separate decisions.

## 6. Preparation dominates

"Patient" means something different under each policy. Under a share, waiting raises the attacker's share. Under es8\_today, waiting gains nothing, so the patient type is the same as immediate. Under the freeze, waiting gains nothing and only risks owners moving first. So the rational attacker is patient under a share and immediate under es8\_today and the freeze. This holds for the owner behaviours of this section, which act on the trigger and do not react to thefts. For owners who act only on the first visible theft, a different population, an attacker who commits silently and delays his first spend does better under es8\_today and the freeze too (`model/DRAFT11.md`).

Owners' recovery against each policy's rational attacker, in BTC of the 800,000 BTC they held (large case, two-year ramp, s₀ = 0, C = 50):

| Trigger after activation | es8\_today (immediate) | no\_ceiling (patient) | ceiling\_50 (patient) | freeze (immediate) |
| --- | --- | --- | --- | --- |
| 1 year | 349,000 | 286,334 | 256,650 | 338,000 |
| 3 years | 556,000 | 536,698 | 521,340 | 556,000 |
| 5 years | 672,000 | 664,618 | 656,805 | 679,250 |
| 10 years | 774,000 | 774,122 | 772,560 | 777,000 |

Against the rational attacker, the warning period moves owners' recovery by about 425,000–516,000 BTC. The choice among policies moves it by about 90,000 BTC at a one-year warning, and by about 4,000 BTC at ten years.

Both attacker types in full:

| Trigger | Attacker | es8\_today | no\_ceiling | ceiling\_50 | freeze |
| --- | --- | --- | --- | --- | --- |
| 1 year | immediate | 349,000 | 227,347 | 227,168 | 338,000 |
| 1 year | patient | 349,000 | 286,334 | 256,650 | 686,000 |
| 3 years | immediate | 556,000 | 506,065 | 506,030 | 556,000 |
| 3 years | patient | 556,000 | 536,698 | 521,340 | 742,000 |
| 5 years | immediate | 672,000 | 649,030 | 649,014 | 679,250 |
| 5 years | patient | 672,000 | 664,618 | 656,805 | 679,250 |
| 10 years | immediate | 774,000 | 771,004 | 771,002 | 777,000 |
| 10 years | patient | 774,000 | 774,122 | 772,560 | 777,000 |

- **A freeze attacker who waits for the sunset lets every acting owner move first.** That is why the freeze's patient figures are high at one and three years. It is not a rational strategy under a freeze, and is shown only for completeness. It also assumes the attacker breaks keys early and withholds the spends until just before the sunset, which is a scenario assumption used as a stress test, not an observed attacker strategy.
- **The freeze recovers less than es8\_today at a one-year warning against an immediate attacker,** because a watching owner has no commitment to rely on under a freeze.
- **At five and ten years the freeze recovers slightly more than es8\_today,** because a trigger at or after the sunset leaves every unprepared owner the seed-proof fraction instead of exposing the coin. At 25% the margin is small: 679,250 against 672,000 BTC at five years and 777,000 against 774,000 at ten. At 50% it was 709,500 and 783,000. The ranking at long warnings rests on this fraction (SENSITIVITY.md §3.3).
- **Under a share, an immediate attacker claims while the share is low.** Owners who claim later than him lose the coin, and the burned remainder is lost to everyone. That is why the share policies recover less than es8\_today against an immediate attacker.

These figures depend on the assumed adoption curve p(I) and on the 25% seed-proof fraction. SENSITIVITY.md varies them: preparation dominates in 80 of 108 assumption combinations, failing mainly against slow attackers (10 keys a day), where owners win most races and the policy choice matters about as much as the warning period.

## 7. Other sensitivities

- **The attack rate interacts with the share.** In the both case with competing attackers and no ceiling, attackers received 684,749 BTC at 10 keys a day, 75,385 at 100 and 7,480 at 1,000: slower breaking means later claims and a higher share. Under es8\_today they received 1.37M to 1.51M at every rate.
- **Queue order made no difference in these runs.** Owners' claims never coincided with heavy attacker settlement: a fast attacker had already taken the coins, and a patient one settles at the end of the ramp, after owners' escrows have cleared. Contention between owners and attackers for settlement capacity is possible in principle, and is not excluded by these runs.

## 8. What the results say

1. **ES8 without a share leaves coins with no owner response to the first attacker,** delayed by W.
2. **The share defeats hurried and competing attackers but not a patient one.** With s₀ = 0, it also takes almost all of every prompt, legitimate claim by an unprepared owner.
3. **A ceiling is what limits the patient attacker, to exactly s\_max.** Its extra cost to owners falls on late claims.
4. **E3 claims cannot be exempted from the share without defeating it.**
5. **The starting share trades prompt owners' recovery against prompt thieves' proceeds one for one,** and does not affect the patient attacker.
6. **A freeze protects coins with no owner response only if the trigger comes after its sunset.**
7. **The cap bounds per-block release and extends horizons by the queue time,** without changing who receives what in these runs.
8. **The warning period matters more than any policy parameter** for owners who can act, when attackers are fast enough to take unprepared owners' coins first; against slow attackers the two matter about equally (SENSITIVITY.md §3.1).

For the package, this suggests the decision is not one ceiling value but two parameters with different victims. s₀ decides what prompt claimants receive, owners and thieves alike. s\_max decides what late claimants receive, including the patient thief.

## 9. Assumptions and limits

- **Stylised populations, not the census distribution.** The owner/no-response split, the 80% in the large case and p(I) with τ = 3 years are scenario assumptions, not observations.
- **Strategies.** Actors who commit spend k blocks later, except e3\_watch owners, who react one day after a thief's escrow appears. The patient type does not secure priority early. Repeated challenges among several committers, censorship and reorganisations are not modelled. Exact ties go to the attacker.
- **The attacker** breaks keys at a constant rate, largest first, with no hardware cost, fees or risk.
- **Fees** are not modelled; queue order is a miner-policy assumption.
- **The minimum payout** of TIME\_GRADED\_SHARE.md §5 is not modelled. It is unlikely to matter for 50 and 1,000 BTC outputs, and would for small outputs.
- **Granularity.** Days, with 144 blocks a day and first-fit packing of each block.
- **The freeze.** The five-year sunset approximates BIP-361's phases; the 25% seed-proof recovery (50% in draft 5) is a scenario assumption, not a property of BIP-361. Freeze attacker types are defined for the freeze itself (§1), not imported from ES8.
- **The patoshi case** assumes no owner response for all 20,400 outputs.

## 10. Reproducing

```
python3 -I model/test_scenario_model.py
python3 -I model/scenario_model.py model/results.csv
```

The scripts import each other as `scenario_model`, so run them from the repository with the files under their `model/` names.

The grid takes about four minutes. Every table above is a filter of `model/results.csv`.
