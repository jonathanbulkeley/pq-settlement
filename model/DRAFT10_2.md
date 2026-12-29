# Draft 10.2: the census's ten-year cohort, key by key

Status: draft 10.2, for review. Code `draft10_2_studies.py`. Inputs are in `census_b4/`. Outputs are
`draft10_2.csv` (225 rows), `draft10_2_remainder.csv` and `draft10_2_owner_losses.csv`. Tests are in
`test_scenario_model.py` (59 pass). Drafts 10 and 10.1 are kept unchanged, and they and every earlier
output regenerate byte for byte.

## What changed from draft 10.1

Draft 10.1 simulated a synthetic population of 1.86M BTC in outputs. The review found that this did
not reconcile to the census's ten-year band (2,023,598.79 BTC), that the 13,000 other 50 BTC
outputs were not sourced, and that it treated each output as its own key. Draft 10.2 replaces the
population with the census's own per-key dump of band b4 at block 981,699.

**Inputs.** Two extracts of `addr981699_b4.tsv` were taken on the census VM on 29 December 2026.
Neither contains key hex.
- `b4_bins.tsv` holds every key in the band, binned by class, output count (1, 2–10, 11 or more) and
  amount. The extract's total line reports 1,881,058 keys, 6,317,500 outputs and 2,023,598.79043454 BTC.
- `b4_top150.tsv` holds the 150 largest keys exactly (class, outputs, amount).

**Population.**
- The 150 largest keys are exact. Every other key takes its bin's mean amount, with the bin's outputs
  split as evenly as whole numbers allow. The loader checks every mean against its bin's bounds.
- The population reconciles to the dump in keys and outputs exactly, and in BTC to within 0.02 BTC,
  which is the bins' two-decimal rounding.
- Keys of 1 BTC or more are simulated. That is 50,982 keys, 486,542 outputs and 1,995,707 BTC, or
  98.6% of the band.
- The 1,830,076 keys under 1 BTC hold 27,892 BTC. They are ranked after the simulated keys, and the
  run reports only how much of them the attacker can reach.

**Keys, not outputs.** The attacker breaks keys, and one break takes every output under the key.
For settlement, each key's amount is split evenly across its outputs, which settle as separate
inputs. That even split is an assumption, since the dump gives each key's total, not each output's
size.

**Patoshi.** 20,400 of the 33,232 single-output 50 BTC P2PK keys are marked as Patoshi, with no
owner response. The figure comes from Bitquery's estimate of 1.02M BTC unspent on 1 September 2026.
It is a dated external estimate, not a measurement from the census, and the dump cannot tell those
keys apart from other early coinbase keys.

**Queue orders.** Same-day settlement in the attacker's break order and in smallest-first order are
deterministic bounds. They are not Bitcoin miner ordering rules, since real selection depends on
arrival, fees and mempool policy.

The rest of the set-up is as in draft 10.1. The attack rate is 0, 1 or 10 keys a day for four years
and 100 keys a day from year five, breaking the biggest keys first. The living-owner fractions are
5%, 10% or 20%. Responses use deterministic exponential quantiles with a 30-day mean, and no owner
migrates before the trigger. The policy set and the attacker's choice between burst and insured are
also unchanged.

## What the census shows about the cohort

- **Keys of 50 BTC or more.** 34,345 keys of 50 BTC or more hold 1,908,199 BTC, which is 94.3% of the
  band. The 1.84M keys under 10 BTC hold 67,303 BTC, or 3.3%.
- **Single-output 50 BTC keys.** 33,232 P2PK keys hold one 50 BTC output each, 1,661,600 BTC in all.
  Taking out the 20,400 Patoshi estimate leaves 12,832.
- **The largest keys are reused P2PKH addresses.** The largest key holds 31,000.06 BTC in 43 outputs.
  The 35 keys above 1,000 BTC hold 100,775 BTC. All of them are P2PKH except the 3,233 BTC P2PK key,
  and most hold several outputs.
- **The largest single-output key** in the band holds 3,233.17 BTC. That is the band's figure. The
  census's largest single-output key overall holds 23,866.33 BTC and is younger.
- **The gap draft 10.1 left out.** Beyond the 50 BTC coinbase keys, 1,092 keys of 50 BTC or more hold
  about 245,200 BTC across about 48,800 outputs. Draft 10.1 modelled 190,000 BTC as 1,500 keys of one
  output each, and left out the keys under 50 BTC, about 115,400 BTC.

## Results

The table shows the 10% living-owner case without the cap.

| Slow phase | Policy | Attacker BTC | Living owners recover | Burned | Frozen |
|---|---|---|---|---|---|
| 0 a day, then 100 | ES8 without a share | 1,872,599 | 100% | 0 | 0 |
| 0 a day, then 100 | share, no ceiling | 1,872,599 | 3.0% | 119,355 | 0 |
| 0 a day, then 100 | share, s₀ 20% | 1,872,599 | 22.4% | 95,485 | 0 |
| 0 a day, then 100 | ceiling 75% | 1,404,450 | 2.3% | 588,444 | 0 |
| 0 a day, then 100 | ceiling 50% | 936,300 | 1.5% | 1,057,533 | 0 |
| 0 a day, then 100 | ceiling 25% | 468,150 | 0.8% | 1,526,623 | 0 |
| 0 a day, then 100 | freeze, sunset at the trigger | 0 | 25.0% | 0 | 1,964,930 |
| 0 a day, then 100 | freeze, sunset two years after | 0 | 100% | 0 | 1,872,599 |
| 10 a day, then 100 | ES8 without a share | 1,915,455 | 65.2% | 0 | 0 |
| 10 a day, then 100 | share, s₀ 20% | 1,881,291 | 15.1% | 95,838 | 0 |
| 10 a day, then 100 | ceiling 50% | 936,381 | 1.3% | 1,057,754 | 0 |
| 10 a day, then 100 | freeze, sunset two years after | 548,647 | 65.2% | 0 | 1,366,757 |

Under ES8 without a share, the attacker has taken the following by the end of each year.

| Slow phase | Year 1 | Year 2 | Year 3 | Year 4 | Year 5 | Year 6 |
|---|---|---|---|---|---|---|
| 0 a day, then 100 | 0 | 0 | 0 | 0 | 1,764k | 1,872k |
| 1 a day, then 100 | 183k | 212k | 229k | 247k | 1,845k | 1,907k |
| 10 a day, then 100 | 352k | 534k | 717k | 899k | 1,909k | 1,915k |

Living owners' losses under ES8 without a share (`draft10_2_owner_losses.csv`) are as follows.

| Living owners | Slow phase | Recover | Recover, largest key excluded |
|---|---|---|---|
| 5% | 0 a day | 100% | 100% |
| 5% | 1 a day | 59.4% | 100% |
| 5% | 10 a day | 52.5% | 88.3% |
| 10% | 1 a day | 71.5% | 95.6% |
| 10% | 10 a day | 65.2% | 87.1% |
| 20% | 1 a day | 81.6% | 95.1% |
| 20% | 10 a day | 74.3% | 86.7% |

The settlement cap's effect on the peak day, across all living-owner fractions, is as follows.

| Policy | Slow phase | Peak day, no cap | Peak day, cap | Longest delay for keys above 50 BTC |
|---|---|---|---|---|
| ES8 without a share | 0 a day | 91,558 to 107,589 | 30,179 to 36,281 | 9 to 11 days |
| ES8 without a share | 1 or 10 a day | 31,000 to 41,616 | 31,000 | 0 to 5 days |
| any share or ceiling | 1 a day | 159,666 to 188,406 | 30,179 to 36,281 | 15 to 17 days |
| any share or ceiling | 10 a day | 484,615 to 516,112 | 30,179 to 36,281 | 17 to 20 days in break order, 60 to 63 smallest first |

## Findings

1. **For the dormant coins, the ceiling or the freeze still sets the attacker's take.** The share
   alone leaves the attacker about the same as no share at all, 1.78M to 1.93M BTC across the
   settings. A ceiling cuts that take in proportion and burns the rest.
2. **Living owners still do best under ES8 without a share, but the largest keys are at risk from the
   first day of attack.** Under every share they recover 0.5% to 22.8%. Without a share they recover
   100% when attacks start in year five, and 52.5% to 81.6% when they start at once.
   - Most of that loss is one key. The even spacing of living owners always marks the largest key,
     31,000 BTC, as living. Its response time is day 0.0, the day the attacker breaks it, and the
     attacker wins the tie.
   - With that key excluded, living owners recover 86.7% to 100%, close to draft 10.1.
   - A biggest-first attacker reaches the largest keys within days, so an owner of a very large key
     who has not migrated before the trigger is likely to lose it.
3. **The slow phase mainly changes timing.** The attacker's final take moves by about 2% to 3% (for
   example, 1,872,599 to 1,915,455 BTC at 10% living owners). Between 0.94M and 1.81M BTC moves in
   year five alone.
4. **The cap binds without a share, unlike in draft 10.1.** The largest keys hold many outputs, so 100
   keys a day releases up to 20,203 outputs and about 108,000 BTC in a day.
   - At C = 50 BTC the cap cuts the peak day to 30,000–36,000 BTC under every policy, with or without
     a share.
   - It cannot go below 31,000 BTC. The largest key's 43 outputs average 721 BTC, so each one exceeds
     the cap and settles alone in its own block, and all 43 settle on the same day.
   - Keys above 50 BTC are held back by up to 20 days in break order, and up to 63 days if the
     smallest settle first.
   - The cap changes no amounts and never delays the last settlement day in any setting.
5. **The freeze protects both groups only if its sunset falls after the owners act and before the
   attacks start.**
   - Attacks before the sunset take the largest keys first. That is 199,711 to 219,337 BTC at 1 key a
     day and 540,442 to 552,373 BTC at 10 keys a day, against 120,023 to 136,349 and 459,511 to 475,326 BTC in draft 10.1.
   - With the sunset at the trigger, living owners who had not migrated keep only the 25% recovered
     by seed proof.
6. **The small keys are mostly reached by value, not by count.** By year 10 the attacker reaches
   168,018 to 182,618 of the 1.83M keys under 1 BTC, but those hold 24,491 to 24,975 of their
   27,892 BTC. By year 20 he reaches 26,936 to 26,951 BTC. That is an upper bound on what the
   remainder can lose, since it ignores living owners there.

## Answer to the question

On the census's own cohort, "ES8 base rules plus a ceiling decision" still holds after attacks
accelerate. The base rules serve living owners and the share does not. For the dormant coins, the
outcome is set by the ceiling, or by a freeze, chosen at activation.

Draft 10.2 adds two points. The cap binds in ordinary operation, not only after bursts. And the
owners of the largest keys, the reused P2PKH addresses, cannot rely on racing a biggest-first
attacker, because he reaches them within days.

## Limits

- **The 150 largest keys are exact.** Every other key takes its bin's mean.
- **Output sizes** within a key are split evenly. That split decides how the cap packs a key's outputs.
- **Model assumptions.** The living-owner fractions, the 30-day response, the rates and the even
  spacing of living owners through the size order are assumptions.
- **The largest key's outcome** depends on whether it has a living owner and how fast that owner acts.
  The owner-loss table shows the case with and without it.
- **Patoshi and the other 50 BTC keys.** Breaking Patoshi before other 50 BTC keys makes living owners
  of those keys safer than a random order would.
- **No pre-trigger migration.** That makes the freeze with its sunset at the trigger look worse than
  it would with migration, and the freeze result should not be generalised to an owner population
  that had years of warning.
- **The fast rate** of 100 keys a day is not varied.
- **Open from draft 9.1.** Mixed attacker strategies, staged bursts, and commitment cost and
  visibility remain open, for draft 9.2.
