# Draft 10.3: block-level settlement, owner placement and output sizes

Status: draft 10.3, for review. Code `draft10_3_studies.py`. Outputs are `draft10_3.csv` (666 rows),
`draft10_3_owner_random.csv` (2,700 rows), `draft10_3_owner_random_summary.csv` and
`draft10_3_remainder.csv`. Tests are in `test_scenario_model.py` (65 pass).

`scenario_model.settle` gains an optional `stats` argument that records the most blocks used on any
day. With the argument left out it behaves exactly as before: every earlier output regenerates byte
for byte, drafts 10.2's three CSVs included. With the stress placement and even split, draft 10.3
reproduces all 225 of draft 10.2's rows with no differences.

Draft 10.3 keeps draft 10.2's population, attacker and policies. It answers the review of 10.2 on
five points.

## 1. What the cap is

The model implements option 1 of `docs/SETTLEMENT_CAP.md` exactly as that note defines it.
Settlement inputs are packed into blocks up to C = 50 BTC. A block whose settlement inputs exceed C
may hold exactly one settlement input, so an input larger than C settles alone in its own block.
Each day has 144 blocks.

C is therefore a packing threshold with a one-input exception, not a hard bound on the value
settled per block or per day. SETTLEMENT_CAP.md says the same: under option 1 "the rule is a cap on
ordinary settlement throughput with a one-escrow exception, not a strict bound on value released per
block". A strict bound would need option 2, partial settlement, which remains a separate design
study.

**Block metrics.** Each capped row now reports the most blocks used on any day, the largest block
value, the largest daily value and the most outputs on any day.
- Across all 432 capped rows, no day uses more than 144 blocks. The code asserts this in every capped
  run, and the tests check it on the full population under both queue orders and all three output
  splits.
- The largest block holds 3,233.17 BTC under the even split. That is the largest single-output key,
  alone in its block. It rises to 15,500 BTC under the skewed split and 27,900 BTC under the
  concentrated split, where it is the largest output of the 31,000 BTC key.

## 2. Living-owner placement

Draft 10.2's even spacing always made the largest key, 31,000 BTC, a living owner. Draft 10.3 runs
three placements.
- **Stress** is draft 10.2's placement, kept as a stress case.
- **Midpoint** offsets the spacing by half a step, so the largest key is dormant.
- **Random** draws 100 seeded placements, each a random choice of living keys and a random
  assignment of the response times.

Living owners' recovery under ES8 without a share is as follows.

| Living owners | Slow phase | Stress | Midpoint | Random mean | Random 5th to 95th percentile |
|---|---|---|---|---|---|
| 5% | 0 a day | 100% | 100% | 100% | 100% to 100% |
| 5% | 1 a day | 59.4% | 100% | 91.2% | 59.0% to 100% |
| 5% | 10 a day | 52.5% | 90.0% | 83.6% | 54.1% to 93.7% |
| 10% | 0 a day | 100% | 100% | 100% | 100% to 100% |
| 10% | 1 a day | 71.5% | 96.4% | 90.8% | 71.2% to 99.4% |
| 10% | 10 a day | 65.2% | 88.5% | 82.5% | 63.7% to 91.0% |
| 20% | 0 a day | 100% | 100% | 100% | 100% to 100% |
| 20% | 1 a day | 81.6% | 95.8% | 91.3% | 79.6% to 98.4% |
| 20% | 10 a day | 74.3% | 87.7% | 83.0% | 71.9% to 89.7% |

Under random placement, mean recovery under the share with s₀ of 20% is 19.1% to 23.3%, and under
the 50% ceiling 1.6% to 2.1%.

**ES8 without a share is best for living owners in every case.** That holds in all 900 combinations
of seed and setting, by at least 36 percentage points over the share.

**The largest key is lost whenever its owner is living and attacks start at once.** The earlier
explanation, that the attacker wins a tie, was too narrow.
- At any non-zero slow rate the attacker breaks the top-ranked key on day 0. A living owner of that
  key loses it whatever their response time, unless they acted before the trigger.
- Random placement makes the largest key living in about as many seeds as the living fraction (7, 13
  and 20 of 100).
- In those seeds, mean recovery with slow attacks is 52.3% to 81.2%. In the others it is 85.2% to
  93.9%.

This rests on two assumptions. The attacker is ready at the trigger, and no owner migrates before
it.

## 3. Output sizes within a key

The dump gives each key's total and output count, not its output sizes. Draft 10.3 runs every capped
case under three splits, in both queue orders.
- **Even** is draft 10.2's split.
- **Skewed** makes each output half the one before.
- **Concentrated** gives one output 90% and splits the rest evenly.

| Split | Largest block | Peak day, cap | Longest delay for keys above 50 BTC |
|---|---|---|---|
| even | 3,233 | 30,179 to 36,281 | 20 days in break order, 63 smallest first |
| skewed | 15,500 | 31,000 to 59,663 | 14 days in break order, 57 smallest first |
| concentrated | 27,900 | 31,000 to 59,725 | 12 days in break order, 55 smallest first |

Without the cap the peak day is 31,000 to 545,779 BTC. Uneven splits put more value into single
oversized inputs, which pass through the exception, so the capped peak day rises to about 60,000
BTC. The cap still never delays the last settlement day, in any of the 54 settings compared, and it
changes no amounts.

## 4. Keys under 1 BTC

The 1,830,076 keys under 1 BTC, holding 27,892 BTC, are not part of the settlement simulation. They
are ranked after the simulated keys, and the run reports only what the attacker can reach. Draft
10.2's figure is relabelled a bin-mean estimate. Draft 10.3 adds a strict upper bound, which gives
the keys reached the largest values the bins allow: each key at most its bin's upper limit, and each
bin at most its total.

| Slow phase | Year | Keys reached | Bin-mean estimate | Upper bound |
|---|---|---|---|---|
| 0 or 1 a day | 10 | 168,018 to 169,478 | 24,491 to 24,539 | 27,468 to 27,482 |
| 10 a day | 10 | 182,618 | 24,975 | 27,614 |
| any | 20 | 533,018 to 547,618 | 26,936 to 26,951 | 27,892 |

Both ignore living owners in the remainder.

## 5. Wording

- **The 1,092 keys.** The bin "exact50xn" holds keys whose amount is exactly 50 BTC times their
  output count. The dump has no coinbase field. The 1,092 keys are therefore the keys of 50 BTC or
  more beyond the 33,232 P2PK and 21 P2PKH keys holding exactly 50 BTC per output. In the model the
  21 P2PKH keys are ordinary keys, eligible for living owners.
- **Patoshi** remains a proxy. It is 20,400 of the 33,232 single-output 50 BTC P2PK keys, taken from
  Bitquery's dated estimate. The census cannot identify those keys.

## Findings

1. **The cap is option 1, and it behaves as the spec says.**
   - It holds every day to 144 blocks and cuts the peak day from up to 546,000 BTC to 30,000–60,000
     BTC.
   - It does not bound value per block. One input can carry 3,233 BTC, or up to 27,900 BTC under the
     concentrated split.
   - It changes timing only.
2. **For the dormant coins, the ceiling or the freeze still sets the attacker's take.** Placement and
   splits do not change this.
3. **Living owners do best under ES8 without a share in every placement and seed.**
   - The headline 52% to 82% was the stress case.
   - Under random placement the mean is 82.5% to 91.3% when attacks start at once, and 100% when they
     start in year five.
4. **An owner of one of the very largest keys who has not migrated before the trigger loses it to a
   biggest-first attacker who is ready at the trigger.** No policy here protects that owner after the
   trigger.

## Answer to the question

"ES8 base rules plus a ceiling decision" holds across placements and output splits. The cap,
being option 1, limits ordinary throughput and smooths bursts but not the largest inputs. A strict
bound on value per block would need option 2.

## Limits

- **Census inputs.** The 150 largest keys are exact. Every other key takes its bin's mean, and output
  sizes within a key are the three splits above.
- **Model assumptions.** The living-owner fractions, the 30-day response, the rates and an attacker
  ready at the trigger are assumptions. No owner migrates before the trigger.
- **Settlement order.** The two queue orders are deterministic bounds, not miner rules.
- **The fast rate** of 100 keys a day is not varied.
- **Open from draft 9.1.** Mixed attacker strategies, staged bursts, and commitment cost and
  visibility remain open, for draft 9.2.
- **Regeneration.** `draft10_3.csv` and the random-placement files come from the full run. The later
  fix to the remainder bound touched only `remainder_reach` and `write_remainder`, and the remainder
  file was regenerated with it.
