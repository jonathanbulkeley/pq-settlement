# Draft 10.1: the old cohort against a slow, biggest-first attacker

Status: draft 10.1, for review. Code `draft10_1_studies.py`, output `draft10_1.csv` (315 rows), tests
in `test_scenario_model.py` (52 pass). Draft 10 (`draft10_studies.py`, `draft10.csv`, `DRAFT10.md`) is
kept unchanged, and it and every earlier output regenerate byte for byte.

## What changed from draft 10

1. **The tail now includes the largest output.** Draft 10 rescaled its tail to the 190,000 BTC total,
   which pulled the largest output down to 1,749 BTC. The tail is now one output of 3,233 BTC, the
   census's largest single-output key, plus 1,499 truncated-Pareto outputs from 50 BTC. Their shape
   is solved so that the 1,500 total exactly 190,000 BTC, with no rescaling. The second largest is
   2,824 BTC.
2. **Same-day escrows settle in the attacker's order.** The settlement routine breaks same-day ties
   by list position, and draft 10's list put the Patoshi coins first. Draft 10.1 orders the list by
   the attacker's break order (largest first) before settling, and reports smallest-first as the
   opposite bound.
3. **New outputs.** Each row now reports the longest delay any tail output waits past its settlement
   height, the last settlement day, and the most outputs settled in one day.
4. **Wording.** The first slow phase is labelled "0 a day, then 100", since it is a delayed attack,
   not no attack. Response times are described as deterministic exponential quantiles.

The corrections move no BTC total by more than 1,448 BTC and change no attacker strategy choice.
They change the cap findings.

## Question

The baseline takes two working assumptions.

1. The coins that matter are the old cohort, the outputs ten years or older at the trigger.
2. Attacks are slow for the first four years after the trigger, if they happen at all, and the
   attacker always breaks the largest coins first.

The rules are fixed at activation and cannot be retuned when attacks accelerate, so the run asks
whether the conclusion survives a step up in capability in year five.

## Set-up

**Coins.** The population is shaped from the census at block 981,699 (`docs/CENSUS_REFERENCE.md`).
It holds 1,860,000 BTC in 34,900 outputs.

| Group | Outputs | BTC | Owner response |
|---|---|---|---|
| Patoshi | 20,400 of 50 BTC | 1,020,000 | none |
| Other 50 BTC outputs | 13,000 | 650,000 | a living-owner fraction |
| Large tail | 1,500, from 50 to 3,233 BTC | 190,000 | a living-owner fraction |

The tail's count and total sit inside the census bounds (635 to 2,576 outputs above 50 BTC, holding
139,000 to 246,000 BTC). Its shape between 50 BTC and the largest output is an assumption.

**Living owners.** 5%, 10% or 20% of the other 50 BTC outputs and of the tail have an owner who acts
on the trigger with an E3 commitment (a spend, under the freeze). These fractions are scenario
assumptions, not estimates. Response times are deterministic exponential quantiles with a 30-day
mean, so the results are one deterministic case per setting, not a Monte Carlo distribution. No
owner migrates before the trigger, under any policy.

**Attacker.** Keys are broken in descending size order. Among equal 50 BTC outputs, the Patoshi
coins come first, on the view that they are known to be dormant. The rate is 0, 1 or 10 keys a day
for four years, then 100 keys a day from year five. Under a share the attacker picks whichever
strategy takes more. "Burst" spends with E5 once the ramp tops out. "Insured" commits with E3 at the
break and spends only to challenge an owner, otherwise spending with E5 once the ramp tops out.

**Policies.** ES8 without a share; ES8 with a share ramp of two years and no ceiling; s₀ of 20%;
ceilings of 75%, 50% and 25%; each with and without the cap at C = 50 BTC (option 1). The freeze is
run with its sunset at the trigger, and two years after it. After the sunset, 25% of living owners
recover by seed proof.

## Results

The table shows the 10% living-owner case without the cap. The 5% and 20% cases move each figure by
a few percent and change no ordering.

| Slow phase | Policy | Attacker BTC | Living owners recover | Burned | Frozen |
|---|---|---|---|---|---|
| 0 a day, then 100 | ES8 without a share | 1,777,163 | 100% | 0 | 0 |
| 0 a day, then 100 | share, no ceiling | 1,777,163 | 4.0% | 79,527 | 0 |
| 0 a day, then 100 | share, s₀ 20% | 1,777,163 | 23.2% | 63,622 | 0 |
| 0 a day, then 100 | ceiling 50% | 888,582 | 2.0% | 969,766 | 0 |
| 0 a day, then 100 | ceiling 25% | 444,291 | 1.0% | 1,414,885 | 0 |
| 0 a day, then 100 | freeze, sunset at the trigger | 0 | 25.0% | 0 | 1,839,291 |
| 0 a day, then 100 | freeze, sunset two years after | 0 | 100% | 0 | 1,777,163 |
| 10 a day, then 100 | ES8 without a share | 1,784,887 | 90.7% | 0 | 0 |
| 10 a day, then 100 | share, s₀ 20% | 1,778,806 | 21.0% | 63,785 | 0 |
| 10 a day, then 100 | ceiling 50% | 888,643 | 1.8% | 969,867 | 0 |
| 10 a day, then 100 | freeze, sunset two years after | 469,887 | 90.7% | 0 | 1,315,000 |

Under ES8 without a share, the attacker has taken the following by the end of each year.

| Slow phase | Year 1 | Year 2 | Year 3 | Year 4 | Year 5 | Year 6 |
|---|---|---|---|---|---|---|
| 0 a day, then 100 | 0 | 0 | 0 | 0 | 1,723k | 1,777k |
| 1 a day, then 100 | 96k | 129k | 152k | 170k | 1,778k | 1,778k |
| 10 a day, then 100 | 273k | 456k | 638k | 821k | 1,785k | 1,785k |

The cap's effect, across all living-owner fractions where a share makes the attacker wait through
slow years, is as follows.

| Settlement | Peak day BTC | Longest tail delay |
|---|---|---|
| No cap | 115,356 to 471,481 | 0 days |
| Cap, attacker's order | 64,761 to 70,861 | 4 to 9 days |
| Cap, smallest first | 44,302 to 65,508 | 4 to 50 days |

## Findings

1. **Living old owners do best under ES8 without a share.** They recover 90% to 100% across every
   setting. Under every share they recover 0.9% to 23.2%, because their own E3 commitments are graded
   early on the ramp.
2. **For the dormant coins, the ceiling or the freeze sets the attacker's take.** The share alone,
   with or without s₀, leaves the attacker about the same 1.78M BTC as no share at all, because a
   patient attacker spends after the ramp tops out. A ceiling cuts that take in proportion and burns
   the rest.
3. **The slow phase mainly changes timing.** The attacker's final take moves by less than 1%
   (1,777,163 to 1,784,887 BTC at 10% living owners), because a faster slow phase reaches a few more
   owners before they act. Between 0.90M and 1.76M BTC moves in year five alone.
4. **The cap holds every day to 144 outputs and limits only bursts.** At C = 50 BTC every coin here is
   at least 50 BTC, so each block carries exactly one output.
   - Without a share, 100 keys a day never fills 144 blocks, and the cap changes nothing. The peak
     day is 5,000 to 56,038 BTC with the cap or without it.
   - Where a share makes the attacker hold coins through slow years and release them together, the
     cap cuts the peak day from 115,000–471,000 BTC to 44,000–71,000 BTC.
   - The tail is held back 4 to 9 days in the attacker's order, and up to 50 days if the smallest
     coins settle first.
   - The cap never delays the last settlement day in any setting.
5. **The freeze is the only option that protects both groups, and only if its sunset falls after
   the owners act and before the attacks start.** With the sunset two years after the trigger and
   no attacks in the slow phase, the attacker gets nothing and living owners keep 100%. Keys broken
   before the sunset are not protected: at 10 keys a day the attacker takes 469,887 BTC, all of the
   tail and the first Patoshi outputs. With the sunset at the trigger, living owners who had not
   migrated keep only the 25% recovered by seed proof.

## Answer to the question

Under these assumptions, "ES8 base rules plus a ceiling decision" holds once capability accelerates.
The base rules serve the living old owners, and the share does not. For the dormant coins the
outcome is set by one fixed choice made at activation, the ceiling (or a freeze), and the year-five
step-up does not change it. The step-up decides only how quickly the attacker collects what that
choice leaves him. The cap smooths bursts but does not change who gets what.

## Limits

- The tail's shape below its largest output, the living-owner fractions, the 30-day response and
  the rates are assumptions.
- The fast rate of 100 keys a day is below the cap's 144 outputs a day. A faster attacker would make
  the cap bind without a share as well; that is not run here.
- Ordering Patoshi ahead of other 50 BTC outputs makes living owners of 50 BTC outputs safer than a
  random order would.
- No owner migrates before the trigger. That makes the freeze with its sunset at the trigger look
  worse than it would with pre-trigger migration, and the freeze result should not be generalised to
  an owner population that had years of warning.
- Mixed attacker strategies, staged bursts, and commitment cost and visibility remain open from
  draft 9.1, for draft 9.2.
