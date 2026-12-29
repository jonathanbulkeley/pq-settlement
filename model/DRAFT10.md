# Draft 10: the old cohort against a slow, biggest-first attacker

Status: draft 10, for review. Code `draft10_studies.py`, output `draft10.csv` (216 rows), tests in
`test_scenario_model.py` (48 pass). Earlier outputs (`results.csv`, `sensitivity.csv`,
`owner_response.csv`, `draft8.csv`, `draft9.csv`) regenerate byte for byte.

## Question

Drafts 1 to 9 spread their coins across all ages and mostly used fast attackers. Draft 10 takes two
working assumptions as the baseline and asks what they imply.

1. The coins that matter are the old cohort, the outputs ten years or older at the trigger.
2. Attacks are slow for the first four years after the trigger, if they happen at all, and the
   attacker always breaks the largest coins first.

The rules are fixed at activation and cannot be retuned when attacks accelerate, so the run also
asks whether the conclusion survives a step up in capability in year five.

## Set-up

**Coins.** The population is shaped from the census at block 981,699 (`docs/CENSUS_REFERENCE.md`).
It holds 1,860,000 BTC in 34,900 outputs.

| Group | Outputs | BTC | Owner response |
|---|---|---|---|
| Patoshi | 20,400 of 50 BTC | 1,020,000 | none |
| Other 50 BTC outputs | 13,000 | 650,000 | a living-owner fraction |
| Large tail | 1,500, from 50 to 3,233 BTC | 190,000 | a living-owner fraction |

The tail's size and total sit inside the census bounds (635 to 2,576 outputs above 50 BTC, holding
139,000 to 246,000 BTC, with the largest at 3,233 BTC). Its shape is a deterministic truncated
Pareto, which is an assumption.

**Living owners.** 5%, 10% or 20% of the other 50 BTC outputs and of the tail have an owner who acts
on the trigger with an E3 commitment (a spend, under the freeze). Response times are exponential
with a 30-day mean. No owner migrates before the trigger, under any policy.

**Attacker.** Keys are broken in descending size order. Among equal 50 BTC outputs, the Patoshi
coins come first, on the view that they are known to be dormant. The rate is none, 1 or 10 keys a
day for four years, then 100 keys a day from year five. Under a share the attacker picks whichever
strategy takes more. "Burst" spends with E5 once the ramp tops out. "Insured" commits with E3 at the
break and spends only to challenge an owner, otherwise spending with E5 once the ramp tops out.

**Policies.** ES8 without a share; ES8 with a share ramp of two years and no ceiling; s₀ of 20%; ceilings
of 75%, 50% and 25%; each with and without the cap at C = 50 BTC (option 1). The freeze is run with
its sunset falling at the trigger, and two years after it. After the sunset, 25% of living owners recover
by seed proof.

## Results

The table shows the 10% living-owner case without the cap. The 5% and 20% cases move each figure
by a few percent and change no ordering.

| Slow years | Policy | Attacker BTC | Living owners recover | Burned | Frozen |
|---|---|---|---|---|---|
| none | ES8 without a share | 1,776,723 | 100% | 0 | 0 |
| none | share, no ceiling | 1,776,723 | 4.0% | 79,956 | 0 |
| none | share, s₀ 20% | 1,776,723 | 23.2% | 63,965 | 0 |
| none | ceiling 50% | 888,362 | 2.0% | 969,980 | 0 |
| none | ceiling 25% | 444,181 | 1.0% | 1,414,992 | 0 |
| none | freeze, sunset at the trigger | 0 | 25.0% | 0 | 1,839,181 |
| none | freeze, sunset two years after | 0 | 100% | 0 | 1,776,723 |
| 10 a day | ES8 without a share | 1,785,129 | 89.9% | 0 | 0 |
| 10 a day | share, s₀ 20% | 1,778,506 | 20.8% | 64,141 | 0 |
| 10 a day | ceiling 50% | 888,425 | 1.8% | 970,090 | 0 |
| 10 a day | freeze, sunset two years after | 470,129 | 89.9% | 0 | 1,315,000 |

Under ES8 without a share, what the attacker has taken by the end of each year is as follows.

| Slow years | Year 1 | Year 2 | Year 3 | Year 4 | Year 5 | Year 6 |
|---|---|---|---|---|---|---|
| none | 0 | 0 | 0 | 0 | 1,722k | 1,776k |
| 1 a day | 98k | 129k | 151k | 169k | 1,777k | 1,777k |
| 10 a day | 273k | 456k | 638k | 821k | 1,785k | 1,785k |

## Findings

1. **Living old owners do best under ES8 without a share.** They recover 100% when the slow years
   carry no attacks, and about 90% at 10 keys a day. Under every share they recover 1% to 23%,
   because their own E3 commitments are graded early on the ramp.
2. **For the dormant coins, the ceiling or the freeze sets the attacker's take.** The share alone,
   with or without s₀, leaves the attacker the same 1.78M BTC as no share at all, because a patient
   attacker spends after the ramp tops out. A ceiling cuts that take in proportion and burns the
   rest.
3. **The slow years change timing, not totals.** Under every ES8 variant the attacker ends with
   almost the whole dormant cohort. In year five alone 0.9M to 1.76M BTC moves, and the rest
   within a year after. Slow years only decide how much has moved before that.
4. **The cap does not limit the tail.** Under option 1 an output above C settles alone in a block,
   so the 1,500 tail outputs are never held back. Without a share the peak day is 5,000 to 59,000 BTC
   with the cap or without it. The cap matters only where a share makes attackers wait through
   slow years and then release together. At a 50% ceiling it cuts that peak day from
   116,000–471,000 BTC to 50,000–67,000 BTC.
5. **The freeze is the only option that protects both groups, and only if its sunset falls after
   the owners act and before the attacks start.** With the sunset two years after the trigger and
   no attacks in the slow years, the attacker gets nothing and living owners keep 100%. Breaks
   before the sunset are not protected: at 10 keys a day the attacker takes 470,000 BTC, which is
   all the tail and the first Patoshi outputs. With the sunset at the trigger, living owners who
   had not migrated keep only the 25% recovered by seed proof.

## Answer to the question

Under these assumptions, "ES8 base rules plus a ceiling decision" holds once capability accelerates.
The base rules serve the living old owners, and the share does not. For the dormant coins the
outcome is set by one fixed choice made at activation, the ceiling (or a freeze), and the year-five
step-up does not change it. The step-up decides only how quickly the attacker collects what that
choice leaves him.

## Limits

- The tail's shape, the living-owner fractions, the 30-day response and the rates are assumptions.
- Ordering Patoshi ahead of other 50 BTC outputs makes living owners of 50 BTC outputs safer than
  a random order would.
- No owner migrates before the trigger. That makes the freeze with its sunset at the trigger look
  worse than it would with pre-trigger migration.
- Mixed attacker strategies remain open from draft 9.1.
