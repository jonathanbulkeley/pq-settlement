# Scenario model: spending patterns, partial awareness and clustered owners

Draft 8 note, 29 December 2026, draft 2 (accepted as the baseline after one review). Companion to `model/OWNER_RESPONSE.md` (draft 7, the accepted baseline). Code: `model/draft8_studies.py`; output: `model/draft8.csv`, 1,233 rows; tests: `model/test_scenario_model.py`, 36 cases, three of them new.

All three experiments use the large case: 1,000 outputs of 1,000 BTC, 80% held by owners who can act. Preparation follows τ = 3 years, the seed-proof fraction is 25%, and the ramp is two years. Response times are exponential with a mean of 30 days unless stated. The earlier outputs reproduce byte for byte after the model changes.

## 1. Experiment 1: the attacker spreads his spends

**Question.** Draft 7 found that reactive owners, who wait for the first visible theft, recover nothing under a share. That was because the patient attacker spends every broken coin at once at the end of the ramp. Does that hold if he spreads his spends?

**Set-up.** Under each share policy, the patient attacker spends on one of four schedules, never before he has broken the key:
- **burst:** everything at the end of the ramp (day 730), the draft 7 baseline.
- **spread\_after:** evenly over the 180 days after the ramp ends.
- **spread\_second\_year:** evenly over the ramp's second year (days 365 to 730).
- **spread\_whole\_ramp:** evenly from the trigger to day 730.

Owners are all reactive, or all scheduled for comparison. Trigger three years after activation. The results do not depend on the attack rate in this set-up, because every key is broken well before any scheduled spend.

| Schedule | Attacker take, no\_ceiling | Reactive owners recover, no\_ceiling | Reactive owners recover, s₀ = 20% | Scheduled owners recover, s₀ = 20% |
| --- | --- | --- | --- | --- |
| burst | 494,000 BTC | 0% | 0% | 23.3% |
| spread\_after | 246,000 BTC | 84.4% | 84.4% | 23.3% |
| spread\_second\_year | 159,947 BTC | 49.5% | 58.0% | 23.3% |
| spread\_whole\_ramp | 95,542 BTC | 3.7% | 22.1% | 22.1% |

The attacker take shown is with reactive owners. With scheduled owners he takes 200,000 BTC under burst and spread\_after, 147,443 under spread\_second\_year and 95,542 under spread\_whole\_ramp. Under ceiling\_50 every amount to the attacker is half the no\_ceiling figure, and reactive owners' recovery is about half as well.

- **The burst is the attacker's best schedule by a wide margin.** Every spread schedule raises an alarm before his last spend, and reactive owners who respond in time take the remaining coins. Spreading cuts his take by 50% to 81%. Among the four schedules tested, a take-maximising patient attacker chooses the end-of-ramp burst, and against him reactive owners recover nothing. This is a result within the experiment, not a general game-theoretic one: the schedules are uniform, the attacker does not adapt to owners' responses, and an attacker who values stealth or lower exposure over amount taken might choose differently.
- **Reactive owners can beat scheduled ones when the attacker spreads late.** Under spread\_after they recover 84.4%, against 23.3% for owners who acted on the trigger. They claim after day 730, when the share has reached its maximum, and win every coin the attacker has not yet spent. The share rewards late claims, so owners who claim late but before the attacker do best. That benefit exists only if the attacker leaves a gap, which costs him half his take.
- **Spreading over the whole ramp makes the first theft coincide with the trigger,** so reactive owners behave like scheduled ones.

## 2. Experiment 2: partial awareness of the trigger

**Question.** What share of owners must act on the trigger, rather than on visible thefts, for the share to be competitive?

**Set-up.** A fraction of 0%, 25%, 50%, 75% or 100% of unprepared owners count their response time from the trigger; the rest count from the first visible theft. Run at mean response times of 7, 30 and 180 days, attack rates of 10, 100 and 1,000 keys a day, and triggers one, three, five and ten years after activation. That makes 36 groups, each against each policy's rational attacker.

At a 30-day mean, 100 keys a day and a three-year trigger, unprepared owners recover:

| Aware of the trigger | es8\_today | no\_ceiling | share, s₀ = 20% | ceiling\_50 | freeze |
| --- | --- | --- | --- | --- | --- |
| 0% | 7.8% | 0% | 0% | 0% | 7.8% |
| 25% | 7.8% | 1.0% | 5.8% | 0.5% | 7.8% |
| 50% | 7.8% | 2.0% | 11.6% | 1.0% | 7.8% |
| 75% | 7.8% | 3.0% | 17.4% | 1.5% | 7.8% |
| 100% | 7.8% | 4.1% | 23.3% | 2.0% | 7.8% |

Under a share, recovery rises in proportion to awareness: only aware owners recover anything, and each recovers the same share. Under es8\_today and the freeze, awareness makes no difference, because the first theft comes at the trigger.

Smallest awareness at which the share with s₀ = 20% recovers at least as much for owners as es8\_today, over the 36 groups:

| Attack rate | 0% suffices | 25% | 50% | 75% | Never, even at 100% |
| --- | --- | --- | --- | --- | --- |
| 10 a day | 0 | 1 | 3 | 0 | 8 |
| 100 a day | 2 | 4 | 2 | 1 | 3 |
| 1,000 a day | 7 | 5 | 0 | 0 | 0 |

- **Against fast attackers, little awareness is needed.** At 1,000 keys a day, 25% awareness or less suffices in every group: es8\_today leaves unprepared owners almost nothing, and the share pays anyone who acts on the trigger.
- **Against slow attackers, awareness rarely suffices.** At 10 keys a day the share falls short of es8\_today in 8 of 12 groups even at full awareness, because owners would have won their races and kept everything.
- **Slower owners need less awareness.** With a 180-day mean response, 50% awareness or less suffices in all 12 groups. With a 7-day mean, the share never matches es8\_today in 7 of 12.
- **Against both es8\_today and the freeze together,** the share falls short in 18 of 36 groups even at full awareness. The freeze leads at long warnings, where unprepared owners keep the seed-proof fraction.

## 3. Experiment 3: owners who respond together

**Question.** Draft 7 gave every output its own response time. If one owner controls many outputs, does treating them independently misstate recovery?

**Set-up.** Unprepared owners' outputs are grouped into wallets of 1 (the baseline), 10 or 50 outputs, assigned at random so that wallets are unrelated to the order in which keys are broken. Each wallet draws one response time from the exponential distribution and all its outputs share it. Owners act on the trigger. Trigger three years after activation. 200 random seeds per setting; the table shows the mean and the 5th to 95th percentile of unprepared owners' recovery.

| Attack rate | Policy | Wallets of 1 | Wallets of 10 | Wallets of 50 |
| --- | --- | --- | --- | --- |
| 10 a day | es8\_today | 51.8% (47.3–56.1) | 52.5% (43.5–62.9) | 52.1% (26.9–78.6) |
| 10 a day | share, s₀ = 20% | 23.3% (23.0–23.6) | 23.2% (22.3–24.2) | 23.3% (21.3–25.8) |
| 100 a day | es8\_today | 7.9% (5.4–10.5) | 7.7% (1.7–14.6) | 9.0% (0.0–27.6) |
| 100 a day | share, s₀ = 20% | 23.3% (23.0–23.6) | 23.2% (22.3–24.2) | 23.3% (21.3–25.8) |
| 1,000 a day | es8\_today | 0.7% (0.0–1.7) | 0.7% (0.0–3.1) | 0.7% (0.0–5.4) |
| 1,000 a day | share, s₀ = 20% | 23.3% (23.0–23.6) | 23.2% (22.3–24.2) | 23.3% (21.3–25.8) |

The freeze matches es8\_today to within 0.2 points on every mean here, and within 0.4 on the percentiles, because the trigger precedes its sunset.

- **Treating outputs independently does not bias average recovery.** The means change by at most about one point.
- **It understates how uncertain recovery is under es8\_today and the freeze.** There, recovery depends on each owner winning a race. When outputs move together, whole wallets win or lose together, and the spread widens sharply: at 100 keys a day, from 5–11% with independent outputs to 0–28% with wallets of 50.
- **Under a share, recovery is nearly certain,** within a few points whatever the wallet size.

The percentiles come from 200 seeds per setting. They are a first estimate of the spread, not stable confidence intervals; more seeds would be needed before drawing conclusions about tail risk. Against a patient attacker every owner who acts on the trigger wins, and receives the share at his claim's height.

## 4. What this changes

- **The draft 7 finding survives the spending schedules tested.** Each spread schedule rescues reactive owners but costs the attacker half or more of his take, so among them a take-maximising attacker chooses the burst.
- **Awareness of the trigger is a measurable requirement.** Against fast attackers a share beats es8\_today with a quarter of owners acting on the trigger. Against slow attackers it usually does not beat es8\_today at all.
- **The share trades expected recovery for certainty.** Under es8\_today and the freeze, unprepared owners' recovery is a race, and correlated wallets make it a gamble: the same expected value with a wide range. Under a share against a patient attacker, the aware owner's recovery is low but nearly certain.
- **The structural results are unaffected.** No experiment here changes the ceiling's or the starting share's effect on owners.

## 5. Limits

- The large case only; 80% held by owners who can act; τ = 3 years; a 25% seed-proof fraction.
- Spending schedules are uniform within their windows. The attacker does not adapt his schedule to owners' responses.
- Awareness is all-or-nothing per owner. Wallets are equal-sized, and assigned at random with respect to break order.
- Experiment 3 uses random draws; experiments 1 and 2 are deterministic.
- The cap is omitted. That it changes timing and not amounts is inherited from RESULTS.md §3, where it holds because all modelled settlements clear within the horizon; it is not demonstrated by these experiments.
- Awareness is assigned per output and response times per wallet; no experiment yet gives a wallet a shared awareness and a shared response together.

## 6. Reproducing

```
python3 -I model/test_scenario_model.py
python3 -I model/draft8_studies.py model/draft8.csv
```

It runs in about 20 seconds. The scripts import each other by module name, so run them from the repository with the files under their `model/` names.
