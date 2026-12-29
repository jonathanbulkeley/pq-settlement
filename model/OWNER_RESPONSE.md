# Scenario model: how owners respond

Owner-response note, 29 December 2026, draft 1 (draft 7 of the scenario model). Companion to `model/RESULTS.md` (draft 6, the accepted baseline) and `model/SENSITIVITY.md`. Code: `model/owner_response.py`; output: `model/owner_response.csv`, 216 rows; tests: `model/test_scenario_model.py`, 33 cases, four of them new for this study.

## 1. What is varied

The baseline gives unprepared owners five equally weighted behaviours on fixed days. This study replaces them with a response-time distribution, and varies what owners respond to.

- **Response time.** Each unprepared owner who can act makes an E3 commitment (a spend, under the freeze) on a day drawn from an exponential distribution. The draws are deterministic quantiles, interleaved so that coin size and response time are unrelated. Mean response times are 7, 30 and 180 days.
- **What owners respond to.**
  - **Scheduled** owners count their response time from the trigger: they treat the trigger itself as the alarm.
  - **Reactive** owners count it from the first attacker spend visible on chain: they act only once thefts are seen.
- **How many owners can act.** 50%, 80% and 95% of the large case's 1,000 outputs of 1,000 BTC.
- **Held at the baseline:** attack rates of 10, 100 and 1,000 keys a day; triggers one, three, five and ten years after activation; the preparation curve with τ = 3 years; a 25% seed-proof fraction; a two-year ramp. Owners' recovery is measured against each policy's rational attacker: immediate for es8\_today and the freeze, patient under a share.

That gives 216 combinations. The table reports the share of value recovered by owners who had not prepared, since owners who had prepared recover in full under every ES8 policy.

## 2. The main finding: under a share, the attacker controls the alarm

Under es8\_today and the freeze, the rational attacker spends as he breaks keys, so the first theft appears at the trigger. Reactive and scheduled owners therefore behave alike, and recover the same.

Under a share, the rational attacker is patient: he spends nothing until the share reaches its maximum, at the end of the ramp (day 730), and then spends every coin he has broken. Reactive owners see no theft until then. When they act, the attacker has already spent, and their later commitments cannot displace his escrows. So reactive owners recover nothing under any share policy.

Value recovered by unprepared owners: 80% of the large case held by owners who can act, trigger three years after activation.

| Attack rate | Mean response | Owners respond to | es8\_today | no\_ceiling | share, s₀ = 20% | ceiling\_50 | freeze |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 10 a day | 7 days | trigger | 86.7% | 1.0% | 20.8% | 0.5% | 86.7% |
| 10 a day | 7 days | first theft | 86.7% | 0% | 0% | 0% | 86.7% |
| 100 a day | 7 days | trigger | 29.6% | 1.0% | 20.8% | 0.5% | 30.6% |
| 100 a day | 7 days | first theft | 29.6% | 0% | 0% | 0% | 30.6% |
| 100 a day | 30 days | trigger | 7.8% | 4.1% | 23.3% | 2.0% | 7.8% |
| 100 a day | 180 days | trigger | 1.4% | 22.5% | 37.7% | 11.3% | 1.4% |
| 100 a day | 180 days | first theft | 1.4% | 0% | 0% | 0% | 1.4% |
| 1,000 a day | 30 days | trigger | 0.7% | 4.1% | 23.3% | 2.0% | 0.7% |
| 1,000 a day | 180 days | trigger | 0% | 22.5% | 37.7% | 11.3% | 0% |

Across all 108 paired combinations, switching owners from responding to the trigger to responding to visible thefts changes their recovery by 0 points under es8\_today and the freeze. Under no\_ceiling it lowers recovery by an average of 9.1 points (0.9 to 24.2). Under the share with s₀ = 20% it lowers it by 27.2 points on average (20.7 to 39.3), and under ceiling\_50 by 4.6 points (0.5 to 12.1).

So the share protects owners by giving the attacker a reason to wait, but only owners who act on the trigger can use that delay. The same patience removes the warning that reactive owners depend on. For a share policy, the trigger itself has to be the alarm, for wallets, exchanges and public communication alike.

## 3. Which policy is best for owners

Best policy for owners, counted over the combinations in each row (36 per row):

| Owners respond to | Attack rate | es8\_today | Share, s₀ = 20% | Freeze |
| --- | --- | --- | --- | --- |
| trigger | 10 a day | 17 | 12 | 7 |
| trigger | 100 a day | 2 | 18 | 16 |
| trigger | 1,000 a day | 0 | 24 | 12 |
| first theft | 10 a day | 22 | 0 | 14 |
| first theft | 100 a day | 11 | 0 | 25 |
| first theft | 1,000 a day | 8 | 0 | 28 |

- **When owners act on the trigger,** the result matches SENSITIVITY.md. es8\_today is best against slow attackers, and the share with s₀ = 20% is best against faster ones, the more often the slower owners respond. With a 180-day mean response, it is best in all 36 such combinations.
- **When owners act only on visible thefts,** the share is never best. The choice is between es8\_today and the freeze. The freeze wins 67 of these combinations. 42 of them have the trigger at or after its sunset, where unprepared owners keep the 25% seed-proof fraction rather than losing the coin. In the other 25 it leads es8\_today by about a point, because under a freeze an owner spends at once, while an E3 commitment must be k blocks deep before its spend, so slightly more owners win their races.
- **How many owners can act moves the levels but not the ranking.** The share with s₀ = 20% is best in 18 of 36 scheduled combinations at each of 50%, 80% and 95%.

## 4. Conclusions that still hold

| Conclusion | Result |
| --- | --- |
| A ceiling never raises owners' recovery | 216 of 216 |
| A higher starting share never lowers owners' recovery | 216 of 216 |
| Neither a ceiling nor a zero starting share is ever the best policy for owners | 216 of 216 |
| Preparation dominates the policy choice | 42 of 54 groups; 18 of 18 at 100 and 1,000 keys a day, 6 of 18 at 10 |

## 5. What this changes

- **The case for a share now depends on two conditions, not one.** Attackers must be fast enough that owners would otherwise lose their coins (SENSITIVITY.md §3.2). Owners must also act on the trigger rather than on visible thefts. If owners wait to see thefts, a share makes them strictly worse off than es8\_today against the attacker it encourages.
- **The trigger's visibility matters as much as its timing.** Under a share, the trigger is the only warning a patient attacker cannot suppress. Any share proposal needs a credible plan for making the trigger itself the call to act.
- **The structural conclusions are unchanged.** The ceiling never helps owners, and a higher starting share always does. Neither result depends on how owners respond.

## 6. Limits

- Every unprepared owner who can act eventually responds. Owners who never act are the "no owner response" population of the baseline cases, not modelled here.
- Response times are exponential with a single mean per run; real responses are probably more dispersed.
- Reactive owners respond to the first visible theft. They do not respond to signals such as reports of key-breaking progress, and they do not partly respond to the trigger.
- The patient attacker spends every broken coin at the end of the ramp. An attacker who spreads his spends would give reactive owners a warning earlier for some coins.
- The large case only; attack rate constant; cap omitted, since it changes timing, not amounts.

## 7. Reproducing

```
python3 -I model/test_scenario_model.py
python3 -I model/owner_response.py model/owner_response.csv
```

It runs in a few seconds. The script imports the model as `scenario_model`, so run it from the repository with the files under their `model/` names.
