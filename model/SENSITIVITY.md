# Scenario model: sensitivity of the conclusions to the assumptions

Sensitivity note, 29 December 2026, draft 2. Companion to `model/RESULTS.md` (draft 6). Code: `model/sensitivity.py`; output: `model/sensitivity.csv`, 432 rows. The baseline row (τ = 3 years, seed-proof fraction 25%, even behaviour mix, 100 keys a day) reproduces RESULTS.md §6 exactly. Draft 2 adds a 25% seed-proof fraction, now the baseline.

## 1. What is varied

The large case only, since the patoshi case has no owners and these assumptions do not touch it. Every combination of:

| Assumption | Values |
| --- | --- |
| Preparation curve p(I) = 1 − e^(−I/τ) | τ = 1, 3 and 10 years |
| Freeze seed-proof recovery fraction | 10%, 25% (baseline), 50% and 90% |
| Behaviour of unprepared owners | even (baseline); passive (60% take no action, 10% each other behaviour); prompt (35% race, 35% E3 at day 7, 10% each of watch, delayed and no action) |
| Attack rate | 10, 100 and 1,000 keys a day |

That gives 108 combinations, each at triggers of one, three, five and ten years after activation. Each is measured as owners' recovery against each policy's rational attacker: immediate for es8\_today and the freeze, patient under a share. Policies: es8\_today, no\_ceiling with s₀ = 0, no\_ceiling with s₀ = 20%, ceiling\_50 with s₀ = 0, and freeze. The share policies use a two-year ramp. The cap is omitted because it changes timing, not amounts (RESULTS.md §3).

## 2. Conclusions that hold in every combination

| Conclusion | Result |
| --- | --- |
| A ceiling never raises owners' recovery | ceiling\_50 ≤ no\_ceiling in 432 of 432 cases |
| A higher starting share never lowers owners' recovery | s₀ = 20% ≥ s₀ = 0 in 432 of 432 |
| Neither a ceiling nor a zero starting share is ever the best policy for owners | The best is es8\_today, the share with s₀ = 20%, or the freeze, in every case |

Four structural conclusions from RESULTS.md do not depend on these assumptions and were not swept:
- Exempting E3 from the share defeats it.
- The ceiling is the only lever on a patient attacker.
- The starting share gives prompt owners and prompt thieves the same grade.
- The cap changes timing, not amounts.

## 3. Conclusions that depend on the assumptions

### 3.1 Preparation dominates the policy choice: holds in 80 of 108

The test is whether the smallest warning effect, the rise in owners' recovery from a one-year to a ten-year warning, exceeds the spread across policies at a one-year warning. It holds in all 36 combinations at 1,000 keys a day, 32 of 36 at 100, and only 12 of 36 at 10. The seed-proof fraction does not affect it: it holds in 20 of 27 at each fraction.

Against a slow attacker, owners win most races. The policy choice then decides whether a winning claim keeps everything (es8\_today) or only the share, and that difference is as large as the warning effect. At 10 keys a day with the baseline assumptions and a one-year warning, owners recover 554,000 BTC under es8\_today, 366,263 under the share with s₀ = 20%, 286,334 with s₀ = 0, 256,650 with a 50% ceiling, and 446,000 under the freeze.

### 3.2 Which policy is best for owners: decided mainly by the attack rate

Best policy for owners, counted over the 108 combinations at each of four trigger times:

| Attack rate | es8\_today | Share, s₀ = 20% | Freeze |
| --- | --- | --- | --- |
| 10 keys a day | 129 | 0 | 15 |
| 100 keys a day | 57 | 58 | 29 |
| 1,000 keys a day | 12 | 97 | 35 |

Against a fast attacker, es8\_today loses the coins of owners who have not prepared: the attacker spends before they act. Under a share, the rational attacker waits for the higher share, which gives owners time to claim, at their claim's share.

So the share protects owners against a fast attacker through the incentive it gives the attacker to wait. Against a slow attacker it costs owners, because they would have won without it and now receive only the share. At 1,000 keys a day with the baseline assumptions and a one-year warning, owners recover 227,000 BTC under es8\_today, 286,334 under the share with s₀ = 0, and 366,263 with s₀ = 20%. That reverses the order at 10 keys a day.

This depends on the attacker being patient. A competing or hurried attacker under a share takes coins early, and owners lose them as under es8\_today (RESULTS.md §4).

### 3.3 Freeze against es8\_today at long warnings: decided by the seed-proof fraction

How often the freeze recovers more for owners than es8\_today, of 27 combinations:

| Seed-proof fraction | Trigger at 5 years | Trigger at 10 years |
| --- | --- | --- |
| 10% | 9 | 6 |
| 25% | 13 | 10 |
| 50% | 17 | 12 |
| 90% | 27 | 18 |

At a one-year warning the freeze never recovers more than es8\_today: it is lower in 60 combinations and equal in 48. At the 25% baseline, the freeze leads es8\_today at long warnings in fewer than half the combinations, and where it leads, by little: 679,250 against 672,000 BTC at five years and 777,000 against 774,000 at ten, with the baseline assumptions. The share with s₀ = 20% recovers more than both there, 685,694 and 778,297.

The ranking of the freeze against es8\_today at long warnings therefore rests on how many owners could recover by seed proof. That is a property of wallets and backups that this model assumes, not one BIP-361 guarantees.

### 3.4 A longer warning can lower owners' recovery under a freeze

In one combination, owners' recovery under the freeze falls as the warning lengthens, by 31,500 BTC from a one-year to a ten-year warning: τ = 10 years, a 10% seed-proof fraction, prompt owners and 10 keys a day.

With few owners preparing in advance, a trigger before the sunset lets prompt owners move their coins as soon as the threat is real. A trigger after the sunset freezes them, and only 10% recover by seed proof. Under a freeze, owners who would act when threatened, but not before, are better off if the threat comes before the sunset. No ES8 policy shows this effect.

## 4. What this changes in the results

- **RESULTS.md §6's "preparation dominates" should be qualified.** It holds when attackers are fast enough to take unprepared owners' coins before they act, which is 100 keys a day or more in this model. Against slower attackers, the policy choice matters about as much as the warning period.
- **The case for the share is conditional on attack speed.** Against fast attackers, the share helps owners by giving the attacker a reason to wait. Against slow attackers, it costs them the difference between full recovery and the share. The case for a non-zero starting share is not conditional: it raised owners' recovery in every combination.
- **The comparison between the freeze and ES8 at long warnings rests on the seed-proof fraction.** It should not be stated without it.
- **The ceiling's cost to owners never turns into a benefit to owners under any combination tested.** Its case rests entirely on limiting a patient attacker's take from coins with no owner response (RESULTS.md §3).

## 5. Limits

- Only the large case is swept.
- The attack rate is constant from the trigger.
- The behaviour mixes are illustrative.
- The freeze's sunset is fixed at five years after activation.
- The cap, ramp and queue order are held at baseline values.
- The patoshi case, and the attacker-side conclusions in RESULTS.md §3 and §5, do not depend on the owner assumptions varied here.

## 6. Reproducing

```
python3 -I model/sensitivity.py model/sensitivity.csv
```

The script imports the model as `scenario_model`, so run it from the repository with the files under their `model/` names.

It runs in a few seconds.
