# Scenario model: wallet-level owners against an adaptive attacker

Draft 9 note, 29 December 2026, draft 2 (draft 9.1). Companion to `model/DRAFT8.md` (draft 8, the accepted baseline). Code: `model/draft9_studies.py`; output: `model/draft9.csv`, 630 rows; tests: `model/test_scenario_model.py`, 44 cases, eight of them for draft 9.

Changes in draft 9.1, after review:
- **Reactive owners' alarm now comes from the actual sequence of events.** An insured attacker's challenge is a visible spend. Draft 9 fixed reactive owners' alarm at the end of the ramp even after his first challenge had appeared on chain, which overstated his concealment.
- **Aware wallets are chosen so the aware fraction never exceeds the target,** and every run records the actual fraction. Draft 9 overshot by up to 10 points on average.
- **A fourth attacker option is added, insured\_late,** which challenges one day before an owner's escrow would settle, delaying the first visible spend as long as the rules allow.

Draft 9's headline, that the share never beats es8\_today for owners against the insured attacker, does not survive these corrections. §3 gives the corrected result.

## 1. What is modelled

The large case: 1,000 outputs of 1,000 BTC, 80% held by owners who can act. Preparation follows τ = 3 years, with the trigger three years after activation, so 63% of those owners have prepared. The seed-proof fraction is 25% and the ramp is two years. Each setting is run over 300 random seeds.

**Wallets.** Unprepared owners' outputs are grouped into wallets of heavy-tailed size: a discrete Pareto distribution with exponent 1.2, minimum one output, capped at 100. Wallets are assigned at random with respect to the order in which keys are broken.
- **Shared awareness.** Each wallet either acts on the trigger or acts only on the first visible theft. The target fraction of outputs in aware wallets is 0%, 25%, 50%, 75% or 100%. Wallets are taken in priority order and skipped if they would exceed the target. Actual fractions are within one point of the target, except where the smallest wallets go first: there the large wallets left over cannot be added without overshooting, and the 50% and 75% targets average 48% and 70%.
- **Shared response time.** Each wallet draws one response time from an exponential distribution with a 30-day mean.
- **Correlation with size.** Awareness and speed are either unrelated to wallet size, assigned to the largest wallets first (large\_first), or to the smallest first (small\_first).

**The attacker.** Under es8\_today and the freeze, the rational attacker spends as he breaks each key. Under a share, the patient attacker picks whichever of three strategies gives him the larger take in that setting:
- **burst:** E5 spends of every broken coin at the end of the ramp.
- **batches:** E5 spends in four equal batches over the ramp's second year.
- **insured:** an E3 commitment as each key is broken, with the spend held back. If an owner later creates an escrow for the coin, the attacker challenges it one day later. His bound is earlier, so he wins, graded at his commitment. If no owner acts before the end of the ramp, he spends the coin by E5 then, graded at the end of the ramp.
- **insured\_late:** as insured, but each challenge comes one day before the owner's escrow would settle.

Reactive owners start their response clock at the first visible attacker spend. Under burst that is the end of the ramp, and under batches the first batch. Under the insured strategies it is the attacker's first challenge of an aware owner's escrow, or the end of the ramp if there is none.

Insured is a strategy ES8's rules allow: the earliest eligible bound wins, and a commitment does not have to be spent at once.

## 2. The attacker's choice depends on awareness

Under every share policy and in every setting, the attacker chooses:

| Owners aware of the trigger | Attacker's choice |
| --- | --- |
| 0% | burst (9 of 9 settings) |
| 25%, 50% or 75% | burst (27 of 27) |
| 100% | insured (9 of 9) |

insured\_late is never chosen. With every owner aware it equals insured, since there is no one left to warn. With partial awareness it does better than insured, but worse than the burst.

When some owners are unaware, insurance backfires. His first challenge of an aware owner's escrow is a visible spend, and it warns the unaware owners early, when their claims are cheap for them and costly for him. The burst keeps them blind until the end of the ramp, when he takes their coins at the full share. Insurance pays only when every owner is already aware and there is no one left to warn.

Under the share with s₀ = 20%, at 100 keys a day with no size correlation:

| Aware | burst | batches | insured | insured\_late |
| --- | --- | --- | --- | --- |
| 50%: owners recover | 10.6% | 35.3% | 1.5% | 1.5% |
| 50%: attacker takes | 347,813 | 179,305 | 255,199 | 255,227 |
| 100%: owners recover | 23.3% | 23.3% | 1.5% | 1.5% |
| 100%: attacker takes | 200,000 | 157,328 | 255,158 | 255,158 |

## 3. Owners' recovery: the share wins only with partial awareness and fast attackers

Unprepared owners' recovery against each policy's best-responding attacker, no size correlation (mean, with the 5th to 95th percentile):

| Attack rate | Aware | es8\_today | share, s₀ = 20% | freeze |
| --- | --- | --- | --- | --- |
| 10 a day | 0% | 52.5% (35.0–67.0) | 0% | 52.6% (35.0–67.0) |
| 10 a day | 50% | 52.5% (35.0–67.0) | 10.6% (10.2–11.2) | 52.6% (35.0–67.0) |
| 10 a day | 100% | 52.5% (35.0–67.0) | 11.2% (7.6–14.1) | 52.6% (35.0–67.0) |
| 100 a day | 0% | 7.3% (2.0–18.7) | 0% | 7.4% (2.0–19.0) |
| 100 a day | 50% | 7.3% (2.0–18.7) | 10.6% (10.2–11.2) | 7.4% (2.0–19.0) |
| 100 a day | 100% | 7.3% (2.0–18.7) | 1.5% (0.4–3.8) | 7.4% (2.0–19.0) |
| 1,000 a day | 0% | 0.5% (0.0–2.0) | 0% | 0.7% (0.0–2.7) |
| 1,000 a day | 50% | 0.5% (0.0–2.0) | 10.6% (10.2–11.2) | 0.7% (0.0–2.7) |
| 1,000 a day | 100% | 0.5% (0.0–2.0) | 0.1% (0.0–0.5) | 0.7% (0.0–2.7) |

How often the share with s₀ = 20% recovers more for owners than es8\_today, of the three correlation patterns at each setting:

| Aware | 10 a day | 100 a day | 1,000 a day |
| --- | --- | --- | --- |
| 0% | 0 | 0 | 0 |
| 25% | 0 | 1 | 2 |
| 50% | 0 | 2 | 3 |
| 75% | 1 | 2 | 3 |
| 100% | 0 | 0 | 0 |

That is 14 of 45 settings, against 20 of 45 when the attacker is limited to burst and batches.

- **Owners' recovery under a share is not monotonic in awareness.** At 100 keys a day with no size correlation, it is 5.2%, 10.6% and 16.2% at 25%, 50% and 75% awareness, and 1.5% at 100%. Full awareness lets the attacker insure without warning anyone.
- **At both extremes the share loses to es8\_today.** With no owner aware, every claim comes after the burst. With every owner aware, insurance wins every claim made after the attacker's commitment. Under es8\_today the same owners keep all of the coins they win; under the share they keep only the share.
- **Between the extremes, the share wins against fast attackers.** es8\_today then leaves unprepared owners almost nothing, while the aware owners under a share win their claims against a bursting attacker.
- **The freeze matches es8\_today to within two points in every setting here,** because the trigger precedes its sunset.

## 4. What the share still does to the attacker

Attacker's take with no size correlation (mean BTC):

| Attack rate | Aware | es8\_today | share, s₀ = 20% | no\_ceiling | ceiling\_50 |
| --- | --- | --- | --- | --- | --- |
| 100 a day | 50% | 472,503 | 347,813 | 347,813 | 173,907 |
| 100 a day | 100% | 472,503 | 255,158 | 200,911 | 100,449 |
| 1,000 a day | 100% | 492,463 | 258,484 | 200,087 | 100,036 |

The share cuts the attacker's take in every setting. At partial awareness the starting share makes no difference to it, because his burst is graded at the end of the ramp, where the schedule has reached its maximum. Against a fully aware population, the cut comes from burning contested coins graded at his early commitment, not from returning them to owners. Against a partly aware population, it comes from the aware owners' claims he cannot contest without warning the others. The coins with no owner response go to him at the full share, or at s\_max under a ceiling, in every case.

## 5. Correlation with wallet size

Unprepared owners' recovery at a 50% awareness target (mean, 5th to 95th percentile; actual awareness in brackets after the pattern):

| Attack rate | Correlation | es8\_today | share, s₀ = 20% |
| --- | --- | --- | --- |
| 10 a day | none (49.7%) | 52.5% (35.0–67.0) | 10.6% (10.2–11.2) |
| 10 a day | large\_first (50.0%) | 82.3% (75.5–89.5) | 10.1% (10.0–10.1) |
| 10 a day | small\_first (48.0%) | 17.5% (9.5–25.2) | 11.5% (10.7–12.3) |
| 100 a day | none (49.7%) | 7.3% (2.0–18.7) | 10.6% (10.2–11.2) |
| 100 a day | large\_first (50.0%) | 44.1% (26.2–60.2) | 10.1% (10.0–10.1) |
| 100 a day | small\_first (48.0%) | 2.3% (0.7–4.1) | 11.5% (10.7–12.3) |

When the largest wallets are also the fastest to respond, es8\_today recovers far more for owners than the share, because a few large, fast wallets win most of the value and keep it in full. When the smallest wallets are the fastest, the share recovers more at 100 keys a day. Which owners act fastest matters as much as how many.

## 6. What this changes

1. **Draft 9's claim that the share never beats es8\_today is withdrawn.** It rested on the insured attacker concealing his activity, which a correct alarm removes whenever some owners are unaware.
2. **The share's case for owners holds only between the extremes:** partial awareness and fast attackers. With no owners aware, a burst beats them. With all owners aware, insurance does.
3. **Universal awareness is not enough under a share.** Teaching every owner to act on the trigger lets the attacker insure, and owners then win only the coins they commit to before their keys are broken. Under the share, an owner protects himself by committing faster than the attacker can break keys, or by holding pre-trigger evidence.
4. **The share always cuts the attacker's take,** partly by burning contested coins. A ceiling remains the only lever on his take from coins with no owner response.

## 7. Limits

- **The cost of commitments is ignored.** Anchoring a commitment per broken key costs fees, though commitments can be batched.
- **Commitment anchoring is not treated as an alarm,** only spends and challenges are. A surge in anchoring after the trigger might warn some owners earlier.
- **The attacker chooses one strategy for every coin in a setting.** A mixed strategy, insuring some coins and bursting others, is not modelled and could do better for him.
- **The attacker knows which coins are targets** and breaks the largest first.
- **One trigger time and one mean response** (three years and 30 days) are used.
- **The cap is omitted,** as an inherited assumption (DRAFT8.md §5).
- **300 seeds per setting give a first estimate of the spread,** not stable confidence intervals.

## 8. Reproducing

```
python3 -I model/test_scenario_model.py
python3 -I model/draft9_studies.py model/draft9.csv
```

It runs in about seven minutes. The scripts import each other by module name, so run them from the repository with the files under their `model/` names.
