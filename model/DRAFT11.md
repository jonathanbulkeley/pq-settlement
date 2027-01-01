# Scenario model: mixed attacker strategies and the silent attacker

Draft 11.3 note, 1 January 2027. Companion to `model/DRAFT9.md` (wallet-level owners against an adaptive attacker). Draft 11.1 added the checks asked for in review: staged revelation, evaluation on held-out seeds with confidence intervals, a transaction timeline, and a prototype test of the challenge sequence. Draft 11.2 follows the second review: it states what the staged strategy tests, chooses strategies on full-precision means (the choices and every result are unchanged), breaks the freeze comparison down fully, reports Holm-adjusted counts and all 45 settings (`model/DRAFT11_HELDOUT.md`), and tightens the prototype test. Draft 11.3 follows the third review: the Holm tests use p-values from the unrounded seed-level differences, and the 45-setting averages take their intervals from the 300 seed-level averages, since the same seeds are used in every setting. The counts are unchanged and the intervals widen slightly. The seed-level differences are kept in `model/draft11_heldout_seeds.csv`.

Code: `model/draft11_studies.py` and `model/draft11b_studies.py`. Output: `model/draft11.csv` (2,385 rows), `model/draft11_freeze.csv` (495), `model/draft11_select_a.csv` and `model/draft11_select_b.csv` (2,970 together), `model/draft11_heldout.csv` (45), `model/draft11_heldout_seeds.csv` (13,500 seed-level differences), and `model/DRAFT11_HELDOUT.md`, a table of all 45 held-out settings. Tests: six cases in `model/test_scenario_model.py` and `test_silent_attacker_earlier_commitment_takes_an_owner_escrow_opened_later` in `test_es8.py`.

## 1. The question

Drafts 9 to 10.3 left one item open: the attacker chose a single strategy for every coin in a setting, so a mixed strategy, insuring some coins and bursting others, was not modelled. Draft 9 also gave ES8 without a share (`es8_today`) and the freeze an attacker who spends each coin as its key is broken, on the ground that waiting gains nothing without a share (`RESULTS.md` §6).

## 2. The strategy families tested

In draft 9 a reactive owner starts the response clock at the first attacker action visible on chain, whichever coin it concerns. An E3 commitment is anchored as a hash and is not visible as a claim on any coin. So the day D of the attacker's first visible action sets every reactive owner's clock. Two families are tested.

**silent_D.** The attacker makes an E3 commitment as each key is broken and takes no visible action before day D. At D he spends every coin broken so far by E5, keeping each commitment to challenge with, and challenges any owner's escrow still open. After D he spends each coin as its key is broken and challenges any owner's escrow one day after it appears. D = 0 is the immediate attacker. D runs over 0, 7, 14, 28, 56, 91, 182, 365, 730 and 1,825 days.

**stage_D_L (staged revelation).** As silent_D, except that the only action at D is an E5 spend of the first coin broken, enough to be the first visible action. Every other coin is spent at the later of its break and day L, and any owner's escrow is challenged at the later of D and one day after it appears. D runs over 7, 28, 56 and 182 days, and L over 91, 182, 365 and 730 days, with L later than D. Every output in the large case holds 1,000 BTC, so this family tests the timing of a single early disclosure followed by a common later release. It does not test a decoy of lower value, which would need coins of different sizes.

Under the share policies, draft 9's four strategies are kept as well. Under the freeze, both families mean holding broken keys and spending them at the stated times before the sunset; an owner who moves first keeps the coin. In each setting the attacker takes the best of every strategy available under that policy.

The grid is draft 9's: the large case (1,000 outputs of 1,000 BTC, 80% held by owners who can act), τ = 3 years with the trigger three years after activation, wallet-level awareness of 0% to 100% with 30-day mean response times, three size correlations, attack rates of 10, 100 and 1,000 keys a day, and a two-year ramp for the share policies.

**Selection and evaluation.** Each strategy's mean is taken over seeds 0 to 299 (the training seeds), and the attacker's choice in each setting is made on those means at full precision. The chosen strategies are then run again on seeds 300 to 599 (the held-out seeds), and every figure in §3 comes from those runs, with seed-paired 95% confidence intervals for the differences. A seed builds the same population under every policy, so the pairs are matched. The held-out runs evaluate the chosen strategies; they do not re-optimise the attacker, and the finite strategy grid remains part of the model. The per-setting intervals are not adjusted for multiple comparisons; Holm-adjusted counts across the 45 settings, from unrounded seed-level p-values, are given with each result. The averages over the 45 settings take their intervals from the 300 seed-level averages, which keeps the correlation between settings that share seeds.

## 3. Results

**Staged revelation never helps the attacker among the alternatives tested.** No stage_D_L strategy takes more than the best strategy already available, in any of the 45 settings under any of the five policies (2,970 strategy runs, compared at full precision). Within the model, revealing everything at D is weakly optimal among these alternatives; this is not a general result about mixed strategies. It is consistent with the alarm being global: once one coin is spent, every reactive owner is already responding, so holding other coins back slows no one. Value-selective decoys and general staged schedules remain untested (§6).

**Under the share policies, adding silent and staged strategies does not improve the attacker's result.** The best take in every setting is draft 9's. This does not show that every possible per-coin strategy is dominated; it covers the families tested.

**Under ES8 without a share, the immediate attacker is not the best response when some owners wait for a visible theft.** A silent attacker is chosen on the training seeds in 21 of the 45 settings, and on the held-out seeds the loss to owners is different from zero in 20 of them, all 20 still significant after a Holm adjustment. Averaged over the 45 settings, silence costs owners 8.8 points [8.6, 9.0]. Owners' recovery, held-out seeds, no size correlation:

| Attack rate | Aware 0% | 25% | 50% | 75% | 100% |
| --- | --- | --- | --- | --- | --- |
| 10 a day | 52.4% → 0% (D = 56) | 52.4% → 25.0% (D = 56) | 52.4% → 40.4% (D = 28) | 52.4% → 49.6% (D = 28) | 52.4% (immediate) |
| 100 a day | 8.0% → 0% (D = 7) | 8.0% → 7.0% (D = 7) | 8.0% (immediate) | 8.0% | 8.0% |
| 1,000 a day | immediate, except at 0% aware (D = 7) | | | | |

The losses carry tight intervals: at 10 keys a day with half of owners aware, 12.0 points [11.3, 12.7]. With awareness concentrated in the largest wallets the fall is larger: at 10 keys a day, from 82.2% to 0% with no owner aware and to 50.0% with half aware; at 100 keys a day, from 44.6% to 19.9% with a quarter aware. Where the best D is the smallest tested (7 days), the attacker's true best may be slightly better than reported.

**Against these attackers the freeze recovers at least as much for owners as ES8 without a share in every setting, and clearly more in 34.** On the held-out seeds its point estimate is higher in 36 settings and exactly equal in 9, the settings where no owner recovers anything under either policy, and it is behind in none. Its advantage is distinguishable from zero in 34 settings, all 34 still significant after a Holm adjustment; in the other 11 the results establish no difference in either direction. Averaged over the 45 settings the freeze is ahead by 0.88 points [0.83, 0.93]. The 34 divide as follows:

| Freeze advantage | Settings |
| --- | --- |
| Significant, mean below 1 point | 23 |
| Significant, mean above 1 point but interval's lower bound below 1 | 2 (10 keys a day, small wallets first, 25% aware: +1.04 [+0.89, +1.19]; 100 keys a day, no size order, 25% aware: +1.16 [+0.65, +1.67]) |
| Significant, interval's lower bound above 1 point | 9 |

Two mechanisms are at work and should not be merged. The small advantages, below a point, are most likely the seed-proof route recovering part of the coins no one claimed before the sunset (inference; the output does not separate it). The large ones come from the timing contest of §4. Six of the 9 settings with a lower bound above one point involve a silent attacker under ES8, the largest 8.5 points [8.1, 8.8], at 10 keys a day with half of owners aware (48.9% against 40.4%). The other three are at 1,000 keys a day with awareness concentrated in the largest wallets, where both policies face the immediate attacker and the freeze is ahead by 1.6 points; so the freeze's advantage is not exclusively a consequence of silence.

**The share is still not preferred.** Against each policy's best response, the share with s₀ = 20% recovers more for owners than ES8 without a share, with an interval excluding zero, in 12 of 45 settings, and less in 21 (33 of the 45 differences remain significant after a Holm adjustment). Averaged over the 45 settings the share is behind by 7.9 points [7.7, 8.1].

## 4. The mechanism, step by step

Two owner states must be kept apart. An owner who commits by E3 **before** his key is broken always wins: his bound is earlier than anything the attacker can make. An owner who commits **after** his key is broken but before any visible theft is exposed to ES8's priority rule, as follows.

| Step | What happens |
| --- | --- |
| 1 | The attacker breaks the key of coin U and anchors an E3 commitment at once. It is a hash; nothing on chain names U. |
| 2 | He takes no visible action. |
| 3 | The owner is aware of the trigger: his response clock starts at the trigger, not at a visible theft, and he commits by E3 after his response delay. The attacker's key break came first, so the owner's bound is later than the attacker's. |
| 4 | After k blocks the owner spends U directly by E3. ES8 sends the coin to an escrow, with his destination, settling W blocks later. |
| 5 | On day D the attacker goes loud. He challenges the owner's escrow with his own commitment, whose bound is lower. |
| 6 | Under ES8 the challenge is valid and re-escrows U to the attacker's destination in a class 0x13 escrow, keeping the original settlement height. The owner has neither E1 evidence nor an E3 commitment with a strictly lower bound, so he cannot answer it. Unless another eligible challenge succeeds first, the coin settles to the attacker at the original height, not before. |
| 6' | Under the freeze, the owner's step-4 spend is simply final. He moved before the attacker spent, so he keeps the coin. |

If the owner's escrow has already settled by step 5, because D is later than his escrow's settlement height, the attacker can no longer challenge it and the owner keeps the coin under ES8 too. That is the cost of silence to the attacker, and with W = 28 days it is nothing for any D up to about four weeks.

The sequence is valid under ES8's rules, not a modelling assumption. The prototype test `test_silent_attacker_earlier_commitment_takes_an_owner_escrow_opened_later` runs steps 1 to 6 on the byte-level rules and asserts each part of it: the attacker's bound is strictly lower and eligible (at most e − k); the owner's direct E3 spend opens the escrow; the challenge pays a class 0x13 re-escrow whose settlement height is the original e + W; the owner's counter-challenge with his later bound is rejected (`CHAL.E3_NOT_OLDER`); settlement one block before that height is rejected (`ESCROW.EARLY_SETTLEMENT`); and settlement at it pays the attacker. The vector scenarios `e3_race_and_e1_rescue` and `shrincs_v23_attacker_e3_counterfactual_escrowed_owner`, which both implementations reproduce, exercise the same priority rule.

## 5. What this changes, and what it does not

- Drafts 10 to 10.3, and the figures behind `docs/TIME_GRADED_SHARE.md` §12 and `docs/UNPROTECTED_COINS.md` §4, model only owners who act on the trigger itself. Silence cannot change when such owners act, so those results are not affected (inference from the model's structure; not rerun). They say nothing about owners who wait for a visible theft, which this draft is the first to combine with a silent attacker.
- `RESULTS.md` §6 says that under ES8 without a share waiting gains nothing. That holds for its owner model, whose owners do not react to thefts. It does not hold once some owners wait for a visible theft.
- A visible theft is not a reliable warning, because the attacker can choose when the first one appears. In this model the trigger is the only warning the attacker cannot delay, and pre-trigger evidence remains the reliable protection for owners who cannot act before their keys are broken.

## 6. Limits

- **The alarm is global.** Any visible attacker action alerts every reactive owner at once, and nothing else does. A surge of anchored commitments, or information from outside the chain, could warn owners earlier; neither is modelled.
- **Commitments cost nothing and reveal nothing.** This is now the main structural uncertainty behind the silent-attacker result. One commitment names no coin, but a large and unusual rise in anchored commitments could itself warn wallets and monitoring services. It is the next modelling question, in three variants: the current assumption (free and invisible); a realistic fee and blockspace cost per commitment; and commitment activity that is observable and gives a probabilistic early warning. The aim is to measure how much the result depends on commitments staying cheap and undetectable, not to assume that they will be visible.
- **The strategy families are finite.** The staged strategy covers a single initial disclosure followed by a common later release time, with every coin of equal value. Decoys of lower value, more general staged schedules, and selection using imperfect information about how owners respond remain untested. Challenges are always made as soon as the attacker's first visible action allows.
- **D and L come from coarse grids**, so the attacker's true best response can be slightly better than reported.
- **The populations, behaviours and attack rates are draft 9's assumptions**, with the same sensitivity caveats, and the freeze comparison covers only this grid, with the trigger three years after activation.
- **Multiple comparisons.** Per-setting intervals are unadjusted; the Holm-adjusted counts and the 45-setting means are given alongside them.

Staged bursts, the other open item from draft 9.1, are covered only in the form tested by stage_D_L, a single initial disclosure followed by a common later release.
