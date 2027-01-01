# Scenario model: the silent attacker when the trigger comes first

Draft 12.2 note, 1 January 2027. Companion to `model/DRAFT11.md` (mixed attacker strategies and the silent attacker) and `model/DRAFT9.md` (wallet-level owners against an adaptive attacker). Draft 12.1 follows review. It narrows the conclusion for owners who act on the trigger, adds gaps of 540, 720, 750 and 900 days around the freeze's sunset, keeps the seed-level differences, and reports Holm-adjusted counts and seed-level aggregate intervals as draft 11.3 does. Every row of draft 12 is reproduced exactly. Draft 12.2 follows a second review. It adds silences that end at and just around the freeze's sunset to the attacker's choices, pins the sunset convention with a test, and states the option A recommendation as a provisional judgement. Only the eight rows at a 720-day gap change.

Code: `model/draft12_studies.py`, which reuses draft 9's population and draft 11's strategy grid. Output: `model/draft12.csv` (240 rows), `model/draft12_seeds.csv` (72,000 seed-level differences) and `model/DRAFT12_HELDOUT.md`, a table of every setting. Tests: four cases in `model/test_scenario_model.py`. They check that a zero gap reproduces draft 11 exactly, that silence takes nothing from owners who all act on the trigger a year before the first break, that the freeze's sunset behaves as stated at gaps of 729.99, 730 and 730.01 days, and that the extended silence grid is in place.

## 1. The question

Draft 11 found that, under ES8 without a share, a silent attacker does better than the immediate attacker whenever some owners wait for a visible theft before acting. In draft 11 the first real key is broken on the day of the trigger. ES8's working assumption is different. A break is expected to be small at first, and the canary ladder exists so that the trigger fires while the attacker can break only small curves or the canary itself, before any real secp256k1 key falls. Draft 11 did not test silence combined with that lead time. Draft 12 does.

## 2. What changes from draft 11

The first real key is broken G days after the trigger, and key k is broken on day G + k / rate. G takes the values 0, 90, 365, 540, 720, 730, 750 and 900 days. The first key in the break order has rank 0, so the first real break falls exactly on day G. The attacker's strategies are draft 11's silent_D, with D measured from the first real break, so his first visible action is on day G + D. D = 0 is the immediate attacker. D runs over draft 11's grid (0, 7, 14, 28, 56, 91, 182, 365, 730 and 1,825 days). Where the sunset falls after the first break, the grid also includes silences ending 3, 2, 1, 0.5, 0.1 and 0.01 days before the sunset, on it, and 0.01 days after it. The same grid is offered under both policies.

The freeze's sunset is a convention of the model, since ES8 has no freeze. A coin can be taken under the freeze only if the first move on it, the attacker's or the owner's, comes strictly before day 730. A move on day 730 or later counts as after the sunset, as under a rule that makes spends invalid from the sunset height onward. The boundary test shows the result flipping between gaps of 729.99 and 730 days. It pins the model's convention in continuous days. A real freeze would state its sunset as a block height, and testing the last valid height, the first invalid height and behaviour across reorgs belongs to an implementation of that rule. ES8 itself has no sunset, and its own deadlines are already expressed in heights in the prototype.

The two policies differ in one way that matters for silence. Under ES8 the attacker makes an E3 commitment as each key is broken and can stay silent until his visible E5 spend. The freeze has no such commitment, so the attacker's first move on a coin is his visible spend, at the later of the break and day G + D, and it must come before the sunset.

Owners who act on the trigger count their response time from the trigger, day 0. Owners who wait for a visible theft count it from day G + D. Response times, wallet sizes, awareness and the three size correlations are draft 9's. The large case is used throughout (1,000 outputs of 1,000 BTC, 80% held by owners who can act).

Two policies are compared, ES8 without a share (`es8_today`) and the freeze with its sunset 730 days after the trigger. Attack rates are 10 and 100 keys a day, the rates at which draft 11 found silence mattered. That gives 30 settings for each gap, 240 in all.

Selection and evaluation follow draft 11. The attacker's D is chosen in each setting on seeds 0 to 299 at full precision and evaluated on seeds 300 to 599. Differences carry seed-paired 95% intervals per setting. Holm-adjusted counts are taken over the 30 settings of each gap, from p-values computed on the unrounded seed-level differences. Averages over the 30 settings of a gap take their intervals from the 300 seed-level averages, which keeps the correlation between settings that share seeds.

## 3. Results

**Silence takes nothing from owners who act on the trigger, and enough lead time lets all of them finish.** With every owner acting on the trigger, owners recover 100% at every gap of 365 days or more, in all six combinations of rate and correlation. At a 90-day gap they recover 95.8% to 99.3% with no correlation or the largest wallets fastest. When the smallest wallets are fastest, the largest wallets are the slowest to respond, and 90 days is not enough for all of them, so owners recover 75.2% at 10 keys a day and 62.4% at 100. Those losses are not caused by silence. The immediate attacker takes exactly the same, because the owners who lose are those whose keys are broken before they have acted. In every all-aware setting the attacker's best choice is to attack immediately.

**Lead time does nothing for owners who wait for a visible theft.** At every gap above zero, the silent attacker holds owners' recovery close to the share who acted on the trigger, and the reactive owners recover almost nothing. Silence is chosen in 19 of 30 settings at each positive gap (17 at a zero gap). The loss to owners is significant in 17 of them before adjustment and in 16 after a Holm adjustment, at every positive gap; at a zero gap it is 16 both ways. The average cost of silence over the 30 settings is 13.0 points [12.8, 13.2] at every positive gap and 12.7 [12.5, 12.9] at a zero gap. Owners' recovery at 10 keys a day with no size correlation, immediate attacker against the chosen silent attacker:

| Gap | Aware 0% | 25% | 50% | 75% | 100% |
| --- | --- | --- | --- | --- | --- |
| 0 days | 52.4% → 0% | 52.4% → 25.0% | 52.4% → 40.4% | 52.4% → 49.6% | 52.4% |
| 90 days | 52.4% → 0% | 55.2% → 25.1% | 62.9% → 49.8% | 76.4% → 73.6% | 97.9% |
| 365 days | 52.4% → 0% | 55.2% → 25.1% | 62.9% → 49.9% | 76.6% → 73.8% | 100% |
| 730 days | 52.4% → 0% | 55.2% → 25.1% | 62.9% → 49.9% | 76.6% → 73.8% | 100% |

The rows for 540, 720, 750 and 900 days are identical to the 365-day row.

Against the immediate attacker, lead time raises recovery, because owners who act on the trigger finish before their keys fall. Against the silent attacker it raises recovery only by protecting those same owners. With no owner acting on the trigger, recovery is 0% at every gap. With the largest wallets fastest the pattern is the same and the numbers larger, for example 83.3% → 50.0% at half aware and a 365-day gap. The full table is in `model/DRAFT12_HELDOUT.md`.

**The freeze does no better than ES8 against silence when the break comes well before its sunset.** At gaps of 90, 365 and 540 days the freeze is significantly ahead of ES8 in 3, 0 and 0 settings of 30 (the same after a Holm adjustment), and its average gain is 0.00 points at each. A silent attacker takes the reactive owners' coins before the sunset under the freeze just as he does under ES8. At a zero gap the result repeats draft 11 on this smaller grid, with the freeze ahead in 22 settings both before and after adjustment, by more than a point in 5, and by 0.93 points [0.90, 0.96] on average.

**Near and after the sunset, the freeze's advantage comes from the sunset boundary and the ZK assumption.** The 730-day result tests how the freeze's sunset interacts with the assumed trigger-to-break interval. It does not demonstrate a general protective advantage against silent commitment attacks. At gaps of 730, 750 and 900 days the first break falls on or after the sunset, so no coin can be stolen. The freeze is then ahead in 24 settings before adjustment and 18 after, with an identical average of 12.7 points [12.6, 12.7] at each gap. The whole gain is the model's assumed 25% recovery, through a zero-knowledge proof, for owners who have not acted (`ZK_FRACTION`).

At 720 days the break begins ten days before the sunset. At 100 keys a day every key falls before the sunset and the freeze equals ES8. At 10 keys a day only about a tenth of the keys fall first, and the freeze is ahead in 12 settings (12 after adjustment), by 5.3 points [5.2, 5.3] on average over the 30. In draft 12.1, with only 7 or 14 days of silence to choose from, the average was 7.3 points. The extended grid lets the attacker stay silent until just before the sunset, so reactive owners have almost no time to move unbroken coins before it, and the attacker now chooses 8 to 9.9 days in the eight settings that change. With the largest wallets fastest and no owner aware, the freeze's result falls from 54.3% to 23.3%. What remains, about 20 points where few owners are aware, is again the 25% ZK recovery on coins still unbroken at the sunset. The extra choices change nothing under ES8, and nothing under the freeze at any other gap.

The freeze is never significantly behind ES8, at any gap, in any of the 240 settings.

As a further check, a Holm adjustment taken over all 240 settings together, instead of within each gap, leaves silence significant in 128 settings (16 at each gap, unchanged) and the freeze ahead in 89, against 91 with the adjustment within each gap. No setting is significant in the other direction.

## 4. What this means

Under the tested response-time assumptions, a long enough trigger-to-break interval lets owners who act on the trigger recover all funds in every tested scenario. A 90-day interval is not long enough in every wallet-size ordering, though the shortfall then comes from slow responses and not from silence. ES8's rules protect every owner who commits before their key is broken, and the silent attacker takes nothing extra from owners who act on the trigger. He continues to exploit owners who wait for a visible theft, whatever the lead time. No policy tested helps the reactive owner against silence when the break comes well before a sunset, the freeze included; once the break reaches the sunset, what helps is the assumed ZK recovery. In the tested scenarios, the remaining exposure is owner behaviour rather than the priority rules. On that basis, accepting draft 11's result as a cost of having no freeze (option A) is the provisional design judgement, in preference to changing the priority rule (option B). That judgement is not a result of the simulation. Option B has not been modelled, so these results do not show that another priority rule would be ineffective, and its effect on owners who commit before a break is untested.

For wallet guidance it means the trigger itself has to be the signal to move. Against a silent attacker there may be no visible theft before a coin is gone, so a wallet that waits for one protects nobody.

## 5. What it does not change

Draft 11's findings for a zero gap stand. The silent attacker still does best at slow attack rates, and ES8 still offers no protection to owners who ignore the trigger. Draft 12 covers the ordering ES8 expects, with the trigger first. It does not cover a break that reaches real keys before any canary falls, which is draft 11's setting.

## 6. Limits

The lead time is fixed in each run and the same for every key. A break whose rate rises over time, or one that reaches a few real keys early and the rest later, is not modelled.

The Holm adjustment is taken within each gap, over its 30 settings. Across all 240 settings the counts could fall slightly; the direction of every result does not depend on it.

Only rates of 10 and 100 keys a day are run. Draft 11 found silence did not matter at 1,000 keys a day except when no owner was aware.

The strategy grid is draft 11's, and D is chosen from that finite set. The chosen strategy is the best tested, not necessarily the best possible. Draft 12.2 refines the grid around the sunset, which was the one place where the coarse grid changed a result. The attacker picks D by its mean on the training seeds, so where two choices nearly tie (9.9 and 9.99 days, say) the held-out result can differ slightly between them. Where the best D is the smallest tested (7 days) away from the sunset, the attacker's true best may be slightly better than reported. Future studies should search finely around every deadline in the rules they model. E3 commitments are still free and invisible, as in draft 11. An attacker who must make many commitments before spending may create an observable signal or pay a real cost. The commitment cost and visibility model is the next question (draft 13).

The freeze's results after its sunset rest entirely on the assumed 25% ZK recovery.

Response times are draft 9's, exponential with a 30-day mean. A slower population would lower the 90-day figures for owners who act on the trigger; it would not change what silence does to reactive owners.
