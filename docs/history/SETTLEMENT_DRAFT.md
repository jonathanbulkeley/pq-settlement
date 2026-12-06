# Evidence-graded settlement: draft rule set and rebuilt adversarial matrix

> **Historical working draft, superseded.** This is the first draft of the replacement, kept for its adversarial matrix and findings. Its open decisions were settled later, and `SPEC_ES.md` and `ES8.md` are authoritative: competing E3 commitments are ranked by declared bound, so an older commitment challenges a newer one (O2); the recovery key is many-time (O3); a committed transaction spends U plus carrier inputs only (O4); escrowed inputs pay no fee (O1, draft position kept). Where this file says "first confirmed wins" for E3, the later rule replaces it.

Status: working draft, 6 Dec 2026. Paper analysis only; nothing in the model or in Core has changed.
Position: no freeze in any form. First confirmed wins. Unchallenged theft settles to the spender.

## 1. Draft rules (ES0–ES7)

Every spend after the trigger T falls into one of five evidence classes. One of them, the old Tier 4 (seed proof), stays out of scope until it is specified.

| Class | Evidence carried by the spending transaction | Outcome |
|---|---|---|
| E0 | Post-quantum input (not elliptic-curve) | Ordinary spend |
| E1 | A commitment to this transaction's wtxid, anchored **before T** (the pre-signed rescue) | Settles immediately |
| E2 | A v2 PACT anchored **before T**, plus the recovery key's statement binding destination D, plus a signature over the transaction by D's post-quantum key | Settles immediately |
| E3 | A commitment to this transaction's wtxid, anchored **after T** and at least k blocks old | Escrow for W blocks; only E1 or E2 evidence can challenge it |
| E5 | No evidence | Escrow for W blocks; E1, E2 or E3 evidence can challenge it |

- **ES0 (trigger).** T is a height fixed by the deployment, or derived from header signalling. Either way, every node can compute it from headers alone.
- **ES1 (classification).** Each elliptic-curve input of a transaction mined at height ≥ T is classed E1, E2, E3 or E5 by the evidence attached to it. Inputs without valid E1/E2 evidence are escrowed.
- **ES2 (anchors).** All evidence is self-contained. Each anchor is carried as a merkle path from the anchoring transaction to a block header on the active chain, plus that block's height. Nodes look nothing up except headers.
- **ES3 (escrow output).** Each escrowed input creates exactly one escrow output:
  - its value equals the input's value;
  - it commits to the input's outpoint, its prevout (amount and scriptPubKey), its class (E3 or E5) and the spender's destination D_s.
- **ES4 (fees).** An escrowed input pays no fee. The fee comes from E0, E1 or E2 inputs in the same transaction. *Open decision O1:* allow instead a fixed per-input fee cap.
- **ES5 (challenge).** Before the escrow output is W blocks old, any transaction can spend it by presenting evidence of an allowed class for the committed outpoint:
  - the first such transaction to be mined wins;
  - the escrow then pays the destination the evidence fixes: the committed transaction's outputs for E1/E3, or D's signature for E2.
  - An E3 challenge's commitment must be at least k blocks older than the escrow output.
- **ES6 (settlement).** Once the escrow output is W blocks old, it can be spent only to D_s. The age is a relative lock read from the coin's height in the UTXO set. The result is an ordinary output.
- **ES7 (no sunset).** Sunset existed only to bound the rule store. With no store, the rules need none. Whether to retire elliptic-curve spends entirely is a separate policy choice.

Parameters: k (age of an E3 commitment) and W (escrow window). *Open decision O2:* set k ≥ W (see §3, finding F3).

## 2. The stateless claim, tested check by check

| Check | Data it needs | Already held by every node, including pruned ones? | Verdict |
|---|---|---|---|
| T reached | Headers or a deployment parameter | Yes | Stateless |
| E1/E3 anchor | Merkle path + header at that height on the active chain | Yes (all nodes keep all headers) | Stateless |
| E1/E3 commitment matches the transaction | The transaction's own wtxid | In the transaction | Stateless |
| E2 PACT opening | Salt, BIP-322 proof, recovery key: all carried | In the transaction | Stateless |
| E2 destination binding | The recovery key's statement, re-sent with every spend | In the transaction | Stateless, but see F2 |
| E2 authorization | Signature by D's post-quantum key | In the transaction | Stateless (needs a PQ signature check in consensus, as E0 does) |
| Escrow output consistency at creation | The spent prevout | UTXO set, at creation | Stateless |
| Escrow age for ES5/ES6 | The coin's creation height | UTXO set: `Coin::nHeight` (src/coins.h:55) | Stateless |
| Challenge signature on a committed transaction | Prevouts of that transaction's other inputs, supplied by the challenger | Not held. The sighash commits to them (fully under taproot; to the spent input under legacy), so false data fails the signature check | Stateless, INFERENCE 80 |
| Reorg handling | Revalidation of mempool transactions whose anchors or ages change | Core already revalidates coinbase maturity and sequence locks (`removeForReorg`, src/txmempool.h:331) | Same shape as existing code |

**Result (INFERENCE 80).** If the rules above hold, consensus needs only the UTXO set and the header chain:
- no rule store, group table, registration index, binding table or sunset pruning;
- no extra assumeUTXO snapshot section.

The round-27 machinery would become unnecessary. That covers LevelDB rule store, change records, swap recovery and PQS2.

This rests on reading the rules, not on running code. A model implementation is the next test.

## 3. Findings from the rebuild

- **F1. A post-trigger commitment is forgeable evidence for exposed keys (FACT 100 from model.py `can_sign`/`knows_pubkey`; consequence INFERENCE 95).**
  - A quantum thief who knows the public key can commit k blocks ahead.
  - If E3 settled immediately, a thief would use it on every exposed key and bypass every escrow. PACT and pre-signed rescue holders would lose their challenge window.
  - Telling hidden keys from exposed ones needs a history of key exposure, which is state. Address reuse makes that history unavoidable.
  - Fix adopted above: E3 is escrowed, and pre-T evidence (E1/E2) can challenge it. Commitments made before T stay unforgeable because quantum capability is dated at T.
- **F2. A one-time recovery key cannot be policed without state (INFERENCE 95).**
  - The model refuses a second destination statement through a binding table (`_check_pact`, model.py:526–536). A stateless rule cannot see a first statement.
  - Options:
    - (a) Accept any statement. A second one can only come from the owner, so wallets must sign once. A one-time scheme signing twice can expose the key to forgery.
    - (b) Make the recovery key a many-time scheme, which costs signature size.
  - *Open decision O3.* PACT v1 is dropped: its destination binding (the earliest commitment before disclosure) is inherently stateful.
- **F3. Censorship equivalence when k ≥ W (INFERENCE 80).**
  - Under strict first-confirmed-wins, two E3 spends of the same hidden-key coin do not challenge each other.
  - A thief who censors the owner's reveal for k blocks can mint his own E3 commitment and win.
  - Taking an E5 escrow instead, the thief must censor the owner's challenge for W blocks.
  - With k ≥ W, the E3 route gives the thief nothing over the existing censorship bound. This keeps first-confirmed-wins without the old "older commitment wins" rule. The alternative is to let an older E3 commitment challenge a newer one, which is stateless but reintroduces a priority rule. *Open decision O2.*
- **F4. Fees from escrowed inputs reopen the miner-thief attack (INFERENCE 95).**
  - A quantum miner could spend a victim's coin entirely as fee in his own block.
  - The old design escrowed fees. The stateless design forbids them (ES4).
  - Cost: an unprepared owner needs a sponsor input (post-quantum or E1/E2), or a cap (O1).
- **F5. Mass theft costs one challenge per escrow output (INFERENCE 95).** The old standing claim covered every group at a script. Now each escrow output is challenged separately, though one transaction can batch many challenges. Cost scales with the number of thefts, not the number of owners.
- **F6. Multi-input committed transactions used as challenges (open).**
  - Suppose an E1/E3 challenge presents a committed transaction that also spent other coins.
  - The rule must say how much of its outputs the one escrow pays.
  - Simplest rule: a challenge needs a committed transaction with a single input. *Open decision O4.*

## 4. Rebuilt adversarial matrix (test_attacks.py, 86 tests)

The new outcome is shown first; the old mechanism follows where it changed.

### Keep: 34 tests (outcome and intent unchanged; harness to be ported)

| Area | Tests |
|---|---|
| Theft fallback, no freeze | unclaimed_theft_settles_to_thief_no_freeze; escrow_cannot_be_spent_or_resolved_early |
| Escrow output integrity (old R1 labels; now ES3) | r1_ordinary_output_cannot_be_funded_by_ec_input; r1_relabel_victim_value_under_own_script_rejected; r1_label_not_an_input_rejected; r2_recursion_removed_settlement_is_ordinary_output |
| Classification | r2_hybrid_is_not_ec_but_ec_with_timelock_is; r9_pqsb_style_input_is_delayed_not_lost |
| Commitments | r2_squatting_every_block_has_no_effect; r2_commitment_binds_the_whole_transaction; non_quantum_squatter_cannot_use_commit_claims; hidden_key_thief_cannot_precommit_without_pubkey; hidden_key_precommit_without_pubkey_cannot_be_used_after_exposure |
| Hidden-key race | hidden_key_race_owner_wins_without_censorship; hidden_key_censored_owner_who_does_nothing_loses_LIMITATION |
| Accepted limitations | quantum_thief_precommit_beats_unbacked_exposed_owner_LIMITATION; r10_offchain_fresh_precommit_beats_unbacked_owner_LIMITATION; r3_unbacked_payment_can_be_reversed_by_payer_LIMITATION |
| PACT anchoring and copying | pact_anchored_after_trigger_is_rejected; r3_R6_invariant_pre_trigger_pact_usable_against_later_escrow; r3_copied_pact_after_disclosure_is_useless; r7_thief_attaching_a_disclosed_pact_gains_nothing; pact_backed_spend_ignores_commit_claims |
| v2 destination binding | r11_v2_stolen_package_cannot_choose_destination; r11_v2_one_step_claim_cannot_be_redirected_by_a_copier; r11_v2_stolen_package_on_a_thieves_backing_is_invalid; r12_thief_reusing_alices_statement_on_his_spend_gains_nothing; r12_thief_with_stolen_v2_package_cannot_claim_first; r12_repeat_claims_resend_one_statement (now required: every spend re-sends the statement) |
| Fees, chain | r3_fee_paid_from_pq_input_reaches_miner_immediately; reorg_state_is_a_function_of_the_active_chain; reorg_moving_the_trigger_changes_which_rules_apply; classical_attacker_cannot_sign_exposed_key; quantum_capability_is_dated |

### Change: 19 tests (same scenario, different mechanism or outcome)

| Test | New expectation |
|---|---|
| basic_theft_and_challenge_returns_everything_including_fee | The escrow returns the full input; no fee was taken from it (ES4) |
| r2_fee_split_across_many_inputs_is_reclaimed | A fee drawn from escrowed inputs makes the transaction invalid (or is capped under O1) |
| r2_expired_commitment_cannot_be_used | R0 expiry existed for the index; without the index the test becomes "an old commitment is still valid evidence", pending a decision |
| r3_former_controller_beats_current_owner_LIMITATION | Still a limitation. Now Alice's E2 spend settles immediately and Carol can only win by spending first |
| r3_pact_backed_payment_cannot_be_reversed_and_miner_keeps_fee | E2 is immediate; the fee comes from the E2 input |
| r3_pact_burning_one_disclosure_protects_later_thefts | One PACT still protects every later theft, but each escrow needs its own challenge (F5) |
| r3_mass_theft_one_claim_protects_all_groups | 200 escrows, 200 challenges, batched into a few transactions (F5) |
| hidden_key_censored_owner_recovers_with_commit_claim | Holds only while censorship lasts under k blocks; F3 and O2 |
| r7_copied_backing_loses_even_if_it_confirms_before_owner_discloses | A copier without D's signature is E5, so it is escrowed and challengeable |
| r7_owner_backed_payments_still_final | E2: paying a merchant is final once D signs |
| r11_v2_owner_backed_payment_still_final | Same as above |
| r7_thief_cannot_escape_claim_by_bundling_a_fresh_coin | Escrow is per input, so bundling has no effect |
| r10_offchain_precommit_loses_to_a_pact | The thief's E3 spend is escrowed; the owner's E2 challenge wins within W |
| r10_refreshed_precommit_still_wins_unbacked_LIMITATION | No refresh needed; one commitment lasts. The limitation is cheaper for the thief |
| r10_commitment_age_boundary_at_group_creation | Becomes the k boundary against the escrow's height (ES5) |
| r12_second_statement_for_another_destination_is_refused | Cannot be refused without state; F2 and O3 |
| r12_three_backed_payments_never_use_the_recovery_key_again | True only if every spend re-sends the one statement; F2 |
| r12_full_lifecycle | Rewritten for ES0–ES6 |
| r13_reorg_removing_the_claim_before_window_close | A challenge reorged out leaves the escrow to settle to D_s unless it is re-mined within W |

### Drop: 33 tests (the mechanism no longer exists)

| Removed mechanism | Tests |
|---|---|
| Oldest-anchor priority and tie-breaks | r2_newer_pact_challenging_first_loses_to_older_pact_later; r3_default_anchor_unbacked_group_loses_to_any_pre_trigger_pact; r5_resolution_priority_table; r13_equal_anchors_resolved_by_lowest_pact_commitment; r3_copier_racing_in_mempool_loses_tie_break |
| Registrations, coverage and re-registration | r4_script_reuse_new_coins_are_not_captured_by_old_claim; r4_reregistration_protects_coins_stolen_after_disclosure; r4_reregistration_by_others_redirects_owner_unbacked_spend_LIMITATION; r4_copier_reregistering_for_uncovered_coins_still_pays_owner; r4_mempool_copier_cannot_capture_the_binding; r8_mixed_old_new_coverage; r9_coverage_policy_worked_example |
| Sunset and pruning | r4_sunset_claims_after_T_plus_E_are_invalid; r4_state_is_pruned_after_sunset_and_late_resolution_still_correct; r7_partial_resolution_then_long_delay_past_pruning_keeps_the_winner; r10_commitment_index_is_pruned_at_R0; params_R0_must_exceed_k; r10_ancient_precommit_counts_for_nothing |
| Claim deadlines | r5_effective_deadline_last_commit_block_succeeds; r5_effective_deadline_one_block_late_fails; r13_v2_claim_in_the_last_eligible_block_counts; r13_v2_claim_one_block_late_does_not_count |
| Group resolution | r6_group_resolves_in_parts_with_the_same_fixed_winner; r7_any_resolution_order_gives_every_output_the_same_winner; r7_reorg_after_one_output_resolved_replays_to_the_same_outcome; r7_duplicate_resolution_in_one_block_is_invalid; r13_same_pact_claimed_twice_in_one_block (now an ordinary double spend); r13_claim_and_backed_spend_disclosed_in_the_same_block |
| Fee escrow | r7_fee_escrow_resolved_last_follows_the_same_winner; r3_coinbase_fee_escrows_one_per_tx_origin_pair |
| PACT v1 | r11_v1_stolen_package_substitutes_destination_LIMITATION; r11_v1_which_material_suffices; r11_v1_one_step_claim_is_invalid |

### Core-level harnesses (not classified test by test)

- The following exist to exercise the rule store: crash_matrix, crash_recovery, snapshot, pruned_node, deep_reorg, r4/r6 two-node, bench_groups and bench_state. If §2 holds, they test machinery the new design does not have (INFERENCE 80).
- The mempool and fee harnesses need review against ES4: mempool_adversarial, mempool_template, fee_*, miner_choice.

## 5. Open decisions (the user's)

- **O1.** Fees from escrowed inputs: forbid them (draft), or allow a fixed per-input cap.
- **O2.** Choose k relative to W. k ≥ W keeps strict first-confirmed-wins (F3). The alternative lets an older E3 commitment challenge a newer one.
- **O3.** Recovery key: one-time with wallet discipline, or many-time.
- **O4.** Challenges using committed transactions with several inputs: allow only single-input ones, or define a split.
- **O5.** Whether old commitments expire, now that no index forces it.

## 6. Next steps

1. Implement ES0–ES7 as a second model (`model_es.py`), leaving Phase 4 intact. Port the 34 kept tests and the 19 changed ones.
2. Add an instrumented check that the model's validation reads nothing but the transaction, the UTXO entry and headers. This is the executable form of the stateless claim.
3. Only then estimate the Core diff.
