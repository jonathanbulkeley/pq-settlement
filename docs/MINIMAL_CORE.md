# ES8 minimal core: what a first soft fork must contain

Design note, 30 December 2026, draft 3.5. Not part of the specification. Section signs (§) refer to ES8.md, and "section" to this note. References are to ES8.md at revision 8.5.2 and to docs/UNPROTECTED\_COINS.md at draft 3.5.

ES8 is large for a soft fork: a trigger read from headers, graded evidence classes, escrow outputs with challenges, carrier inputs and evidence bundles, and, in the position note, a settlement cap. This note asks how much of that a first proposal needs, and what could follow in later soft forks. The answer is set by one property of soft forks, and it leaves less room to defer than the size of the design suggests.

## 1. The constraint

A soft fork can only make rules stricter. A later change that makes a previously invalid transaction valid is not a soft fork: nodes that enforce only the earlier rules reject the blocks that use it.

ES8's evidence grammar rejects everything it does not define. Of the evidence bundle, ES8 §6 says "A wrong tag, unknown version or kind, truncation, trailing bytes or a non-canonical compact size is invalid", and unknown kinds and escrow-evidence versions have their own rejection reasons (`EV.KIND`, `EV.ESCROW_VERSION`, §17). The reserved E2 kind (0x02, PACT) is therefore invalid today. Neither ES8.md, SPEC\_ES.md nor SETTLEMENT\_CAP.md describes how a kind would be enabled later.

So any later addition that gives someone a new way to spend U or to challenge an escrow would expand the set of valid transactions. Such a change could be deployed after the first soft fork, even after the trigger, as long as it is deployed before the new evidence or challenge path is used. Nodes enforcing only the first rules would reject blocks containing transactions that rely on the new permission, so every validating node would have to upgrade before that permission is exercised. If the capability must be available from the trigger, the upgrade must be deployed before the trigger. A capability that arrives after the trigger also leaves its users unprotected until then: an escrow that settles in the meantime, W blocks after its creation, cannot be reversed.

Such an addition could still be made by a hard fork. What it cannot be is a compatible soft fork under the initial evidence grammar.

Restrictions are different. A rule that only limits what is already valid, such as the settlement cap, can follow as an ordinary soft fork.

## 2. What the first soft fork must contain

The first soft fork must define every spending and challenge power it intends to support, together with the evidence transport and verification rules needed to exercise those powers. A later addition that expands the set of valid evidence or transactions cannot be introduced as a soft fork under the initial rules.

**Core state-transition rules**

1. **The trigger** (ES8 §7; SPEC\_ES ES0), from the canary or a fixed height.
2. **Classification of elliptic-curve inputs after the trigger, the E5 escrow (class 0x05) and settlement to D\_s** (§4, §7–§9). This is what lets a spend without evidence proceed instead of being frozen.
3. **E1 evidence and E1 challenges** (§6–§8). A rescue signed and anchored before the trigger spends in full and wins any challenge. This is the core protection.
4. **E3 commitments, 0x03 escrows and 0x13 re-escrows, with their priority rules** (§6–§9). This is the route for owners who act after the trigger. Because it grants a challenge power, it cannot be added later as a compatible soft fork.

**Evidence transport and verification**

5. **The carrier input and evidence bundle** (§2), **the committed form and commitment leaf** (§3), **the anchor proof with batching** (§5) and **the fee rule** (SPEC\_ES ES4). Batching adds an inner path to the anchor proof. It matters at the trigger, when every unprepared owner commits at once (§5).

ES8 keeps no claim state outside the UTXO set: each contest lives in an escrow output, and there is nothing to expire or delete (SPEC\_ES ES7, O5). That is the largest simplification the design already has.

## 3. What can follow as a later soft fork

- **The settlement cap** (docs/SETTLEMENT\_CAP.md, option 1 at C = 50 BTC). It restricts ordinary settlement throughput, with a one-escrow exception for an escrow larger than C, and adds no new spending or challenge power. Because it only restricts behaviour the core rules already permit, it can follow as a separate soft fork. Its absence changes settlement timing and concentration, not final allocations, in the scenario model (`model/DRAFT10_3.md`). It is not yet among ES8's rules, so leaving it out of the first soft fork removes nothing from the specification.
- **Any later tightening**, for example of the signature-hash modes accepted in evidence. Signature-hash rules are part of the security boundary of E1 and E3 evidence, so such a tightening must state how it treats evidence created before it activates, including commitments already anchored and challenges not yet made, and must not invalidate a protection path the first soft fork offered, such as an E1 rescue already anchored.

## 4. Capabilities that need a decision before the first soft fork

These would each add a power if enabled later.

| Capability | If included in the first soft fork | If left out |
| --- | --- | --- |
| E2 (PACT), reserved until the post-quantum recovery-key scheme is chosen (§6, §15) | A recovery-key route is available from the trigger | Enabling it later expands validity, so every node must upgrade before its first use |
| Seed proof (SPEC\_ES "Tier 4"): a challenge carrying a proof of knowledge of a hash preimage behind the private key, such as a seed or a minikey (§15) | Seed-based evidence can be recognised from the trigger | A later proof-based challenge power expands validity in the same way |
| Taproot script path: whether a P2TR script-path spend that runs only a SHRINCS check, possible under Hashcover, counts as E0 rather than as an elliptic-curve input (§15) | The classification is fixed in the first rules | A later reclassification as unrestricted expands what may be spent |

There is a choice between implementing a capability now and defining its future consensus treatment now. ES8 already does the second in the simplest form, by reserving E2's kind as invalid, but that form does not allow a later soft fork. The two obvious alternatives both fail. Accepting an unknown kind freely would let anyone take escrowed coins. Treating an unknown kind as E5 would be safe, but could never later grant a challenge power.

The design task is therefore to investigate whether the first soft fork can define a bounded future activation mechanism for reserved evidence kinds, such that a later activation only restricts or selects behaviour the initial rules already permit. This may prove impossible for some capabilities. A proof type that gives a claimant a new way to defeat an otherwise valid escrow is hard to introduce without expanding validity, and no generic mechanism is assumed here.

## 5. E3 is the central decision

### What the counts show

ES8 §17 lists 81 rejection reasons. Of these, 22 (`SIG.*` and `PROTO.*`) are the prototype re-checking Bitcoin's existing script rules or marking its own limits (§18), so 59 belong to the new consensus rules. Twelve of the 59 exist only for E3 and re-escrows.

| Code group | Codes |
| --- | --- |
| `CHAL.E3_*` | 6 |
| `CLASS.E3_*` | 3 |
| `DESC.E3_BOUND`, `DESC.E13_BOUND` | 2 |
| `ALLOC.REESCROW_HEIGHT_RANGE` | 1 |

Twenty-three of the 43 scenarios in `es8_vectors.json` use E3 evidence or re-escrows in some step: 13 of the 32 scenarios of revision 8.5.2, and 10 of the 11 added on 30 December 2026. Dropping E3 is the only change that would shrink the first soft fork materially. Because E3 cannot be added later as a compatible soft fork, deferring it would mean dropping it from the soft-fork path.

### What dropping it would change

Dropping E3 would be a change of policy, not only of size. Owners who prepared E1 evidence keep their protection. Owners who did not prepare lose the post-trigger commitment route, so the design comes to depend much more on preparation before the trigger, and failing to prepare costs more. ES8 would become close to pre-committed evidence with an escrow window.

### What E3 adds over spending first

For a key already exposed, an owner who spends first is protected without E3, since an E5 escrow cannot be challenged with E5 evidence. E3 adds three protections that a direct spend does not give.

1. **Keys still hidden.** A commitment does not reveal the key, so a thief cannot break the key while the owner's spend waits to be mined.
2. **Mempool races.** An E3 commitment protects through two routes. If U is still unspent, the owner's own E3 spend becomes valid once the anchor is k blocks deep (a ≤ h − k, §7). If a thief has spent U first, the owner's challenge against his E5 escrow is eligible only if the declared bound is at least k blocks below the escrow's creation height (bound ≤ e − k, §7 and §8 step 4). Since the anchor is at or below the bound (§8 step 2), this also places the anchor k blocks before the theft; the challenge itself has no depth check. A thief who already holds the key and whose E5 escrow is created, on the active chain, within k blocks of the bound therefore wins. The test is the escrow's creation height, not when the thief broadcasts: a reorg that moves the thief's block can move an escrow into or out of the window (scenario "reorg: E5 escrow moved within k of the owner's bound"). At k = 6 that window is about an hour. The owner's commitment does not reserve a challenge against every future E5 escrow; it protects only against escrows whose creation height on the active chain satisfies e ≥ bound + k. Otherwise competing claims are resolved under ES8's commitment-bound and evidence-priority rules. Keys still hidden are not exposed to the window, because a thief cannot break a key he has not seen.
3. **Block space at the trigger.** One OP\_RETURN carries a single 32-byte root over any number of commitments (§5). A larger batch does not enlarge the commitment transaction. It lengthens each owner's anchor proof by one 32-byte inner node per level, about log₂ of the batch size, within the carrier's size limit. The largest practical batch is set by the complete carrier and transaction limits, not only by the proof's growth. Many owners can therefore commit through few transactions instead of each needing room for a full spend at the busiest moment.

The value of the first two depends on how fast an attacker can break a key once it is revealed or once a spend is broadcast. Under slow attacks, owners may also have more time to commit before their keys are reached. The benefit depends on owner response times, the order in which keys are attacked and the priority rules, so the model's slow-attack results do not settle whether E3 is needed for owners who cannot prepare before the trigger. The third protection does not depend on attack speed.

### Why the current model cannot compare the two

The scenario model (`model/scenario_model.py`) has no mempool, no keys that are still hidden, no block-space limit on commitments and no distinction in when an attacker can react. In it, an owner using E3 commits and spends k later, while an owner without E3 would spend at once. A comparison in the current model would therefore show E3 as a delay and nothing else. A fair comparison of owner and attacker recovery with and without E3, and of its sensitivity to owner response time, needs four mechanisms modelled first:

1. a mempool, with spends that wait to be mined;
2. keys that stay hidden until their owner spends;
3. a block-space limit on commitments and spends at the trigger;
4. attacker observation and reaction, at three distinct points: when a spend enters the mempool, when it is included in a block, and when it has enough confirmations.

Owner response must also vary. The model should include owners who commit at once, owners who commit after a short delay, owners who commit only after seeing a public attack, and owners who never respond, with response speed allowed to vary with the value of the key. Draft 9 of the model already makes owners respond to a visible attack (`model/DRAFT9.md`).

### Position

E3 stays in the first soft fork. The burden is on showing that it is unnecessary, not only that it adds complexity.

## 6. Where the complexity lies

Rejection reasons count checks, not difficulty. The table reads the specification for six sources of implementation complexity and marks what E3 contributes. It is a reading of the text, not a measurement.

| Dimension | In the core | From E3 and re-escrows |
| --- | --- | --- |
| Persistent state | Escrow outputs in the UTXO set, each committing to a descriptor (§4); no other claim state (ES7) | Descriptor fields for the declared bound and, for 0x13, a stored settlement height |
| Cryptographic paths | Signatures of the committed transaction checked against U's prevout (ES5); tagged hashes; two Merkle paths per anchor proof (§5); the carrier signature | No new primitive; E3 reuses E1's paths |
| Validation dependencies | Block headers on the active chain for anchors (ES2) and for the trigger, with revalidation after a reorg that moves the canary (ES0) | Anchor depth of k blocks relative to the spend, and reorgs that move an anchor above its bound or change which bound is stronger |
| Challenge interactions | An E1 challenge is final (ES5) | Re-escrow chains, in which bounds only fall and each re-escrow can be challenged again (ES5) |
| Height arithmetic | Settlement height s = e + W, 32-bit height fields, no wrap-around (§7) | Bound eligibility (a ≤ bound, a ≤ h − k, bound ≤ e − k against 0x05, a strictly lower bound against 0x03 and 0x13) and the inherited s |
| Tests | 43 vector scenarios, mutation and differential testing against an independent Go implementation (DIFFERENTIAL.md), a real-node check on an unmodified Bitcoin Core (§13) | 23 of the 43 scenarios |

On this reading, E3 introduces no separate global claim state and no new cryptographic primitive. Its additional complexity is in descriptor fields, priority logic, deeper reorg cases and re-escrow chains, which together are the most intricate part of the rules.

### E3 test families

The table lists the test families E3 needs and their coverage on main as of 30 December 2026. Coverage was found by searching `es8_vectors.json`, `test_es8.py`, `mutate_es8.py` and `diff_fuzz.py` for scenario names, rejection reasons and the rejection messages `es8.py` maps to them, since most tests match on the message. Status is one of three: named deterministic test, mutation or fuzz coverage only, or not demonstrated. "Shared vector" means the case is also a scenario in `es8_vectors.json`, which a second implementation replays.

| Test family | Status | Evidence |
| --- | --- | --- |
| Boundary heights around e − k and h − k | Named deterministic test and shared vector, both sides | `test_e3_spend_one_block_short_of_k_deep_fails_and_exactly_k_deep_passes`, `test_e3_challenge_of_an_e5_escrow_at_the_e_minus_k_threshold`, `test_e3_thresholds_near_height_zero_do_not_wrap`; scenarios "E3 threshold: …" (five) |
| Reorgs across the thresholds | Named deterministic test and shared vector | `test_reorg_that_cuts_an_anchor_below_k_depth_invalidates_the_e3_spend` (stale proof `ANCHOR.MERKLE`, rebuilt proof `CLASS.E3_YOUNGER_THAN_K`), `test_reorg_that_moves_an_e5_escrow_within_k_of_the_bound_makes_it_unchallengeable`; scenarios "reorg: anchor moved one block later, below k depth at the spend height" and "reorg: E5 escrow moved within k of the owner's bound" |
| Other reorgs of anchors and bounds | Named deterministic test and shared vector | "reorg: commitment anchor removed", "reorg: anchor moved above its declared bound", "reorg: which commitment has the stronger bound" |
| Equal and strictly ordered bounds | Named deterministic test and shared vector | `test_85_equal_bounds_first_to_confirm_stands`, `test_newer_e3_cannot_challenge_an_older_one`; "8.5 thief challenges his own escrow" |
| Malformed or non-canonical E3 descriptors | Named deterministic test and shared vector | `test_e3_and_e5_descriptor_bounds` (`DESC.E3_BOUND`, `DESC.E5_BOUND`) and scenarios "descriptor bound: E3 escrow settled with a declared bound of 0" and "descriptor bound: E5 escrow settled with a declared bound of 1"; `test_85_re_escrow_descriptor_encoding` (`DESC.E13_BOUND`, parser test only); "malformed_challenge_encodings" |

The sequences the review asked for, as complete transaction sequences with an expected final state, are covered as follows.

| Sequence | Status | Evidence |
| --- | --- | --- |
| A reorg during a re-escrow chain | Named deterministic test and shared vector | `test_reorg_removing_only_the_latest_re_escrow_restores_the_previous_one` and scenario "reorg: only the latest re-escrow reorged out"; `test_85_reorg_removing_the_first_escrow_removes_its_re_escrows`, `test_85_reorg_changing_the_first_escrows_height_invalidates_the_old_re_escrow` |
| Several competing commitments with different bounds | Named deterministic test and shared vector | `test_85_e3_self_challenge_re_escrows_and_the_owners_lower_bound_reclaims`, `test_declared_bound_priority_is_not_chronological`; "8.5 re-escrow rules" |
| An E1 rescue after an E3 commitment | Named deterministic test and shared vector | `test_85_self_challenge_does_not_defeat_a_pre_trigger_rescue`; "e3_race_and_e1_rescue" |
| Settlement-height inheritance through successive re-escrows | Named deterministic test and shared vector | `test_85_settlement_height_is_inherited_not_restarted`, `test_successive_re_escrows_settle_only_at_the_inherited_height`; scenario "successive re-escrows settle only at the inherited height" |
| E3 commitment followed by a 0x13 re-escrow | Named deterministic test and shared vector | `test_older_bound_reclaims_a_newer_e3_escrow_u_versus_e`; "e3_race_and_e1_rescue" |

**Independent replay.** With the eleven scenarios added on 30 December 2026, `es8_vectors.json` holds 43 scenarios and 105 attempts (md5 `1db79458724a1ca11e62a996bd886ce5`); the 32 earlier scenarios and every other section are byte-identical to the revision 8.5.2 file. Each result below names its command and its log in `docs/verification/2026-12-30/`, and the four establish different things.

| Evidence | Command | Log | Result | What it shows |
| --- | --- | --- | --- | --- |
| Python test suite | `python3 -m pytest -v -p no:cacheprovider` (Python 3.13.18, pytest 9.1.1) | `pytest_run.txt` | 335 passed | The prototype's behaviour on the cases the tests construct |
| Shared-vector replay | `python3 replay_vectors.py` | `replay_vectors_run.txt` | 43 scenarios, 105 attempts, 0 mismatches | The vector file reproduces from the prototype |
| Mutation testing | `python3 mutate_es8.py` | `mutate_es8_run.txt` | 68 of 68 mutants killed | All 68 listed prototype mutants are killed by the test suite; this shows the tests detect those changes, not that every validation path is covered |
| Go replay | `go run . <dir>` at `fc36759` | `go_run_fc36759.txt`, `go_run_fc36759_counts_corrected_copy.txt` | 105 of 105 attempts; 789 of 790 checks, 790 of 790 with the counts corrected | A second implementation agrees on the shared cases |

The revision 8.5.2 Go implementation was run unchanged at commit `fc36759` on the branch `draft/per-pair-e1`, with Go 1.24.7, as `go run . <dir>`, where the directory holds `es8_vectors.json` and the two static vector files (`vectors_bip341_wallet_test_vectors.json`, md5 `d6046883f3a8f11135d5eb7e540526f5`; `vectors_core_sighash.json`, md5 `a39386736500d51b2f0680963d751589`). It reproduces all 105 attempts with matching outcomes, fees and single-violation reasons, and all 103 recorded pre-fork verdicts: 789 checks pass and one fails. The failing check is the fifth of its chain-replay smoke checks, `allOK && totalAttempts == 83` with `allOK := len(all) == 32` (`chain.go`, lines 358 and 369), a fixed count of the earlier file. In a copy not committed, changing only those two numbers to 43 and 105 makes all 790 checks pass. Both logs are kept, the unchanged run as the result and the corrected copy as evidence of the cause (`docs/verification/2026-12-30/`). The fix belongs to the implementation's maintainer.

**Agreement is not independent review.** The Go implementation was written by a separate AI model from the specification and vectors alone, without access to the prototype, and after delivery its chat was sent prototype code by mistake; its code has not changed since (`independent_go/PROVENANCE.md` at `fc36759`). The same file records that no person has reviewed the code. The replay therefore shows agreement between two implementations on 105 attempts. It does not establish independent human review or coverage of the full validation surface, which remain readiness conditions (section 7).

## 7. Readiness for activation

Deciding what belongs in the first soft fork is separate from deciding when it is ready to activate. ES8 already states two gates: the post-quantum carrier interface must exist (§14), and a second implementation must pass the acceptance list (§16). Before activation, the following should also hold.

1. Independent implementations agree on every consensus outcome under differential and mutation testing, including the rejection and its reason for malformed inputs, not only the acceptance of valid ones.
2. The full vector suite passes, including the boundary and adversarial cases in section 6 of this note.
3. Reorg behaviour is tested against realistic competing chains, covering the interactions of canary movement, trigger recalculation, competing E3 commitments, E5 escrows created and removed, re-escrow chains and settlement eligibility. The deterministic reorg vectors of section 6 do not by themselves satisfy this condition.
4. The maximum throughput of evidence and commitments is measured.
5. Node resource requirements, for anchor verification and carrier evidence, are bounded and shown by a reproducible benchmark at the largest evidence and carrier sizes the rules permit.
6. The activation mechanism and the canary are reviewed independently.
7. Each implementation's consensus code is reviewed by a person independent of its author, and the coverage of the full validation surface is recorded.

None of these is a reason to delay the design. They are the conditions for activating it.

### Decision register

The capabilities of section 4 can hold up the first soft fork, so each has a recorded outcome. The first three were decided on 30 December 2026. The fourth is accepted as concluded, and the conclusion is open to refutation in review.

| Decision | Outcome | Reason |
| --- | --- | --- |
| E2 (PACT) | Excluded from the first soft fork. Kind 0x02 stays reserved and invalid | E1 already protects prepared owners in full. E2 would add the choice of outputs after the trigger, but its long-lived recovery key and the PACT derivation each need review before wallets make PACTs (SPEC\_ES, "Before wallets are encouraged to make PACTs or commitments", items 1 and 2), and neither has begun. Enabling it later needs every node to upgrade before its first use (section 1) |
| Seed proof | Excluded from the first soft fork | No proof system or verification budget is specified. The only measured relation is the Casascius-style minikey, whose private key is the SHA-256 hash of a printed secret: 70 KiB with 2.2 ms to verify, or 6.7 KiB with 87 ms (docs/STRAWMAN.md). Proof size and verification cost for BIP-32 seeds are not established. The minikey relation could be specified on its own later, under the same condition as E2 |
| Taproot script path | Under Hashcover, a P2TR script-path spend counts as E0 when its leaf runs an authorizing SHRINCS check; key-path spends and every other script-path spend stay elliptic-curve inputs. Implementing it waits on a formal definition of that check (below) | A key-breaking attacker cannot produce a SHRINCS signature, so escrowing the spend would only delay owners who already used a post-quantum path. Counting it as E0 later would loosen the rules, so the policy is fixed now. ES8 §1 describes such a spend as possible under Hashcover, so under Waystone the question does not arise |
| Future activation | No safe bounded mechanism is available under ES8's current evidence grammar and spending model | Under the first rules an escrow can be spent only by an E1 or E3 challenge or by settlement. Any later evidence that lets a claimant take an escrow from its holder adds a valid spend, which is a loosening. A placeholder kind that is valid under the first rules would be usable by attackers before any later fork restricts it; one treated as E5 grants nothing. New evidence or challenge kinds therefore need an upgrade of every node before their first use. This is a result for the current grammar and spending model, not a general impossibility claim |

The converse of the Taproot question does not need a decision now. Whether a post-trigger spend of the new post-quantum output type whose authorization relies only on elliptic-curve checks should be escrowed is open (ES8 §1, §15), but escrowing it would only restrict, so it can follow as a later soft fork.

### The authorizing SHRINCS check needs a formal definition

The Taproot decision relies on a test that ES8 already uses twice without defining formally. The carrier rule says "the SHRINCS signature must sign this transaction under a key the script fixes, with a result the script depends on" (ES8 §1), and §15 applies the same standard to post-trigger spends of the new output type that rely only on elliptic-curve checks. The prototype does not implement the test: its carrier "is a stand-in" (ES8 §1). "A result the script depends on" is a semantic description, and two implementations could disagree on whether a script that ignores the check's result, reaches a branch that skips it, or contains it in an unexecuted path qualifies. One formal definition is therefore a prerequisite for the Taproot classification, and it should be shared by all three uses.

A candidate, to be checked against the `OP_CHECKSHRINCS` draft before adoption, is an execution rule. A leaf qualifies only if, on the path that executes, an `OP_CHECKSHRINCSVERIFY` actually executes (it is not inside a conditional branch that is skipped), its 48-byte key is a literal push in the leaf script rather than an element of the witness, and it verifies a SHRINCS signature over this transaction. Because `OP_CHECKSHRINCSVERIFY` fails the script when the check fails, success on the executed path is structurally required, without any reasoning about what the script would have done otherwise. `OP_CHECKSHRINCS` and `OP_CHECKSHRINCSADD` would qualify only through a fixed template, if one is defined. Under this rule a check whose result is ignored, a check in a branch that is not executed, and a check that succeeds as an unknown key type without verifying anything would all fail to qualify. Whether the rule is complete for Hashcover's semantics is open.

### Specification work these decisions create

1. **ES8 §1 and §7:** define the authorizing SHRINCS check formally, once, for the carrier rule, the Taproot classification and the §15 question; then classify a P2TR script-path spend whose leaf passes it as E0, and add rejection reasons if a spend claims the classification wrongly.
2. **ES8 §6 and §15:** state that E2 is excluded from the first soft fork and kind 0x02 stays reserved and invalid; state that the seed proof is excluded.
3. **Prototype, tests and vectors:** implement the Taproot classification in `es8.py`, with positive and negative vectors (a SHRINCS leaf that signs, one whose result the script ignores, one under an unknown key type, and a key-path spend of the same output). The Go implementation would then differ from the specification on these vectors until it is updated by an implementer independent of the prototype.

## 8. Proposed structure

1. **First soft fork:** the rules in section 2 of this note, as ES8 now specifies them, with decisions taken on the capabilities in section 4.
2. **A separate soft fork:** the settlement cap under option 1, once its open questions are settled and its consensus rules, edge cases and tests are written (SETTLEMENT\_CAP.md §9–§10).
3. **Presentation:** the core described in two sentences. Evidence made before the break wins. Otherwise the earliest eligible commitment under ES8's priority rules wins, and a spend nobody contests settles after a delay. The surrounding explanation should make clear that E1 and E3 are different evidence routes, and that not every post-trigger commitment outranks every other claim.

## 9. Open questions for review

1. The decision register concludes that no safe bounded activation mechanism exists for later evidence or challenge kinds. Can a mechanism be found that lets a later soft fork only restrict or select behaviour the first rules permit, while still granting a useful new challenge power?
2. What would a model need, beyond the four mechanisms in section 5 of this note, to compare owner and attacker recovery with and without E3 fairly?
