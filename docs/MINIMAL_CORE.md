# ES8 minimal core: what a first soft fork must contain

Design note, 30 December 2026, draft 3.15. Not part of the specification. Section signs (§) refer to ES8.md, and "section" to this note. References are to ES8.md at revision 8.5.2 and to docs/UNPROTECTED\_COINS.md at draft 3.5.

ES8 is large for a soft fork: a trigger read from headers, graded evidence classes, escrow outputs with challenges, carrier inputs and evidence bundles, and, in the position note, a settlement cap. This note asks how much of that a first proposal needs, and what could follow in later soft forks. The answer is set by one property of soft forks, and it leaves less room to defer than the size of the design suggests.

## 1. The constraint

A soft fork can only make rules stricter. A later change that makes a previously invalid transaction valid is not a soft fork: nodes that enforce only the earlier rules reject the blocks that use it.

ES8's evidence grammar rejects everything it does not define. Of the evidence bundle, ES8 §6 says "A wrong tag, unknown version or kind, truncation, trailing bytes or a non-canonical compact size is invalid", and unknown kinds and escrow-evidence versions have their own rejection reasons (`EV.KIND`, `EV.ESCROW_VERSION`, §17). The reserved E2 kind (0x02, PACT) is therefore invalid today. Neither ES8.md, SPEC\_ES.md nor SETTLEMENT\_CAP.md describes how a kind would be enabled later.

So any later addition that gives someone a new way to spend U or to challenge an escrow would expand the set of valid transactions. Such a change could be deployed after the first soft fork, even after the trigger, as long as it is deployed before the new evidence or challenge path is used. Nodes enforcing only the first rules would reject blocks containing transactions that rely on the new permission, so the new permission is safe to exercise only once the network's deployment process has made enforcement of the new rules effectively universal among miners and the nodes users rely on; no deployment can guarantee that every node upgrades. If the capability must be available from the trigger, the upgrade must be deployed before the trigger. A capability that arrives after the trigger also leaves its users unprotected until then: an escrow that settles in the meantime, W blocks after its creation, cannot be reversed.

Such an addition could still be made by a hard fork. What it cannot be is a compatible soft fork under the initial evidence grammar.

Restrictions are different. A rule that only limits what is already valid, such as the settlement cap, can follow as an ordinary soft fork.

## 2. What the first soft fork must contain

The first soft fork must define every spending and challenge power it intends to support, together with the evidence transport and verification rules needed to exercise those powers. A later addition that expands the set of valid evidence or transactions cannot be introduced as a soft fork under the initial rules.

**Core state-transition rules**

1. **The trigger** (ES8 §7; SPEC\_ES ES0), from the canary or a fixed height.
2. **Classification of elliptic-curve inputs after the trigger, the E5 escrow (class 0x05) and settlement to D\_s** (§4, §7–§9). This is what lets a spend without evidence proceed instead of being frozen.
3. **E1 evidence and E1 challenges** (§6–§8). A rescue signed and anchored before the trigger spends in full and wins any challenge. This is the core protection.
4. **E3 commitments, 0x03 escrows and 0x13 re-escrows, with their priority rules** (§6–§9). This is the route for owners who act after the trigger, provided they act before a thief's escrow exists: an E3 commitment can challenge an E5 escrow only if its bound is at least k blocks below the escrow's creation height. E3 gives no recovery to a P2TR owner who cannot sign through the key path, because evidence for a P2TR U must be signed through the key path; such an owner must confirm a qualifying SHRINCS spend before an attacker confirms a competing key-path spend, or hold the coin in an output type with no key path, such as P2MR. Because it grants a challenge power, it cannot be added later as a compatible soft fork.

**Evidence transport and verification**

5. **The carrier input and evidence bundle** (§2), **the committed form and commitment leaf** (§3), **the anchor proof with batching** (§5) and **the fee rule** (SPEC\_ES ES4). Batching adds an inner path to the anchor proof. It matters at the trigger, when every unprepared owner commits at once (§5).

ES8 keeps no claim state outside the UTXO set: each contest lives in an escrow output, and there is nothing to expire or delete (SPEC\_ES ES7, O5). That is the largest simplification the design already has.

## 3. What can follow as a later soft fork

- **The settlement cap** (docs/SETTLEMENT\_CAP.md, option 1 at C = 50 BTC). It restricts ordinary settlement throughput, with a one-escrow exception for an escrow larger than C, and adds no new spending or challenge power. Because it only restricts behaviour the core rules already permit, it can follow as a separate soft fork. Its absence changes settlement timing and concentration, not final allocations, in the scenario model (`model/DRAFT10_3.md`). It is not yet among ES8's rules, so leaving it out of the first soft fork removes nothing from the specification.
- **Any later tightening**, for example of the signature-hash modes accepted in evidence. Signature-hash rules are part of the security boundary of E1 and E3 evidence, so such a tightening must state how it treats evidence created before it activates, including commitments already anchored and challenges not yet made, and must not invalidate a protection path the first soft fork offered, such as an E1 rescue already anchored. Four cases differ and each needs its own answer: evidence created and spent before activation; evidence committed before activation and spent after it; an escrow created under the earlier rules; and a challenge made after activation against an escrow created before it. The later soft fork must say whether it grandfathers existing evidence, applies the new rule to every later spend, or provides a transition period. This note does not choose among them.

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

1. **Keys still hidden.** A commitment does not reveal the key, so a thief cannot break the key while the owner's spend waits to be mined. This applies only to output types whose public key is not yet public, such as P2PKH, P2WPKH and P2WSH whose key has never appeared in a spend. It does not apply to P2TR or bare P2PK, whose key is in the output itself from the moment it is created; for those, E3's benefits are the commitment race and block space (items 2 and 3).
2. **Mempool races.** An E3 commitment protects through two routes. If U is still unspent, the owner's own E3 spend becomes valid once the anchor is k blocks deep (a ≤ h − k, §7). If a thief has spent U first, the owner's challenge against his E5 escrow is eligible only if the declared bound is at least k blocks below the escrow's creation height (bound ≤ e − k, §7 and §8 step 4). Since the anchor is at or below the bound (§8 step 2), this also places the anchor k blocks before the theft; the challenge itself has no depth check. A thief who already holds the key and whose E5 escrow is created, on the active chain, within k blocks of the bound therefore wins. The test is the escrow's creation height, not when the thief broadcasts: a reorg that moves the thief's block can move an escrow into or out of the window (scenario "reorg: E5 escrow moved within k of the owner's bound"). At k = 6 that window is about an hour. The owner's commitment does not reserve a challenge against every future E5 escrow; it protects only against escrows whose creation height on the active chain satisfies e ≥ bound + k. Otherwise competing claims are resolved under ES8's commitment-bound and evidence-priority rules. Keys still hidden are not exposed to the window, because a thief cannot break a key he has not seen.
3. **Block space at the trigger.** One OP\_RETURN carries a single 32-byte root over any number of commitments (§5). A larger batch does not enlarge the commitment transaction. It lengthens each owner's anchor proof by one 32-byte inner node per level, about log₂ of the batch size, within the carrier's size limit. The largest practical batch is set by the complete carrier and transaction limits, not only by the proof's growth. Many owners can therefore commit through few transactions instead of each needing room for a full spend at the busiest moment.

The value of the first two depends on how fast an attacker can break a key once it is revealed or once a spend is broadcast. Under slow attacks, owners may also have more time to commit before their keys are reached. The benefit depends on owner response times, the order in which keys are attacked and the priority rules, so the model's slow-attack results do not settle whether E3 is needed for owners who cannot prepare before the trigger. The third protection does not depend on attack speed.

### Why the current model cannot compare the two

The scenario model (`model/scenario_model.py`) has no mempool, no distinction between keys that are public and keys that are still hidden, no block-space limit on commitments and no distinction in when an attacker can react. In it, an owner using E3 commits and spends k later, while an owner without E3 would spend at once. A comparison in the current model would therefore show E3 as a delay and nothing else. A fair comparison of owner and attacker recovery with and without E3, and of its sensitivity to owner response time, needs four mechanisms modelled first:

1. a mempool, with spends that wait to be mined;
2. what the attacker knows, by output type: keys already public in the output (P2TR, bare P2PK), keys revealed only when a spend is broadcast, keys revealed earlier through reuse or other public transactions, and keys the attacker never learns. Without this distinction the model would credit P2TR outputs with a hidden-key benefit they do not have;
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
| Taproot script path | Assuming the adopted proposal enables SHRINCS checks in P2TR script paths (see the working assumption below), a P2TR script-path spend counts as E0 when its leaf passes the authorizing SHRINCS predicate; key-path spends and every other script-path spend stay elliptic-curve inputs. The predicate is defined below | The predicate shows only that this spend was authorized by SHRINCS; it does not make the output secure, because the key path stays open to an attacker able to derive the elliptic-curve key. Classification cannot change that route: a key-path spend is an elliptic-curve input under either choice, escrowed and challengeable as for any P2TR coin. The rule is a first-confirmed-spend rule. What classification decides is what happens to the owner's SHRINCS spend once it is mined. As E0 it is settled under ES8 at once and is not subject to an ES8 challenge, though, like every transaction, it remains subject to ordinary reorganisation. Escrowed, it would be open for W blocks to an E3 challenge, and such an attacker can sign an E3 commitment for U through the key path and anchor it early, so escrowing would add a route for the attacker rather than remove one (the race vectors below). If the attacker's key-path spend is mined first, the owner recovers only through E1 or E3 evidence signed through the key path, as for any P2TR coin; an owner who cannot sign through the key path has no recovery route (the next row). Counting the spend as E0 later would loosen the rules, so the policy is fixed now. ES8 §1 describes such a spend as possible under Hashcover, so under Waystone the question does not arise |
| Script-path U in evidence | Excluded from the first soft fork. For a P2TR coin, U's signature in E1 or E3 evidence must be a key-path signature, as the prototype already implements | Verifying a script-path spend as evidence means running a leaf as data inside evidence, and a SHRINCS signature of up to 5,778 bytes would nearly fill a 6,000-byte carrier bundle on its own (ES8 §14). The cost falls on P2TR owners who cannot sign through the key path, for example with an unspendable internal key, whose discrete logarithm an attacker able to derive elliptic-curve keys can still find. They are protected only if their SHRINCS spend confirms first; a P2MR output, which has no key path, is the protected route for them. Admitting such evidence later would loosen the rules, so the exclusion is effectively permanent |
| Future activation | No safe bounded mechanism is available under ES8's current evidence grammar and spending model | Under the first rules an escrow can be spent only by an E1 or E3 challenge or by settlement. Any later evidence that lets a claimant take an escrow from its holder adds a valid spend, which is a loosening. A placeholder kind that is valid under the first rules would be usable by attackers before any later fork restricts it; one treated as E5 grants nothing. New evidence or challenge kinds therefore need an upgrade of every node before their first use. This is a result for the current grammar and spending model, not a general impossibility claim |

The converse of the Taproot question also needs a recorded decision. Whether a post-trigger spend of the new post-quantum output type whose authorization relies only on elliptic-curve checks should be escrowed is open (ES8 §1, §15). Escrowing it would restrict, but it cannot be done later by extending ES8's escrow, because a bundle may hold entries only for elliptic-curve inputs (ES8 §6) and an escrow-form output must be named by one (§4). Recovery through a SHRINCS path in the same output, decision (B) in §15, cannot be added later as a new evidence kind. A separate mechanism in a later soft fork may be possible but has not been designed (question 5 in section 9). Both decisions should be recorded before the first activation, including whether the first soft fork provides the protection or deliberately leaves it to a separate future mechanism. Classification by output type does not establish post-quantum security. The protection of a new output type depends on the key type each leaf uses, and Waystone's draft BIPs of 30 December 2026 allow secp256k1 alone.

### Working assumption for the Taproot decision

ES8 §14 describes Hashcover as of 10 December 2026: the `OP_CHECKSHRINCS` draft defines three SHRINCS opcodes in tapscript (leaf version 0xc0), in place of `OP_SUCCESS210` to `OP_SUCCESS212`, and also enables them in P2TR script paths. Hashstone, published on 19 December 2026 as Hashcover with P-521 added, is reported to add P-521 verification to CHECKSIG and to give SHRINCS a dedicated opcode. The sources available when this note was drafted did not name that opcode or say whether it is available in P2TR script paths.

**The pinned opcode text.** ES8 depends on `bip-checkshrincs.md` in the repository `bitcoin-hashcover/bips`, branch `p2mr-checkshrincs`, at commit `d8af116806fadf8092167b71ec69bda1fa772659` where the file is git blob `7bc46577801d42d57cb390917d06cf14745f3403`. The commit and blob are the normative references; the branch moves, and the commit date, 14 December 2026, is information only. The file identifies itself as a draft with no BIP number ("BIP: ?"), and its opcode assignments and deployment are provisional. At that commit it states the following, which this note relies on:

- It defines three opcodes in tapscript, leaf version 0xc0, in place of `OP_SUCCESS210` to `OP_SUCCESS212`: `OP_CHECKSHRINCS` (0xd2), `OP_CHECKSHRINCSVERIFY` (0xd3) and `OP_CHECKSHRINCSADD` (0xd4).
- "The opcodes work wherever tapscript runs: P2MR … leaves and P2TR script paths." This confirms the working assumption for the Hashcover opcodes.
- A SHRINCS public key is 48 bytes, "pinned to version 0.2.0 (commit `7bfbd44` of bitcoin/bips#2407)" of the SHRINCS specification, which has since been assigned BIP-363. A non-empty key of any other length is an unknown key type: the check pushes true without verifying anything.
- The signature message is BIP342's, with `key_version` 0x03 and the fixed context string `"bitcoin/tapscript"`. A signature of the exact length its first byte implies uses SIGHASH_DEFAULT; one byte longer, the last byte is the hash type, and an explicit 0x00 fails the script. A hash type invalid under BIP341 fails the script.
- A signature of any other length fails the script, and so does a non-empty signature that does not verify, for all three opcodes. An empty signature makes `OP_CHECKSHRINCS` push false. `OP_CHECKSHRINCSVERIFY` runs `OP_CHECKSHRINCS` and fails the script if the result is false.
- In a script that contains any of the three opcodes anywhere, unexecuted branches included, initial stack elements and pushes may be up to 6,000 bytes instead of 520. This is a static rule of the opcode, not part of the predicate, but an implementation of the predicate runs inside it.

Hashstone, as reported, may replace these opcodes. The pinned commit is evidence for the design, not the consensus dependency: an implementation of the predicate must be built against the adopted opcode specification, and if that text differs from this commit, every statement in this section and the next that depends on it, and every vector that relies on it, must be checked against the adopted text first. This is a hard gate for implementation.

The Taproot decision assumes that the adopted proposal enables a SHRINCS check in P2TR script paths. Two contingencies follow.

1. **If no SHRINCS check is available in P2TR script paths,** the E0 rule for P2TR script paths never applies and is removed. No other rule depends on it; the predicate below still governs carriers and the §15 question.
2. **If the adopted SHRINCS opcode, as pinned, has no verify form,** the predicate's qualifying form becomes a fixed template, defined in the specification and covered by its own positive and negative vectors before any implementation recognises it.

### The authorizing SHRINCS predicate

ES8 already relies on this test twice without defining it formally. The carrier rule says "the SHRINCS signature must sign this transaction under a key the script fixes, with a result the script depends on" (ES8 §1), and §15 applies the same standard to post-trigger spends of the new output type that rely only on elliptic-curve checks. The prototype does not implement the test: its carrier "is a stand-in" (ES8 §1). "A result the script depends on" is a semantic description, and two implementations could disagree on whether a script that ignores the check's result, reaches a branch that skips it, or contains it in an unexecuted path qualifies. The predicate below replaces it, once, for all three uses.

The predicate has two layers. ES8 defines the first. The second belongs to the BIP of the adopted SHRINCS opcode, and ES8 refers to it without restating it.

**Layer 1, defined by ES8: which execution qualifies.** A spend of an input through a leaf satisfies the authorizing SHRINCS predicate if and only if, during the execution of that leaf by the script interpreter for this input:

1. a qualifying SHRINCS check is executed, meaning it is reached on the executed path and not inside a conditional branch that is skipped. Two forms qualify: `OP_CHECKSHRINCSVERIFY` anywhere in the leaf, and `OP_CHECKSHRINCS` when it is the last opcode of the leaf script (the fixed template below);
2. in the leaf script parsed into instructions, the instruction immediately before the opcode is the one-byte push opcode 0x30 with the 48 bytes that follow it as its payload, and that payload is the key the opcode consumes;
3. the check verifies (layer 2) with a signature whose hash type is SIGHASH_DEFAULT or SIGHASH_ALL, without ANYONECANPAY, so that the opcode does not fail the script; and
4. the leaf script as a whole succeeds.

**Why the key rule is literal.** ES8 §1 requires "a key the script fixes". Tracking whether a key was fixed by the script through `OP_DUP`, `OP_SWAP`, the alternate stack or other operations would need a provenance rule that every implementation applies identically. Condition 2 avoids it. Because the push and the opcode are adjacent, no conditional can separate them, the push is executed exactly when the opcode is, and the element the opcode consumes as its key is that push. A key that is duplicated, moved, computed or taken from the witness does not qualify, even when its value equals a pushed key. Condition 2 is stated on parsed instructions, not raw bytes. The script is parsed from its first byte into instructions in the usual way, each push opcode taking its payload with it, so a byte 0x30 that lies inside another push's payload is part of that payload and never begins an instruction. The condition holds when the parsed instruction before the qualifying opcode is opcode 0x30, its payload is the next 48 bytes, and the next parsed instruction is the qualifying opcode, which then consumes that payload as its key. This is the minimal encoding of a 48-byte push. Non-minimal push encodings are valid under consensus. BIP342 bases tapscript on the P2WSH rules of BIP141 and lists its changes to them: disabled `OP_CHECKMULTISIG`, consensus-enforced MINIMALIF, `OP_SUCCESSx`, and the signature opcodes. Minimal push encoding is not among them. BIP141 lists minimal `OP_IF` arguments as a relay policy, and BIP62, which proposed minimal pushes as a consensus rule, is closed. The pinned `OP_CHECKSHRINCS` draft adds no push-encoding rule; it keeps only "4-byte numeric operands, `MINIMALIF`, and BIP340 signature lengths" as operand constraints. These statements are from the copies of BIP141, BIP62 and BIP342 at the pinned commit of `bitcoin-hashcover/bips`. So `OP_PUSHDATA1`, `OP_PUSHDATA2` and `OP_PUSHDATA4` encodings of the same 48 bytes are valid tapscript, though relay policy may refuse them. They do not satisfy condition 2: such a spend can confirm, and its input is an elliptic-curve input. Vector 20 depends on this, and must be checked again if the adopted proposal, Hashstone included, adds a consensus rule on push encoding; the vector would then fail for a different reason. Both forms in the pinned draft, `<key> OP_CHECKSHRINCSVERIFY` and the example ending `<shrincs> OP_CHECKSHRINCS`, meet the rule.

**The one fixed template.** The pinned draft's own example of combining checks, `<k1> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS`, ends with the non-verify form, so a predicate limited to `OP_CHECKSHRINCSVERIFY` would exclude the most natural SHRINCS leaf. One template is therefore defined. When `OP_CHECKSHRINCS` is the last opcode of the leaf script and is executed, its result is the last element pushed before the script ends. BIP342 requires that exactly one element remain and that it be true. At the pinned commit, `OP_CHECKSHRINCS` with a 48-byte key either verifies and pushes true, pushes false for an empty signature, or fails the script, so a leaf that succeeds with this opcode last has verified a SHRINCS signature. No other placement of `OP_CHECKSHRINCS` qualifies, even if it is followed only by opcodes that leave its result in place, and `OP_CHECKSHRINCSADD` does not qualify in any placement. Implementations must not infer any other template.

**Other checks in the same leaf.** The predicate does not require the SHRINCS check to be the only authorization. ES8 §1 already allows a carrier's check "alone or beside other checks in the script", and a leaf that also requires a secp256k1 or P-521 signature satisfies the predicate when conditions 1 to 4 hold. This is safe only because condition 3 restricts the hash type. An additional elliptic-curve condition makes a spend harder only while the SHRINCS signature still fixes the transaction. Suppose instead that the owner signs the SHRINCS check with SIGHASH_NONE or SIGHASH_SINGLE and broadcasts the spend. Anyone who sees it can keep the SHRINCS signature and change the outputs it does not commit to, and an attacker who can derive the elliptic-curve key can sign the elliptic-curve condition again for the altered transaction. Every check passes, and the attacker has produced no SHRINCS signature. The elliptic-curve signature cannot make up for a SHRINCS signature that commits to less than the whole transaction, so condition 3 applies to mixed and SHRINCS-only leaves alike. Protection is also weakened by an alternative, a path on which the SHRINCS check does not run, and condition 1 excludes every such path because it is judged on the path actually executed.

The predicate is a property of the execution, recorded by the interpreter as it runs. It is never decided by scanning the script for opcodes. The record belongs to one input and the one leaf executed for it. It is set only when a qualifying check (condition 1), immediately preceded by a direct 48-byte push (condition 2), has completed a successful verification under condition 3; any other signature check in the same leaf, whatever its result, neither sets nor clears it. The input satisfies the predicate when the record is set and the leaf succeeds. Because `OP_CHECKSHRINCSVERIFY` fails the script when verification fails, and the template's result is the one element BIP342 requires to be true, conditions 1 and 4 together make success of the check structurally required on the executed path, with no reasoning about what the script would do otherwise.

Under this rule, a check whose result is ignored, a check in a branch that does not execute, a check whose key comes from the witness or reaches it through any stack operation, and a check that succeeds as an unknown key type without verifying anything all fail the predicate.

**Layer 2, defined by the opcode's BIP: what verifies.** A check verifies when the adopted SHRINCS opcode, as its BIP defines it, accepts the signature over that BIP's signature message for this input, including whatever signature-hash modes, transaction fields and script-path context that message commits to. ES8 does not restate that message. It restricts the hash type, for E0 classification and, more strictly, for carriers.

- **For E0 classification, SIGHASH_DEFAULT or SIGHASH_ALL only (condition 3).** The threat ES8 addresses is an attacker able to derive elliptic-curve keys but not to break SHRINCS. Such an attacker cannot forge a new SHRINCS signature, but can reuse one the owner has already published, and a signature in a mode that commits to less than every input and output can be reused for a different transaction, as the paragraph on other checks shows. E0 status is therefore given only to a signature in SIGHASH_DEFAULT (no hash-type byte) or SIGHASH_ALL (an explicit 0x01). Under BIP341 and BIP342 both commit to the same data: the version and lock time; the outpoint, amount, scriptPubKey and sequence of every input; every output; the spend type, the annex if present, and the index of the input being signed; and, through the BIP342 extension, the tapleaf hash, `key_version` 0x03 and the last executed code-separator position. They do not commit to any witness data, so "the whole transaction" here means exactly the fields of that signature message. This matches the rule ES8 already applies to U in E1 and E3 evidence (`EV.U_SIGHASH`, revision 8.5.2). Other modes stay valid for spending; they make the input an elliptic-curve input, not an invalid one. Another mode could be admitted only after an analysis shows it safe, and admitting it later would loosen consensus, because spends previously required to carry evidence would then need none. That cannot be done by a soft fork, so this restriction is effectively permanent. SIGHASH_ALL with ANYONECANPAY commits to every output and is the obvious candidate for such an analysis (section 9).
- **For carriers, a message that commits to every input's prevout, checkable as data.** ES8 already requires this. Since revision 8.5.2, a challenge checks each carrier of the committed transaction by verifying its signature, as data, against its declared prevout with the BIP341 default hash over the committed transaction and all declared prevouts (ES8 §8, `CHAL.CARRIER_SIGNATURE`). That check is what stops someone who anchors a second leaf from declaring a prevout the carrier's key did not sign. A real carrier therefore must use the opcode's equivalent of SIGHASH_DEFAULT or SIGHASH_ALL, its message must commit to the amount and scriptPubKey of every input, and an implementation must be able to verify the signature outside script execution, against declared rather than live prevouts. A carrier signature in a mode that commits to less fails as a carrier.

No separate signature domain is needed for carriers. A carrier's signature is an ordinary signature over its own transaction, and the evidence bundle lies outside the signed message (ES8 §1). What binds a carrier to its evidence is the anchored leaf, which commits every prevout and the carrier-change list (ES8 §3), not the signature.

**What follows from the pinned text, and what remains ES8's choice.** The pinned draft confirms the 48-byte key, its stack position, the hash-type encoding and the failure behaviour that conditions 1 to 3 and vectors 2, 10, 11 to 17 and 20 rely on. The requirement that the key be pushed by the leaf comes from ES8's own wording, "a key the script fixes", and is a restriction ES8 chooses. The restriction to SIGHASH_DEFAULT and SIGHASH_ALL, and the single template, are also ES8's choices; the opcode itself accepts every BIP341 hash type and every placement.

**Where the predicate applies.**

| Use | Rule |
| --- | --- |
| Carrier (ES8 §1) | A spend of the new post-quantum output type is a carrier only through a leaf that satisfies the predicate |
| Taproot script path (this decision) | A P2TR script-path spend whose leaf satisfies the predicate is E0; every other P2TR spend, key path included, is an elliptic-curve input |
| §15 question | A post-trigger spend of the new output type whose leaf does not satisfy the predicate is the case §15 leaves open |

**Vectors required before implementation.** Each with its expected classification:

1. a P2TR leaf `<48-byte key> OP_CHECKSHRINCSVERIFY` followed by an ordinary success condition, valid signature: E0;
2. the same leaf with an invalid signature: the spend fails;
3. a leaf in which `OP_CHECKSHRINCSVERIFY` sits in an `OP_IF` branch that is not taken, and the spend succeeds by the other branch: elliptic-curve input;
4. a leaf whose key is taken from the witness rather than pushed by the script: elliptic-curve input;
5. a leaf using a non-verify form whose result is dropped: elliptic-curve input;
6. a leaf whose check would succeed as an unknown key type without verification: elliptic-curve input;
7. a key-path spend of the same output: elliptic-curve input;
8. the carrier equivalents of 1, 3 and 4 for the new output type;
9. a leaf that requires both `OP_CHECKSHRINCSVERIFY` and a secp256k1 signature, both valid and the SHRINCS signature in SIGHASH_DEFAULT: E0;
10. a leaf whose SHRINCS signature is malformed: the spend fails, as the opcode's specification defines;
11. a P2TR leaf like 1 whose SHRINCS signature is valid in SIGHASH_NONE: elliptic-curve input;
12. a carrier whose SHRINCS signature uses any mode other than SIGHASH_DEFAULT or SIGHASH_ALL: not a valid carrier, and a challenge citing a committed transaction with such a carrier fails `CHAL.CARRIER_SIGNATURE`;
13. input 0 spends a P2TR leaf like 1. The owner's SHRINCS signature for input 0 is in SIGHASH_NONE and has been exposed in a broadcast transaction. A second transaction reuses that signature for input 0 with different outputs. The vector must show both that the leaf script succeeds with the reused signature and that the input is classified as an elliptic-curve input;
14. as 13, but the owner's signature is SIGHASH_SINGLE, committing input 0 to output 0 only, and the second transaction keeps output 0 and adds output 1, which takes the value output 0 does not. The vector must show that the script succeeds and that the input is an elliptic-curve input;
15. as 13, with a mixed leaf like 9: the reused SHRINCS signature is SIGHASH_NONE and the secp256k1 signature is newly made over the second transaction's outputs. The vector must show that the script succeeds and that the input is an elliptic-curve input;
16. a leaf `<48-byte key> OP_CHECKSHRINCS` whose last opcode is that check, with a valid SIGHASH_DEFAULT signature: E0, under the template;
17. a leaf `<48-byte key> OP_CHECKSHRINCS OP_DROP OP_1`, with the same valid signature: the script succeeds, and the input is an elliptic-curve input, because the check is not the last opcode.

A vector that expects an elliptic-curve input must show that the spend is otherwise valid, so that it cannot pass because the transaction failed for an unrelated reason. It also states the hash type of each signature it contains. Vectors 1 to 8 use SIGHASH_DEFAULT unless they say otherwise. Three further script vectors cover the key rule:

18. a leaf `<48-byte key> OP_DUP OP_DROP OP_CHECKSHRINCSVERIFY OP_1`, valid signature: the script succeeds and the input is an elliptic-curve input, because the opcode is not immediately preceded by the push;
19. a leaf `<48-byte key> OP_TOALTSTACK OP_FROMALTSTACK OP_CHECKSHRINCSVERIFY OP_1`, valid signature: the same;
20. a leaf like 1 in which the key is pushed with a non-minimal encoding instead of 0x30, as three cases, each a different leaf with its own leaf hash and therefore its own valid signature made for that leaf: `OP_PUSHDATA1` (0x4c 0x30), `OP_PUSHDATA2` (0x4d 0x30 0x00) and `OP_PUSHDATA4` (0x4e 0x30 0x00 0x00 0x00), each followed by the 48 bytes, valid signature: in each case the script succeeds and the input is an elliptic-curve input. These spends may be refused by relay policy, so the vector is checked under consensus rules only, as the real-node check already does by mining with `generateblock` (ES8 §13), never by submission to a default-policy mempool.

**Race vectors.** These are state-transition tests, not script tests. Each uses one P2TR output U with a SHRINCS leaf like 1 and a key path whose key the attacker can derive, and each runs after the trigger.

21. The owner's SHRINCS script-path spend of U is mined first. It is E0, settled under ES8 and not subject to an ES8 challenge, and the attacker's conflicting key-path spend is invalid because U is spent.
22. The attacker's key-path spend of U is mined first. It is an elliptic-curve input and creates an E5 escrow at height e. The owner challenges with a pre-trigger E1 rescue, signed through the key path, and wins.
23. The sequence is fixed. (1) The trigger has occurred. (2) The attacker signs, through the key path, a committed transaction spending U that pays to an escrow descriptor with the attacker's destination and the attacker's declared bound b_a. (3) Its leaf is anchored on the active chain at height a, with T ≤ a ≤ b_a. (4) The owner's SHRINCS spend of U is mined at height e, with b_a ≤ e − k. Under the adopted rule that spend is E0, nothing is escrowed, and the attacker's committed transaction cannot be mined on that chain because U is spent. The vector also computes the counterfactual: had the owner's spend been escrowed at e as a 0x05 escrow, the attacker's E3 challenge would meet every challenge condition and would move the coin into a 0x13 re-escrow paying the attacker's descriptor, with nothing the owner could present against it. This contrast is the reason for the Taproot entry in the decision register.
24. Both spends are broadcast. One chain mines the owner's SHRINCS spend; a competing chain, sharing a common ancestor below both, mines the attacker's key-path spend; a reorg makes the second chain active. The owner's E1 rescue, signed through the P2TR key path, was signed and anchored before the trigger, at a height a_1 < T in the common ancestor of both chains. After the reorg the outcome must follow the active chain: the coin is in the attacker's E5 escrow, the owner's spend no longer exists, and the owner's E1 challenge remains valid against that escrow on the active chain and wins as in 22.
25. Recovery with key-path evidence. The owner has no E1 rescue. After the trigger, the owner signs, through the key path, an E3 committed transaction spending U, with the owner's declared bound b_o, and its leaf is anchored on the active chain at height a, with T ≤ a ≤ b_o. The attacker's key-path spend of U is then mined at height e, creating an E5 escrow, with b_o ≤ e − k. The owner's E3 challenge is valid and moves the coin into a 0x13 re-escrow paying the owner's descriptor.
26. Recovery too late. As 25, again with no E1 rescue, but the owner's commitment is anchored after the attacker's escrow exists, so b_o ≥ a > e − k. The challenge fails with `CHAL.E3_NOT_K_OLDER`. This holds for every coin under ES8, not only P2TR: an owner who acts only after a thief's escrow appears cannot use E3 against it.
27. Script-path evidence. The owner has no usable E1 rescue and cannot sign through the key path. Otherwise as 25, with T ≤ a ≤ b_o ≤ e − k, but U's spend in the owner's committed transaction is a SHRINCS script-path spend that satisfies the predicate. The challenge is otherwise well-formed: the anchor, bound, descriptor and allocation all pass. It fails with `EV.U_SCRIPT_PATH` and no other reason, and the owner has no recovery route; the attacker's escrow settles to the attacker's destination.

The prototype has no Taproot script path: a witness of two or more items fails its control-block check (ES8 §18). Vectors 1 to 20, the owner's spends in 21, 23 and 24, and the evidence in 27 therefore need the script-path implementation in item 3 of the list that follows, and vector 22's contrast also needs the escrowed variant to be computable for the comparison only.

These are to be shared vectors, not Python unit tests alone. The cross-implementation contract is the JSON vector file, `es8_vectors.json`, which an independent implementation reads; `es8_vectors.py` is its generator and is not part of the contract.

### Specification work these decisions create

1. **ES8 §1 and §7:** adopt the authorizing SHRINCS predicate above, once, for the carrier rule, the Taproot classification and the §15 question; classify a P2TR script-path spend whose leaf satisfies it as E0; and record the working assumption and its two contingencies.
2. **ES8 §6 and §15:** state that E2 is excluded from the first soft fork and kind 0x02 stays reserved and invalid; state that the seed proof is excluded; state that a P2TR U in E1 or E3 evidence must be signed through the key path, and define the rejection reason `EV.U_SCRIPT_PATH` for a script-path U.
3. **Prototype, tests and vectors:** implement the predicate in `es8.py` as a record kept by the interpreter during execution, with the twenty script vectors and seven race vectors listed above. The prototype's stand-in carrier would be replaced by a leaf the interpreter executes. The Go implementation would then differ from the specification on these vectors until it is updated by an implementer independent of the prototype.

## 8. Proposed structure

1. **First soft fork:** the rules in section 2 of this note, as ES8 now specifies them, with decisions taken on the capabilities in section 4.
2. **A separate soft fork:** the settlement cap under option 1, once its open questions are settled and its consensus rules, edge cases and tests are written (SETTLEMENT\_CAP.md §9–§10).
3. **Presentation:** the core described in two sentences. Evidence made before the break wins. Otherwise the earliest eligible commitment under ES8's priority rules wins, and a spend nobody contests settles after a delay. The surrounding explanation should make clear that E1 and E3 are different evidence routes, and that not every post-trigger commitment outranks every other claim.

## 9. Open questions for review

1. If Hashstone or another adopted proposal replaces the pinned `OP_CHECKSHRINCS` draft, does its SHRINCS opcode keep the stack semantics, hash-type encoding and failure behaviour that conditions 1 to 3 and the template rely on?
2. Is SIGHASH_ALL with ANYONECANPAY safe for E0 classification? It commits to every output but not to other inputs. The analysis must ask whether adding or changing other inputs, while the signed input and every output stay fixed, can produce a spend that should lose E0 status, not only note what the mode leaves uncommitted. It is excluded until that analysis shows it safe, and admitting it later would not be a soft fork.
3. The decision register concludes that no safe bounded activation mechanism exists for later evidence or challenge kinds. Can a mechanism be found that lets a later soft fork only restrict or select behaviour the first rules permit, while still granting a useful new challenge power?
4. What would a model need, beyond the four mechanisms in section 5 of this note, to compare owner and attacker recovery with and without E3 fairly?
5. Can a later soft fork introduce an independent escrow mechanism for elliptic-curve-only spends of the new post-quantum output type, through a separate output form and evidence channel such as an unused witness version, without relaxing the first soft fork's rules or creating an exploitable transition period? This is a different question from question 3. A new evidence kind within the existing grammar cannot be added by an ordinary later soft fork. A separate mechanism might be, but it would need its own consensus design, evidence rules, compatibility analysis and tests. A consensus-enforced commitment in the new output type would make any such mechanism simpler to scope. On 31 December 2026, in the Waystone updates thread (Delving topic 4108, post 19), optout suggested either a bit in a prefix byte of the witness program, by which an output voluntarily commits not to use secp256k1 keys, enforced by consensus, or a separate witness version without the secp256k1 option. Outputs carrying the commitment provably cannot be spent through secp256k1, so a later mechanism could leave them alone and apply only to outputs without it. A convention that consensus does not enforce would not give that boundary. If the separate witness version were version 3, ES8's escrow outputs, which use version 3 only as a placeholder (§2), would need another version.
