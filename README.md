# Evidence-graded settlement: no-freeze handling of quantum-vulnerable Bitcoin coins

A draft soft fork for what happens to coins whose elliptic-curve keys a quantum computer may
break, written as a strawman for review. No coin is frozen or made unspendable. After an
on-chain trigger, a spend that relies on an elliptic-curve signature either carries evidence
that predates the attacker's knowledge and settles immediately, or goes into a short escrow
that settles to the spender unless older, mechanically checkable evidence challenges it.
Nodes keep no new state beyond the UTXO set and check evidence against block headers they
already hold; there is no registry, no committee and no judgement of ownership.

It addresses a different question from post-quantum signature proposals: not which new
signature scheme to add, but what consensus does with coins whose owners never move them.
It needs a post-quantum output type to exist (for example BIP-360) and is compatible with
the hash-based signature work under way.

## How to read this proposal

**What it decides, and what it does not.** Post-quantum output proposals such as Waystone and Hashstone decide how new coins are locked. ES8 decides what consensus does with coins still in elliptic-curve outputs after a break, and it needs one of those output types to exist first. It is written to work with whichever is adopted.

**Nothing changes for ordinary spends until the trigger.** ES8 activation and the trigger T are separate events. Two rules apply from activation. One is the SHRINCS opcode rules, on which carriers rely, and the other is the requirement that an escrow-form output be accounted for by the transaction that creates it. The evidence and settlement rules switch on only at T, which is set by an on-chain canary event or a fixed height. Before T, no spend needs evidence and none is escrowed. Which on-chain event sets the canary trigger is still open (`ES8.md` §15), and the timing of T bears directly on how much protection ES8 gives.

**Who it protects.** The minimal-core note puts the rule in two sentences. Evidence made before the break wins. Otherwise the earliest eligible commitment under ES8's priority rules wins, and a spend nobody contests settles after a delay. An owner who prepared a rescue before the trigger (E1) therefore wins against any later claim. An owner who acts after the trigger is protected if her commitment (E3) is anchored at least k blocks before a thief's escrow is created. In the scenario model the largest keys are attacked first and reached on the first day, which leaves their owners no time to use E3; their protection is to migrate or prepare an E1 rescue before the trigger. That ordering is a modelling assumption, not a prediction (`docs/UNPROTECTED_COINS.md` §4).

**The assumptions it is built for.** ES8 assumes that the first breaks will be small, slow and expensive, one key at a time, and that they are likely to be a few years away. It is not designed to be the best answer under every scenario, and it works best under these two assumptions. Distance gives owners time to migrate, and to prepare rescues once a post-quantum output type exists. A small first break, if it sets the trigger through the canary, comes before attackers can reach most keys, which leaves owners who act after the trigger time to commit. In the scenario model, owners who are still able to act recover all of their coins when attacks begin some years after the trigger, and 82% to 91% on average when attacks begin at once. That average is taken over 100 random placements of such owners, with 5% to 20% of the old cohort's keys assumed to have one; it is a model result, not an empirical probability (`docs/UNPROTECTED_COINS.md` §4, `model/DRAFT10_3.md`). A fast or sudden break shortens both margins. A covert break before the trigger is a known residue that no part of ES8 removes (`docs/UNPROTECTED_COINS.md` §5).

**What it does not protect.** Coins whose owners never act settle in full to whoever spends them, after the escrow delay. A patient attacker who breaks the keys of coins nobody claims, the Patoshi coins included, collects them at full value. ES8 pays every winning claim in full because the protocol cannot tell an owner who claims late from a thief. Reducing what an attacker collects would take a separate rule, a ceiling on settlements or a freeze, and the costs of each are set out in `docs/UNPROTECTED_COINS.md` §4. A time-graded share of settlements was considered and not adopted, because in the scenario model it lowered owners' recovery without reducing what a patient attacker takes. The settlement cap (`docs/SETTLEMENT_CAP.md`) spreads settlements over time but does not change who is paid.

**One dependency, stated as a condition.** Since revision 8.8 ES8 is written against Hashstone (BIP360 P2MR and the leaf version 0xc2 draft, with SHRINCS as BIP363), and it is inactive wherever Hashstone is. Its Taproot rule applies because Hashstone enables SHRINCS checks in 0xc2 leaves of P2TR script paths. ES8 pins the texts it relies on by commit and blob, and must be checked against the adopted text before implementation (`ES8.md` §1, `docs/HASHSTONE_PINS.txt`).

**A hard deployment prerequisite.** ES8 cannot deploy unless the chosen post-quantum output type gives its witness an unsigned extension slot, one item after the signature that the type's own rules ignore and no signature covers, with a stated size limit, and offers a signature mode that commits to every input's prevout (`ES8.md` §14). That request goes to the output type's authors, and it can be discussed without taking a position on unmigrated coins. Waystone's draft BIPs of 30 December 2026 appear to meet both requirements without a change, through a carrier leaf that drops the bundle with `OP_DROP` (the annex cannot be used, because Waystone signatures commit to it). That would move the remaining work into ES8, which would have to fix the carrier leaf's form (`docs/WAYSCRIPT_CARRIER.md`). Revision 8.8 does this for Hashstone, which meets both requirements the same way: its carrier leaf is `OP_DROP <SHRINCS key> OP_CHECKSIG`, whose dropped second element holds the bundle (`ES8.md` §1, §14; `docs/HASHSTONE_CARRIER.md`).

## The first soft fork: the minimal core

`docs/MINIMAL_CORE.md` sets out what the first soft fork must contain, and it is the best place to start after this page. The reason it matters is a constraint of the evidence grammar. ES8 rejects any evidence kind it does not know, so a later rule that gives someone a new way to spend a coin or to challenge an escrow would make previously invalid transactions valid. That is a loosening, which a soft fork cannot do. Every such power has to be decided before the first activation, while rules that only restrict can follow later.

The core is therefore the trigger, E5 escrow, E1 pre-trigger rescues and E3 post-trigger commitments with their re-escrows, together with the carrier, the anchor with batching, and the fee rule ES4. E3 is the central decision. It is the only route for owners who act after the trigger but before a thief's escrow exists, and it cannot be added later because it grants a challenge power. The settlement cap (`docs/SETTLEMENT_CAP.md`) and any later tightening of signature-hash modes restrict existing behaviour, so they can follow as separate soft forks.

The note also records decisions that cannot be deferred. E2 (PACT) and the seed proof are excluded, and kind 0x02 stays reserved and invalid. A Taproot script-path spend that satisfies an execution-based SHRINCS predicate counts as post-quantum (E0). Taproot script-path signatures are not accepted as evidence, so a P2TR owner who can sign only through SHRINCS is protected only if that spend confirms first, and P2MR is the protected route for such owners. No safe mechanism for activating new evidence kinds later is available under the current grammar. Readiness for activation is a separate question, with seven conditions listed in the note's section 7, including independent human review of each implementation.

## Current status

**The current rules are revision 8.8 (draft, 2 January 2027).** They are the byte-level rules of revision 8.5.2, extended in revision 8.6 with Taproot script-path execution and the execution-based SHRINCS predicate decided in the minimal-core note, in revision 8.7 with a 6,000-byte bundle limit, and in revision 8.8 with the carrier on Hashstone. The state on 2 January 2027 is as follows.

- Revision 8.8 (draft, 2 January 2027) replaces the stand-in carrier with a P2MR input spent through a fixed carrier leaf in leaf version 0xc2, signed with a BIP363 SHRINCS signature, and makes ES8 inactive wherever Hashstone is (`ES8.md` §1, §3, §8; reviewed as `docs/ES8_8.8_DRAFT.md`). The prototype implements it: `test_es8.py` and `test_es88.py` pass 351 tests (453 with the model, 528 for the whole repository), the mutation run catches all 123 rule mutations of the prototype, it reproduces all 200 of Hashstone's leaf vectors, and the vectors replay with 155 scenarios and 319 attempts. Every scenario's bytes change, because the carrier coins are now P2MR. The real-node check was repeated against Core v32.1 built from source, with the same verdicts. The Go implementation has not yet been updated for 8.8; that needs a new session that has not seen the prototype. Hashstone's vectors have not yet been run against its Core branch.
- Before 8.8, the Python prototype implemented 8.7 with real SHRINCS 0.2.0 signatures. It passed 392 tests with revision 8.7 (463 for the whole repository), the mutation runs caught all 109 rule mutations of the prototype and all 33 of the model, and it reproduces the BIP341 script-path vectors, every Taproot case in Bitcoin Core's `script_assets_test.json` and the P2TR and P2WSH cases of the `OP_CHECKSHRINCS` reference implementation's vectors.
- An independent Go implementation, updated from the specification in a session that never saw the prototype, reproduces all 261 attempts in the 141 vector scenarios of revision 8.7, the same Core and `OP_CHECKSHRINCS` cases, and agrees with the prototype on every outcome and fee in 96,390 mutated rows of the vectors before the canary change below, 97,524 after it, 142,884 on the reason-coverage vectors and 147,987 on the 8.7 vectors. A P2WSH differential between the two found one prototype bug, now fixed.
- On 31 December 2026 a canary-derived trigger was made to need d ≥ 1, so the canary block itself is before the trigger and a plain sweep of a canary bounty is valid in it (`ES8.md` §7, §15). One vector scenario changes only its d, and one is added. The Go implementation was updated for the change in a new session that was not shown the prototype, and reproduces both (`docs/verification/2026-12-31-go-d1/`).
- On 1 January 2027 the vectors were extended so that every §17 reason that can be broken alone is named by a single-violation attempt: 80 `reason_*` scenarios were added and the 59 existing ones are unchanged (139 scenarios, 252 attempts; `VECTORS.md`, "Reason coverage"). Unchanged, the Go implementation matched every outcome and fee on the new vectors and differed on three reasons, all on its side: it stored W in 32 bits, so W = 2³² became 0; it appended the opcode to `SIG.P2WSH_BAD_OPCODE`; and it reported a key-path `SIGHASH_SINGLE` without a matching output as an invalid hash type. Its first run also showed that the prototype's pre-fork check accepted a transaction spending one outpoint twice, which Bitcoin rejects; that is fixed (`ES8.md` §18). The Go implementation was then updated in a new session that was not shown the prototype and reproduces all 252 attempts, and in differential round 7 (142,884 mutated rows) it agrees with the prototype on every outcome and fee (`docs/verification/2027-01-01-reason-coverage/`).
- Revision 8.7 (draft, 1 January 2027) adds one rule: a bundle is at most 6,000 bytes, the initial-stack element limit of both carrier designs, so every bundle ES8 accepts fits in a real carrier (`ES8.md` §6, §14). Evidence too large for a direct spend remains usable by challenging the owner's own E5 escrow. Two vector scenarios are added and the 139 of 8.6 are unchanged. The Go implementation was updated for 8.7 in a new session not shown the prototype, reproduces all 261 attempts, and agrees with the prototype on every outcome and fee in differential round 8 (147,987 mutated rows; `docs/verification/2027-01-01-bundle-size/`).
- The real-node check was run for 8.6 and was not repeated for 8.7, whose one rule only adds a rejection and changes none of its steps. It ran against the official Bitcoin Core v32.1.0 release tarball, checked against its `SHA256SUMS`, with five new steps for P2TR SHRINCS leaves, and every step gave the expected verdict (`docs/verification/2026-12-31-realnode/`).

These results establish agreement between the two implementations up to revision 8.7, conformance with the stated reference vectors and, for the tested transaction kinds, that the rules only tighten. They do not establish full consensus validation. **Three things remain open before 8.8 can be frozen.** They are an independent implementation of 8.8, human review of both implementations, and the readiness conditions in section 7 of the minimal-core note.

ES8 activation and the on-chain trigger are separate events. The SHRINCS opcode rules are assumed to be active from ES8 activation, while the trigger height T switches on only the settlement and evidence rules. That is what lets pre-trigger E1 rescues and E3 commitments rely on real post-quantum authorization of their carriers.

**History.** Revision 8.5.2 met both of its stated freeze conditions on 17 December 2026: the Go implementation, then at revision 8.5.2, reproduced its vectors and agreed with the prototype across its differential tests, and an unmodified Bitcoin Core v32.1 node accepted every transaction the new rules accept in the tested cases. Earlier rounds are in `DIFFERENTIAL.md`, and the revision history in the opening paragraphs of `ES8.md`.

## Read in this order

1. `docs/STRAWMAN.md`: the whole migration (four phases, three gates) and why no freeze.
2. `docs/MINIMAL_CORE.md`: what the first soft fork must contain, what can follow, and the decisions that cannot wait.
3. `docs/THREAT_MODEL.md`: the threats ES8 is designed to handle, what the rules do about each, and what remains.
4. `SPEC_ES.md`: the settlement rules for Phase 4 (classes E0 to E5).
5. `ES8.md`: byte-level rules, revision 8.5.2 with the 8.6, 8.7 and 8.8 drafts; an independent implementation reproduces them up to 8.7.
6. `REVIEWER.md`: how to check every claim, what is and is not shown, and the questions most
   worth a reviewer's time.

`docs/FEASIBILITY.md` and `baseline_core/` describe and implement an earlier design of Phase 4
in a patched Bitcoin Core v32.1. Evidence-graded settlement replaced it; the strawman's appendix
says why. They are kept as a record and are not evidence about the current design.

## Reproduce the checks

    pip install pytest
    python3 -m pytest -q test_model_es.py test_es8.py test_es88.py   # 453 passed (528 for the whole
                                                           #   repository, with model/test_scenario_model.py)
    python3 replay_vectors.py                              # 155 scenarios, 319 attempts, 0 mismatches
    python3 realnode_check.py /path/to/unmodified/bitcoind # unmodified Core v32.1, regtest, steps through revision 8.6
    cd independent_go && go run . .                       # second implementation, revision 8.7 (8.7 vectors only)
    ./run_all.sh                                           # the Python tests and replay above, plus vector regeneration
                                                           #   and both mutation runs (much longer); not the Go or real-node runs

## Release status

| Item | Authoritative version |
|---|---|
| Settlement rules | `SPEC_ES.md`, the rules of revision 8.5.2 with the 8.6 draft |
| Byte-level rules | `ES8.md`, revision 8.5.2 (draft; both stated freeze conditions met on 17 December 2026), extended by revision 8.6 (draft, 30 December 2026: Taproot script-path execution and the SHRINCS predicate) revision 8.7 (draft, 1 January 2027: the 6,000-byte bundle limit) and revision 8.8 (draft, 2 January 2027: the carrier on Hashstone). The 8.6 extension has an independent Go implementation, has passed the real-node check against the official v32.1.0 release (31 December 2026), and still awaits human review |
| Vectors | `es8_vectors.json`, labelled 8.8 (draft), SHA-256 `e7966a459ee5192a9fb43327cc0280ce1cad4871cd37fdecc4d8707732c68728`, md5 `a55cfc62260de9b1e689c987b40cbfa3` (155 scenarios, 319 attempts; every scenario's bytes change with the Hashstone carrier, three 0xc2 reason scenarios replace one, and twelve `8.8` scenarios are added for the carrier and the deployment gate; the 8.7 file, SHA-256 `a81d8b34313da7a787e70621d79b1b17f6d6b24b124078c38c3c04963e9a8948`, md5 `4288d24d70e6a89f8588a6d51b86a83b`, had 141 scenarios and 261 attempts: the 139 of md5 `aaf9a9e89c40bd7282fb2c8a900a04f4` unchanged and two 8.7 bundle-size scenarios added; that file, 139 scenarios, 252 attempts: the 59 of md5 `606ddc2f84b0c9a93972bd789035aa07` unchanged and 80 reason-coverage scenarios added on 1 January 2027; that file, in turn: of the 43 of md5 `1db79458724a1ca11e62a996bd886ce5`, 42 unchanged and one with d moved from 0 to 1; 15 Taproot script-path scenarios and one canary-block scenario added) |
| Prototype | `es8.py` and `model_es.py`: 453 tests, 123 and 33 rule mutations caught |
| Second implementation | `independent_go/`, revision 8.7, not yet updated for 8.8: 261/261 scenario attempts (1,220 checks, 0 failures), Core's `script_assets_test.json` 1,119/1,119 and 359/359, `OP_CHECKSHRINCS` reference vectors 75/75 with reasons, per-pair draft vectors 37/37; 96,390 mutated rows before the d ≥ 1 change and 97,524 after it, 142,884 on the reason-coverage vectors and 147,987 on the 8.7 vectors, with no outcome or fee disagreement, and a P2WSH differential of 49,750 scripts that found one prototype bug, now fixed (`DIFFERENTIAL.md`, rounds 4 to 8). Earlier versions are recorded there: revision 8.4 at tag `v8.4.5`, and revision 8.5.2 on `draft/per-pair-e1` at commit `fc36759` |
| Historical, superseded | `docs/FEASIBILITY.md`, `docs/history/SETTLEMENT_DRAFT.md`, `baseline_core/` |

The tests cover the classes E1, E3 and E5 on P2WPKH, P2WSH, Taproot key-path and script-path,
legacy P2PKH and bare P2PK coins. They are not a full consensus validation: E2 is specified only at the rule level, and the
pre-fork checks run Bitcoin Core itself only for the transaction kinds in `realnode_check.py`;
elsewhere they use the prototype's model of today's script rules.

## Status, stated plainly

- For revision 8.4, two implementations, the Python prototype and an independent Go
  implementation written from `ES8.md` alone, agreed on every vector and on every outcome and
  fee across about 56,000 mutated transactions (`DIFFERENTIAL.md`). That agreement did not
  reveal the self-challenge flaw, because both followed the same flawed text; 8.5 fixes it. The
  Go implementation was then updated from the 8.5.2 text (on `draft/per-pair-e1`), and the two
  agree again on every 8.5.2 vector and on every outcome and fee in round 3.
- For revision 8.5, an outside reviewer reproduced the tests, the vector replay and the vector
  file when the suite had 230 tests. With the 8.8 draft the Python model and prototype pass 453
  tests, and the whole repository 528 with the scenario model's 75. The run records for 30
  December 2026 are in `docs/verification/`, dated by the state they record.
- Every vector is checked against the prototype's model of today's script rules, and selected
  transaction types (an E3 spend and challenge, an E5 theft of a legacy coin and its settlement,
  an E1 rescue, commitment transactions, and an unnamed escrow output) were also run on an
  unmodified Bitcoin Core v32.1 node on regtest (revision 8.6, on 31 December 2026, with the 8.6 Taproot
  script-path steps; repeated for the 8.8 carrier on 2 January 2027 against v32.1 built from source; earlier for 8.5.2 and 8.4). In every
  case the new rules only tighten.
- Not done: an implementation of Phase 4 in Bitcoin Core,
  relay and package-relay policy, and
  review by people. That last one is
  the point of publishing.

## Who and how

By Jonathan Bulkeley ([@jbulkeley](https://x.com/jbulkeley)), Mycelia Signal. The documents, the prototype and the vectors were written with an AI assistant (Claude),
directed by the author and revised through repeated adversarial review rounds by other AI
models. The Go implementation was written by a different AI model that saw only the
specification (`independent_go/PROVENANCE.md`). Treat everything here as unreviewed until
people have reviewed it.

## License

MIT (see `LICENSE`).
