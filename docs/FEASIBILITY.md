# Contestable settlement for quantum-vulnerable Bitcoin outputs: a candidate soft-fork construction

Dec 4, 2026 · Jonathan Bulkeley, Mycelia Signal

> **Historical baseline, superseded.** This study describes and measures the earlier, stateful baseline Phase 4 (PACT-ranked claims, a rule database, registration and pruning) implemented in `baseline_core/`. The stateless evidence-graded replacement in `SPEC_ES.md` and `ES8.md` supersedes its settlement rules. Its results are evidence about the baseline, not about the replacement's feasibility.

## Summary

This study asks one question: **can a Bitcoin soft fork force every spend that relies on an elliptic-curve signature, made after an on-chain quantum trigger, into an escrow output that settles to the spender after a window W unless, during that window, someone proves older evidence of control?**

The companion strawman, *Bitcoin post-quantum migration*, proposes this mechanism as Phase 4. This paper sets it out as consensus rules and tests them. The rules now exist as an executable model with a test suite, and all of them also run in a patched Bitcoin Core beside an unmodified node, including on a pruned node, at test parameters; nothing has been reviewed by protocol developers.

In Core the rule state is a database on disk (round twenty-six). One million escrow groups, created by signed transactions the patched node validated, with competing PACT claims, a crash, reorgs, the sunset and pruning, peaked at 0.9 GB of memory on a 2-core machine with 7 GB; ten million peaked at 3.4 GB with all groups open and 5.1 GB over the whole run, under an 8 GB cap, with the same per-block cost while groups were created, but about eight to nine times the per-block cost while their windows closed. Crashes at every durable step of the database's recovery and of the snapshot swaps are now tested, and snapshot creation streams instead of building the state in memory (round twenty-seven). The commitment worst case on the database, and both workloads together, are not yet measured, so capacity at mainnet volume remains extrapolation. Groups completing their lifecycle at these sizes is evidence of correctness and of performance at those sizes, not of capacity.

**What this can and cannot do.** The rules decide between competing claims by the age of their cryptographic evidence. That is a deterministic priority of evidence, not a judgement of who owns the coins: custodians, shared keys, corporate treasuries and inheritances can all produce a valid proof held by the wrong party.

This is a candidate construction, not a feasibility result. The first rounds of red-team review found flaws on paper; every later revision was tested mechanically, first in an executable model and byte-level validators and then in a patched Bitcoin Core, through twenty-seven rounds of review in all (round history below; rounds one to four reviewed the design on paper, before the model existed, and are not itemised).

- **An executable model** of the rules (a Python state machine over blocks, rebuilt from the active chain so a reorg is simply a replay) runs **111 tests: every attack raised in thirteen review rounds, a PQSB-style input, the coverage policy example and off-chain pre-commitment, including two found in round seven that the earlier rules allowed (PACT reuse and claim bundling), the reviewer's test cases including a six-case resolution-priority table and the challenge deadline boundary**, and reorg cases. All pass.
- **Mutation check:** each rule was broken in turn, 29 variants in all, all caught. The harness first checks that the unmutated suite passes, so a mutant cannot look caught because of an unrelated failure; that check was added after such a failure inflated earlier counts.
- **Worked transactions:** real Bitcoin serialisation for P2PK, P2WPKH, P2WSH 2-of-2, Taproot key path and Taproot script path. Each commitment verifies after real signing, and every mutation breaks it. A full worked block (four transactions spending three legacy origins and a post-quantum stand-in input, with escrow maps and coinbase fee escrows) passes a byte-level validator, and 21 malformed variants, each re-signed and re-committed by the key holder, are each rejected by the rule they target. A further 25 tests cover the block, and 12 validator mutations are all caught.
- **Timestamp check measured:** replaying a real OpenTimestamps proof took 38 hash operations, about 609 bytes and about 23 microseconds, and reproduced the attested block's merkle root.
- **Fee economics modelled** across four scenarios: honest fee losses come almost entirely from wallets that spend a script's coins separately or without attaching their PACT.

**Test inventory.** The same table appears in the strawman. Mutations are runs that break one check and must make a test fail; they are not counted as tests.

| Suite | What it checks | Count |
| --- | --- | --- |
| Model state machine | Rules R0–R7, every attack from thirteen review rounds, reorgs, coverage policy, PQSB-style input, off-chain pre-commitment, commitment age, stolen PACT material, binding statements, equal-anchor ties, v2 deadline and reorg edge cases, the full v2 lifecycle | 111 tests |
| Rule mutations | Each rule broken in turn; the harness first checks the unmutated suite passes | 29 mutants, all caught |
| Worked block | Byte-level validator, 21 malformed variants, partial resolution | 25 tests |
| Worked-block validator mutations | Each validator check broken in turn | 12, all caught |
| Commitment walkthrough | 12 script forms under one general rule, fabricated data, off-chain knowledge | 28 tests |
| v2 PACT format | Published test vectors reproduce; tampered openings rejected; network and per-script key separation | 6 tests |
| R6 at byte level, v2 | Two-origin payment, repeated payments resending one statement, stolen-material and replay attacks, malformed records, agreement with the PACT format | 18 tests |
| R6 v2 validator mutations | Each of 11 checks broken in turn | 11, all caught |
| R6 at byte level, v1 (historical) | Two-origin payment, 16 cases | 17 tests |
| Many-time destination keys | Repeated payments to one key, replay, competing payments, copied PACT, exhaustion, restore | 13 tests |
| Input classification in Bitcoin Core | 17 scripts through the patched v32.1 interpreter with a stand-in post-quantum opcode: optional and mandatory branches, bypass with a witness-supplied key, thresholds, corrupted and replayed signatures | 1 test, 17 cases (skipped without the patched node) |
| Two-node enforcement in Bitcoin Core (stage 1) | Unmodified v32.1 beside a patched v32.1 enforcing R0–R3 and the escrow age rule: activation, each rule broken in turn, commitment age boundaries, early and on-time escrow spends, convergence after every rejection, reorg across activation | 1 test, 32 checks (skipped without both binaries) |
| Commitment-claim worked example | Front-run after broadcast, off-chain knowledge inside and outside R₀, renewal, and a PACT outranking a commitment claim, with heights | 1 test, 5 scenarios |
| Claims and resolution in Bitcoin Core (stage 3) | Unmodified v32.1 beside the patched node: older and newer PACTs, equal anchors, coverage, late claims, commitment claims and a copier, fee escrows, partial resolution, reorgs, the sunset, commitment ages k and R₀ − 1 | 1 test, 81 checks |
| Revealed-data rule, Core against Python | Twelve script forms, honest and with fabricated hidden data | 1 test, 20 cases |
| Pruned node in Bitcoin Core | Escrow and anchor blocks pruned, restart, resolution 700 blocks after the window | 1 test, 8 checks |
| PACT-backed payments in Bitcoin Core (R6) | Unmodified v32.1 beside the patched node: backed payments, an older PACT, two origins, a reorg, a copied entry, invalid backings, Taproot commitment claims | 1 test, 68 checks |
| Crash recovery in Bitcoin Core | Injected crashes before and after the state is saved and during a disconnect, random SIGKILLs, rule state compared with a reference after every block | 1 test, 10 checks |
| Crash matrix in Bitcoin Core | Crashes between a change record and the database write, twice during recovery's undo, before a loaded snapshot is committed, and at every step of both snapshot swaps; rule state against a node that never crashed, after every block | 1 test, 14 checks |
| Deep reorg in Bitcoin Core | 450 blocks onto a competing branch and 495 back, across activation and the sunset, two patched nodes and the unmodified one; disconnects undone in place; restart; a missing change record refused | 1 test, 12 checks |
| Snapshot bootstrap in Bitcoin Core | Snapshot with authenticated rule state, follow-on agreement, background recomputation, four bad snapshots refused | 1 test, 14 checks |
| BIP-322 control proofs in Bitcoin Core | Claims for all twelve script forms; corrupted and misattributed proofs rejected | 1 test, 22 checks |
| Mempool, relay and Core-built blocks | Transactions through an upgraded node's mempool, relayed, mined by Core's own template code; invalid ones refused; unmodified-node policy measured | 1 test, 13 checks |
| Adversarial mempool and templates | RBF with and without a fee ladder, competing claims, one origin many spends, restart, invalidated waiting spends, TRUC package resolution, the package offered to the unmodified node | 1 test, 13 checks |
| Fee-ladder edge cases | A rung too low, re-committing after R₀, fee-bumping the commitment, competing committed versions | 1 test, 10 checks |
| Price of the fee delay | Discounting arithmetic: zero window, known values, monotonicity, break-even | 5 tests |
| Miner choice | Break-even feerate multiple for a legacy spend under delay, redirect risk and the coinbase output | 4 tests |
| HTLC-style paths in Bitcoin Core | Success and timeout paths with a post-quantum check spent at once after activation; an elliptic-curve timeout path refused; wrong preimage and wrong key invalid | 1 test, 6 checks |
| Cost of keeping commitments alive | Renewal interval, carrier sharing, fee scaling | 4 tests |
| Block composition | Greedy block filling with legacy and immediate-fee candidates | 4 tests |
| Escrow groups through validated transactions | 1 million groups on the database: claims, competing PACTs, crash, reorgs, restarts, snapshot, sunset, pruning, resolutions | measurements, not tests |
| Total (a combined count of test cases across suites, not independent end-to-end tests) |  | 251 tests |

What the model changed in the rules:

- **Removing the first-commitment rule had a hidden cost.** It fixed squatting but let a thief beat a censored hidden-key owner after only k blocks. The test suite caught it. Commitments now count as evidence at resolution instead of blocking spends (R0, R4).
- **R6 compares claims with first disclosure, not with the anchor.** The earlier wording made every PACT unusable.
- **Standing claims no longer bind a script forever.** A claim covers only coins that existed when it was registered, so later payments from the same script work normally (round 4).
- **A PACT is reusable and copies are harmless.** Its destination is fixed by one statement signed by its recovery key; anyone may resend that statement to register it again, but the coins always go to that destination, and stolen PACT material cannot choose another.
- **PACT evidence sunsets five years after the trigger**, after which all claim state is deleted. Each group's winner is fixed when its window closes, so late resolution and pruning cannot change the outcome.

The limits that remain are design limits, not bugs: evidence is not ownership; a former controller of a key beats its current owner; an exposed-key owner with no PACT is unprotected; a hidden key is protected only from people who do not know the hidden data, so anyone who learned it off-chain (an xpub, a descriptor, a shared script) can hold a standing commitment against the coin by renewing it every R₀ blocks, and such owners need a PACT; every escrow waits the full window; owners must spend a script's coins together with their PACT attached; anyone can re-register a disclosed PACT, which sends the owner's own unbacked spends back to the owner; contracts with deadlines need their own rule; and a bribed mining majority can still censor.

## Scope and assumptions

**In scope:** the consensus rules for escrow outputs, challenges and settlement after activation, and the attacks on them.

**Out of scope:** the choice of post-quantum signature scheme, the design of the trigger, the PACT format itself, and what happens to coins nobody can claim. The strawman covers those.

The analysis assumes:

1. **A post-quantum spend path exists** before activation, for example a SHRINCS-verifying opcode in P2MR or Taproot outputs, so honest owners have somewhere safe to move coins.
2. **The trigger is an on-chain event at height T.** The event is a spend from a full-strength canary key generated as a nothing-up-my-sleeve point, so that nobody is believed to know its private key. Consensus can verify only that the spend happened, not how the key was obtained: a quantum attack, a classical breakthrough, a flawed setup or a leak all look the same. Three things should be kept apart: the observable trigger, which consensus checks; the social interpretation, by which the community has agreed in advance to treat that event as a break of elliptic-curve keys; and the activation confidence, set by the burial depth d. The rules apply from height T + d, once the trigger is buried d blocks; reorgs deeper than d are out of scope. Smaller canary rungs are warnings only.
3. **PACTs follow one agreed format**, a BIP-322 proof over a message naming the network, the scriptPubKey and a salt, committed by hash and timestamped through OpenTimestamps.
4. **SHA-256 stays secure** against quantum attack at the levels Bitcoin already relies on.
5. **An attacker can derive any elliptic-curve private key whose public key they know**, at some point that may come before T.

**Scripts that use ECDSA without relying on it: PQSB and QSB.** Espresso Systems' PQSB (December 2026), like QSB and PQB before it, gives post-quantum spending under today's rules. Hash-based one-time signatures carry the security, and ECDSA checks at transaction digests are used only to reach the transaction, which Script cannot otherwise read. Its paper states that “ECDSA supplies only the algebraic checks. Security does not assume that ECDSA signatures are hard to forge.” Its scripts execute ECDSA checks and no post-quantum opcode, so under the definition above they are elliptic-curve inputs. After activation, a PQSB spend needs a spend commitment and escrows for W.

The owner is delayed, not robbed. A key-breaking attacker cannot produce a competing spend, so no valid claim can arise and the escrow settles to the owner. The model treats such a script as an elliptic-curve input that only its owner can ever sign (FACT (100), test\_r9\_pqsb\_style\_input\_is\_delayed\_not\_lost). An attacker holding full key-breaking capability is refused (“cannot sign”), while the same attack on a P2PK coin creates an escrow. That the real scripts have this property rests on the PQSB paper's own analysis, which is unaudited and which this paper has not checked: INFERENCE (80).

That conclusion holds only for scripts in which every spending path needs the hash-based signatures. INFERENCE (95), from the definition, which classifies each input by what it executes: a branch that runs only an elliptic-curve check, such as a timeout or a multisig path, can be spent by a key-breaking attacker, and that spend escrows and is contested like any other elliptic-curve input, so the owner needs a commitment or a PACT to win it. Theft of the one-time signing material is ordinary key theft under the same priority rules. The model tests the abstraction ("cannot sign"), not the real PQSB scripts, which are not in this paper's script corpus.

The definition could exempt these scripts only by recognising them, which would need a consensus list of templates; this paper does not propose one. A rule that invalidated elliptic-curve checks outright would make them unspendable, which is one more reason this construction avoids a freeze. PQSB is a bridge, and holders should move to a native post-quantum output once one activates, which removes the delay.

## Definitions

| Term | Meaning here |
| --- | --- |
| Trigger, height T | The block in which the canary spend confirms. The rules below apply from T + d. |
| Elliptic-curve input | An input whose spending path executes an ECDSA or Schnorr signature check and does not execute an authorizing post-quantum check. A post-quantum check authorizes only if all three hold: it verifies a signature over the spending transaction's signature hash for this input; its key is pushed by the executed script in the instruction immediately before the check, so a key supplied in the witness, or pushed earlier and moved by stack operations, does not count (a deliberately restricted rule, the one implemented in “Input classification in Core”); and its failure fails the script. A post-quantum check over a fixed or stack-supplied message, one under a witness-supplied key, or one whose result is dropped does not count, because each can pass without the key holder authorizing this spend. Implemented in a patched Bitcoin Core interpreter with a stand-in opcode (see “Input classification in Core”). Timelocks, hashlocks and other conditions are not post-quantum authentication. |
| Origin script | The scriptPubKey of the output an elliptic-curve input spends. |
| PACT | A proof of prior control: a BIP-322 proof for an origin script over a message containing a secret salt and the hash of a post-quantum recovery key derived from the wallet seed, committed by hash and timestamped in a Bitcoin block. This is the v2 format; the earlier v1 format, without the recovery key, is kept only as history (see The challenge). |
| Anchor height | The height of the block whose merkle root the PACT's timestamp reaches. A pre-trigger PACT has an anchor below T. |
| Disclosure height | The height at which a PACT's salt and control proof first appear on-chain, in a reveal or a PACT-backed spend. Distinct from the anchor height. |
| Bound destination | The destination named in the PACT's binding statement: one message naming the PACT and a destination, signed once by the PACT's recovery key. Every claim using that PACT pays here, and every PACT-backed spend must be signed by this destination's key. The destination must be a single-key post-quantum output, and a PACT has at most one. |
| Spend commitment | A commitment naming an outpoint, the hash of the spending transaction with every scriptSig and witness removed, and an SDP computed from what the spend will reveal (the public key, witnessScript, or leaf script and control block). |
| Escrow output | An output of a new witness version that records its origin script and a settlement destination (a scriptPubKey). |
| Escrow group | All escrow outputs of one transaction labelled with the same origin, plus their fee escrow in the block reward. Resolved as one. |
| Group anchor | The anchor height of the PACT attached to the creating spend. A group whose spend carried no PACT has no anchor. |
| Standing claim | A registration of a PACT for a script. It covers groups whose coins already existed when it confirmed, and only if it confirms before the group's window closes. |
| Commitment claim | Evidence that the claimant committed, with a valid SDP, to a different signed spend of the same outpoint before the group's own commitment. It pays the settlement destination named in the committed transaction's own escrow map, so a copy of the published transaction cannot redirect it. |
| Resolution | Spending a group once W blocks have passed, to the winner fixed when its window closed, or otherwise to each output's settlement destination as an ordinary output. |
| W, k, R₀, R, d, E | Challenge window; commitment depth; spend-commitment expiry (R₀ > k); R, challenge-commitment expiry, applies only to the historical v1 two-step claim (k < R < W); trigger burial depth; PACT sunset, five years after T (E > W). |

## The escrow output

**Format.** An escrow output is a SegWit output under a witness version not otherwise in use. Version 1 is Taproot and BIP-360 proposes version 2 for P2MR, so this paper uses version 3 as a placeholder. The 32-byte witness program is a tagged hash of two things:

`program = H_tag("escrow" ‖ origin_script ‖ H(settlement_destination))`

**What old nodes see.** BIP-141 leaves witness versions above 0 without further meaning, so a node that does not know the new rules treats an escrow output as spendable by anyone and accepts any spend of it. This is the same property SegWit and Taproot relied on.

**What new nodes see.** An output that cannot be spent before W has passed, and then only by its group's resolution.

**Checking the label when the output is created.** The program is a hash, so nodes cannot read the origin from the output itself. The creating transaction therefore has to carry a small map: for each escrow output, which elliptic-curve input it draws from and the hash of its settlement destination. Nodes recompute the program from the input's actual scriptPubKey and reject the transaction if it does not match. Legacy inputs such as P2PK have no witness in which to carry the map, so it travels in an OP\_RETURN output of the creating transaction, which old nodes accept as ordinary data. That costs roughly 33 bytes or more per escrow output (an estimate, not a measurement).

**Measuring W.** Nodes already store the confirmation height of each unspent output, which coinbase maturity and BIP-68 relative timelocks use. The window is counted from that height, so escrow needs no new per-output state.

## Validation rules after activation

These rules apply to every block at height T + d or above, and to no block below it. Each one only removes transactions that were valid before; none makes an invalid transaction valid.

- **R0, commitment first.** Every elliptic-curve input must match its own spend commitment, confirmed at least k and fewer than R₀ blocks earlier, with a valid SDP. Commitments for the same outpoint made by anyone else neither block nor delay the spend. The commitment hash covers the version, every outpoint and sequence, every output and the locktime, so any change to the transaction breaks it and a fee bump needs a new commitment. For transactions with only segwit inputs this hash equals the txid; for legacy inputs it excludes the scriptSig, so third-party signature malleation does not break it (both shown in the worked transactions).
- **R1, escrow required.** Value drawn from elliptic-curve inputs may go only to escrow outputs.
- **R2, origin binding.** Each escrow output's program must equal the hash of a real elliptic-curve input's origin script and its settlement-destination hash. The only other escrow outputs allowed are the fee escrows in R3.
- **R3, value per origin, with fees escrowed.** For each transaction t and origin s, fee(t, s) = (inputs from s) − (escrow outputs labelled s) ≥ 0. Ordinary outputs are funded only by inputs that are not elliptic-curve inputs, and fees paid from those inputs reach the miner at once. For each pair with a positive fee, the coinbase must contain exactly one fee escrow output of that value, committing to t's txid, s and a destination the miner chooses; nodes compute every fee(t, s) while validating the block and check the coinbase against them. A fee escrow belongs to the group (t, s).
- **R4, resolution.** No output of a group can be spent before its creation height + W. When the window closes, the winner is fixed, in this order:
  1. **Oldest PACT:** among standing claims on the group's script that confirmed after the group's coins were created and before the window closed, and whose anchor is older than the group's anchor (any anchor, if the group has none), the oldest wins; ties between equal anchors go to the lowest PACT commitment, which is fixed before anyone claims, so delaying a rival's claim cannot change the outcome. The group pays that PACT's bound destination.
  2. **Earlier commitment (unanchored groups only):** otherwise, the earliest valid commitment claim earlier than the group's own spend commitment wins, and the group pays the committed transaction's settlement destination.
  3. **Otherwise** each output pays its settlement destination (the miner's, for the fee escrow). The escrow value passes in full; resolution fees come from other inputs.
- **R5, settlement is ordinary.** Resolution creates ordinary outputs, so a later spend of settled coins is an ordinary input. Nothing is inherited.
- **R6, PACT-backed spends, binding and authorization.** A spend may carry a PACT for an origin it spends, together with the PACT's binding statement and a post-quantum signature over the stripped transaction by the key of the destination that statement names. The statement must verify under the recovery key the PACT committed to; if the PACT already has a binding, the statement must name the same destination, otherwise the transaction is invalid. The group takes the PACT's anchor only if the spend signature verifies under the bound destination's key, judged at window close; otherwise the backing confers nothing and the group is treated as unbacked. Only an eligible registration (R4) of an older PACT can override a correctly backed group, so a payer cannot reverse their own backed payment. The recovery key signs once: claims, re-registrations and later backed spends all resend the same statement, and each backed spend is signed by the destination's own many-time key. Rounds seven and eleven showed why each part is needed. Without the spend signature, a thief could attach a disclosed PACT to his own spend and take its anchor. Without the recovery key, anyone holding a stolen PACT backup could choose where its claims pay.
- **R7, sunset.** PACT reveals and backings are invalid from T + E, and groups created from T + E onward cannot be won by a PACT. From T + E + W, nodes delete all PACT state: claims, bindings and disclosure heights.

**The spend commitment, precisely.** A commitment entry names an outpoint and carries two hashes. *stripped* is SHA256d of the transaction's legacy serialisation with every scriptSig emptied and no witness. *SDP* is tagged\_hash("PQ/SDP", revealed ‖ stripped). *revealed* is read from the spending transaction by one general rule that depends only on the form of the scriptPubKey: it is whatever the scriptPubKey commits to by hash under a consensus-defined wrapping, and every other scriptPubKey hides nothing, so its revealed data is the scriptPubKey itself. The list of wrappings is closed because consensus defines it (the P2PKH template, BIP-16, BIP-141 and BIP-341):

| scriptPubKey form | revealed | Must match |
| --- | --- | --- |
| P2PKH | the public key, the last scriptSig push | HASH160 to the program |
| P2SH | the redeem script, the last push of a push-only scriptSig | HASH160 to the program |
| P2SH wrapping P2WPKH | redeem script ‖ witness\[1\] | witness\[1\] HASH160 to the nested program |
| P2SH wrapping P2WSH | redeem script ‖ witness script | witness script SHA256 to the nested program |
| P2WPKH | witness\[1\] | HASH160 to the program |
| P2WSH | the witness script, witness\[−1\] | SHA256 to the program |
| P2TR, one witness item after any annex | the output key | — |
| P2TR script path | leaf script ‖ control block | leaf and Merkle path tweak the internal key to the output key |
| Anything else: P2PK, bare multisig, non-template scripts | the scriptPubKey itself | — |

No elliptic-curve script is excluded, so the rule freezes nothing. Conditional branches, several signature checks, hashlocks and timelocks all sit inside the revealed script and are checked by ordinary script execution. Whether an input counts as an elliptic-curve input is decided by execution: it does if an executed opcode verified an ECDSA or Schnorr signature and no authorizing post-quantum check ran (FACT (95) for a stand-in opcode in a patched Bitcoin Core; see “Input classification in Core”). A script outside the wrappings that hides a key behind a hash inside its own code gets no protection from the SDP and depends on PACTs, like P2PK.

An input satisfies R0 only if the SDP matches, the revealed data matches the scriptPubKey, and the signature verifies. For hidden-key types (P2WPKH, P2WSH, P2TR script path) the revealed data is unknown to anyone but the owner until the spend appears, so nobody who lacks that data can write a valid commitment beforehand. Off-chain disclosure of the public key, witness script or Taproot spending data (an extended public key shared with a service, a descriptor in a backup provider's hands) defeats this protection without any disclosure of the private key.

**Walkthrough by input type** (commit\_walkthrough.py, real serialisation, twelve script forms, all read by the one general rule with no per-type code). For each form the owner commits at height 100, an attacker commits at 90 before exposure and again at 110 after it, and a further attacker fabricates the hidden data. P2PK, P2TR key path, bare multisig and a non-template bare script that hides a key hash in its own code: the attacker's pre-exposure commitment is valid and wins, so these coins depend on PACTs. P2PKH, P2WPKH, P2WSH, a branched P2WSH (signature plus hashlock, or timelock plus a second key), P2TR script path, P2SH multisig, P2SH-wrapped P2WPKH and P2SH-wrapped P2WSH: the pre-exposure commitment fails, the owner's commitment beats the post-exposure one, and every fabricated attempt fails because its revealed data does not match the scriptPubKey. The owner's spend is valid in all twelve. FACT (100) for the model; whether miners include commitments honestly is the censorship question below.

**Off-chain knowledge and how long a commitment counts** (round ten). Someone who learned the hidden data off-chain can commit to their own spend before the owner broadcasts anything. Once they can derive the key, they sign it. The walkthrough confirms that such a commitment is valid for all eight hidden-key forms (FACT (100)). These coins are therefore protected by the commitment only against people who lack the data; against anyone who has it, they are in the same position as an exposed key and depend on a PACT. In the model, such an attacker's earlier commitment beats an unbacked owner through a commitment claim, and loses to the owner's PACT claim.

Checking this exposed a gap between the model and this paper: the model kept every spend commitment forever and let a commitment claim cite one of any age, so a commitment made years before the trigger could have won priority. The rule is now: **a commitment claim may cite only a commitment that was younger than R₀ when the group was created.** Each group keeps a snapshot of those commitments, so the global index is pruned at R₀, as the state section assumes. An attacker who wants a standing pre-commitment against a coin must therefore renew it every R₀ blocks, one transaction per targeted coin per renewal: a modest recurring cost that deters casual targeting but not a well-funded attacker aiming at a few large coins. Tests: a fresh off-chain pre-commitment beats an unbacked owner (a recorded limitation); the same loses to a PACT; one older than R₀ counts for nothing; a renewed one still wins; and the index holds nothing older than R₀. The two tests that check the fix fail on the previous model.

**Commitment claims, worked with heights** (commit\_claim\_example.py, round fifteen). Model parameters k = 6, R₀ = 50, W = 100. Alice owns a P2WPKH coin, so her key is hidden; Bob can break any key whose public key he knows. Every height and outcome below is produced by the model. A commitment claim is admissible only if the cited commitment names a different signed spend of the same outpoint, is earlier than the group's own commitment, and was younger than R₀ when the group formed (the group snapshots that evidence); the claimant must also be able to sign the committed transaction.

| Scenario | Events (height) | Settlement |
| --- | --- | --- |
| A. Front-run after broadcast | Alice commits (17); broadcasts, revealing her key (22); Bob commits to his own spend (23); Bob's spend confirms, group forms (29); Alice's commitment claim cites 17 < 23 (30) | Alice 100 |
| B. Off-chain knowledge, inside R₀ | Bob learns the key off-chain (16) and commits (17); Alice commits (31); her spend confirms, Bob's commitment is 20 blocks old (37); Bob's claim admitted (38) | Bob 100 (limitation) |
| C. Same, older than R₀ | Bob commits (17); Alice commits (66); group forms, Bob's commitment is 55 blocks old (72); Bob's claim refused (73) | Alice 99, fee to the miner |
| D. Same, renewed | Bob commits (17) and renews (67); Alice commits (81); group forms, renewal is 20 blocks old (87); Bob's claim admitted (88) | Bob 100 (limitation) |
| E. Same as B, with Alice's PACT | As B; Alice registers her PACT claim (38) | Alice 100 |

A is the case commitment claims exist for: Alice committed while her key was still hidden, so nobody could have committed to a competing spend before her, and censoring her spend for k blocks does not hand Bob the coin. B and D are the limitation: knowing the hidden data off-chain puts Bob in the position of the first committer, and the R₀ limit only makes him pay one commitment per R₀ blocks per coin to stay there. C shows the limit working. E shows the remedy: a PACT outranks every commitment claim. A winning claim takes the fee escrow too; an unchallenged group's fee escrow goes to the miner. FACT (100) for the model; the scenarios also run as a test.

**Sighash modes.** The commitment covers every input and output whatever sighash flag the signature uses, so under these rules a spend signed with SINGLE or ANYONECANPAY is fixed as completely as one signed with ALL; the worked transactions show a third-party addition breaking the commitment. Protocols that rely on others adding inputs or outputs after signing cannot use elliptic-curve inputs after T + d.

**R6 at byte level** (r6\_v2.py; proposed format, normative for this paper).

- *Record.* One OP\_RETURN per transaction: `PQA1` ‖ n ‖ n entries, each: input index (2 bytes) ‖ PACT commitment (32) ‖ recovery-key hash (32) ‖ ser(destination script) ‖ binding-statement signature ‖ spend signature ‖ ser(opening). The opening is empty when the PACT is already disclosed; otherwise it discloses the PACT in this spend with the same fields a claim carries (origin public key, control proof, salt, anchor height, path and branch), and nodes verify it exactly as they verify a claim's opening (round eighteen). One entry per distinct PACT, in increasing order of PACT commitment, at most one per origin; each entry names an elliptic-curve input whose scriptPubKey is that PACT's script.
- *Statement.* tagged\_hash("PACT/v2/bind", PACT commitment ‖ ser(destination)), verified under the recovery-key hash the PACT committed to. The destination must be a single-key post-quantum output (stand-in: witness version 2 with the key hash as program; a one-leaf P2MR in a real rule).
- *Spend message.* tagged\_hash("PQ/R6v2", stripped-without-PQA1 ‖ PACT commitment), verified under the destination's key. The record is left out of the message because a signature cannot cover itself; the R0 commitment and the elliptic-curve signatures cover the full transaction, so the record cannot be stripped or altered.
- *Outcome.* A malformed record, a statement that does not verify, a statement naming a destination other than the PACT's existing binding, or a PACT not known for that script and recovery key makes the transaction invalid. A spend signature that does not verify gives no anchor, judged at window close.

The worked payment spends two legacy origins, each with its own PACT, recovery key and destination. Stand-ins: the recovery key is a one-time Winternitz key (2,144-byte statement signature); the destination key is a Merkle tree of Winternitz keys (2,244-byte spend signature). The two-origin payment is 9,605 bytes, its record 8,983. These sizes are not estimates for real schemes.

| Case | Result |
| --- | --- |
| Two origins, two PACTs, two statements | Both anchored |
| Two further payments from one origin | Same statement bytes resent; new destination-key leaves; both anchored |
| Thief with a stolen package signs a statement with his own key | Invalid |
| Thief replays the owner's statement, signs the spend with his own key | Unanchored |
| Thief copies the owner's spend signature from another transaction | Unanchored |
| Thief substitutes his own recovery key and destination | Invalid: PACT not known for that key |
| Thief reuses the owner's statement with his own destination | Invalid: statement does not verify |
| Recovery key signs a second statement for another destination | Invalid: already bound |
| Statement binds a destination that is not single-key | Invalid |
| Two PACTs for one origin; entry duplicated; wrong length; missing input; two records | Invalid |
| Record stripped after signing | Block invalid (elliptic-curve signature) |

Breaking each of the validator's 11 checks in turn makes a test fail (mutate\_r6\_v2.py, with the same baseline check as the rule harness). Model tests cover the same rules over time: repeat claims that resend one statement, a second statement refused, three backed payments that never touch the recovery key, a thief replaying the owner's statement, a thief claiming first with a stolen package, and a full lifecycle from PACT creation to settlement.

**Historical, v1: R6 authorization at byte level (r6\_payment.py), with the destination bound by the earliest commitment. Superseded by the format above; kept because its cases still describe the spend-signature checks**.

- *Bound destination.* Must be a single-key post-quantum output. The stand-in is witness version 2 with a 32-byte program equal to the hash of the signing key. BIP-360 P2MR is version 2 with a Merkle-root program, so a real rule would require a one-leaf tree whose leaf is a single post-quantum signature check. A bound destination of any other form makes the backing confer nothing.
- *Record.* One OP\_RETURN per transaction: `PQA0` ‖ n ‖ n × (input index, 2 bytes ‖ PACT commitment, 32 bytes ‖ signature). One entry per distinct PACT, in increasing order of PACT commitment. Each entry names an elliptic-curve input whose scriptPubKey is that PACT's script, and at most one PACT per origin.
- *Message.* tagged\_hash("PQ/R6", stripped-without-PQA0 ‖ PACT commitment). The signature cannot cover itself, so the record is left out of the message. The R0 commitment and the elliptic-curve signatures cover the full transaction, so a third party cannot strip or change the record. Outpoints are chain-specific, so a signature does not replay across networks.
- *Outcome.* A malformed record makes the transaction invalid. A signature that does not verify against the binding as it stands, or a bound destination of the wrong form, makes that PACT confer no anchor; this is judged again at window close, because the binding can still move.

The worked payment spends two legacy origins (P2PK and P2WPKH), each with its own PACT bound to its own post-quantum key, into merchant and change escrows for each origin. It carries two signatures and passes the full block validator. Winternitz one-time signatures (w = 16) stand in for the post-quantum scheme: 2,144 bytes each, so the record is 4,361 bytes and the transaction 4,983 bytes. Real schemes differ, so these sizes are not estimates.

| Case | Result |
| --- | --- |
| Honest payment | Both origins anchored |
| One signature corrupted (each in turn) | That origin unanchored, the other unaffected |
| Signatures swapped between PACTs | Both unanchored |
| Entry for one PACT omitted | That origin unbacked |
| Signature replayed from another transaction | Unanchored |
| Signed by a key other than the bound one (a thief's) | Unanchored |
| Bound destination another output type with the same 32 bytes | Unanchored |
| Both PACTs bound to one key, A's signature copied to B | B unanchored |
| Entry duplicated, entries out of order, wrong input, missing input, length wrong, two records | Transaction invalid |
| Record stripped by a third party after signing | Block invalid (elliptic-curve signature) |

Breaking each of the validator's checks in turn makes a test fail, except the check that an entry names an elliptic-curve input, which the script-match check already implies. Open: a real post-quantum scheme signing more than once (Winternitz keys are one-time, so each backed payment would need a fresh key); multi-key bound destinations (excluded here); and where the record should live to pay witness rather than base-transaction weight.

**Repeated payments to one bound key** (r6\_manytime.py). A PACT's bound destination is fixed, so R6 needs a post-quantum scheme that signs many times under one key. The real candidate, SHRINCS, is stateful with a stateless fallback. The stand-in here is a Merkle tree of Winternitz keys (the LMS/XMSS family of NIST SP 800-208), height 3, so eight signatures under one root. The bound destination commits to the root; a signature is the leaf index, a Winternitz signature and the authentication path, 2,244 bytes. Like the one-time stand-in, it is not SHRINCS and its sizes are not estimates.

| Case | Result |
| --- | --- |
| Three sequential payments from one origin, same bound destination (leaves 0, 1, 2) | All anchored |
| An old authorization replayed on a new payment | Unanchored: the message binds the transaction |
| Two payments signed together, confirmed in either order | Both anchored, either order |
| The same coin paid twice | Each authorization valid alone; ordinary double-spend rules let one confirm |
| Thief attaches the PACT and signs with his own tree | Unanchored |
| Thief copies the owner's signature from the mempool | Unanchored |
| Ninth signature from an eight-leaf tree | Wallet refuses: key exhausted |
| Wallet restored from seed with its counter lost, signs leaf 0 again | Verifies: consensus cannot tell |

The last case is the real hazard, and it is a wallet property, not a consensus one. The exact per-try forgery probability for someone who has seen signatures under one leaf, computed by dynamic programming over the checksum (FACT (100) for the scheme): one signature, 2⁻²⁵⁶; two signatures after one reuse, median 2⁻⁶¹ over 200 random message pairs and as weak as 2⁻²⁸ in the worst pair; three signatures, median 2⁻³¹. A wallet restored without its signing state can therefore lose the protection the bound key gives, and that is why SHRINCS pairs its stateful mode with a stateless fallback. Wallets that use a stateful scheme for PACT-backed payments must back up the signing state with the seed, or fall back to stateless signatures after a restore. Not yet demonstrated: a real candidate scheme, its sizes, and the stateless fallback.

**What this does and does not show.** Repeated authorization under one bound key is possible in principle. A safe, recoverable wallet implementation is not demonstrated. Every rollback scenario reduces to reusing a leaf, with the losses computed above: two devices restored from one backup and signing concurrently; a phone and a hardware wallet sharing signing state; a backup restored after a signature was made but before the counter was saved; a crash between signing and durably updating the counter; and an old backup restored on a new device while the original stays active. A stateful scheme cannot make these safe without coordination between devices. Whether SHRINCS's stateless fallback makes them safe in practice is the question for the real scheme, and it is open here. Until a scheme's recovery and multi-device behaviour has been demonstrated, not merely specified, a stateful scheme is not suitable for PACT-backed payments. That demonstration, with the real scheme, has to cover recovery after a crash between signing and saving the counter; two devices signing from a common backup; concurrent signing; an old backup restored while another device stays active; a stateless fallback that is actually safe; and backup and restore across hardware-wallet implementations.

**Fee escrow timing.** A fee escrow is created in the coinbase of the same block as the transaction that paid it and joins that transaction's group, so it shares the group's window and resolves with it: to the miner's settlement destination if the group settles, to the winning claimant if a claim wins. Coinbase maturity (100 blocks) is shorter than any realistic W, so maturity never binds; the window does. The miner's single settlement destination is committed once per block in a PQF0 coinbase record, and the fee escrows appear in canonical order (block order of transactions, then origin script bytes ascending), so nodes check them without any map.

**Partial resolution.** Each escrow output in a group may be resolved by its own transaction, at any time after the window closes, and always to the winner fixed at window close. Resolving one output leaves the others unaffected and still bound to the same winner. The worked block's resolution of one output is 144 bytes and pays the full value of that output.

**Which coins a claim covers.** A claim covers a group if any coin of that origin among the inputs that created it existed before a valid registration of the claim that was made before the window closed. Nodes already store each coin's creation height and read it when the coin is spent, so the group records the earliest one; no script-keyed history is needed. The whole group is then covered, including coins received after the registration that are spent alongside older ones, and their full value passes to the claim's bound destination.

What this means in practice: anyone may re-register a disclosed PACT, and a registration covers every coin that exists at that moment, so **a disclosed PACT covers every theft from its script until the sunset**, whatever the coverage rule. The rule only limits a claim nobody refreshes: a spend made solely of coins received after the last registration is not covered by it. Two alternatives were tested and rejected. Judging by the newest coin let a thief escape an unrefreshed claim by bundling a satoshi he had just sent to the script (round seven). Splitting coverage per coin would need a pro-rata rule, because escrow outputs within one origin cannot be traced to particular inputs, and it would leave post-registration receipts with the thief unless someone re-registered; the receipts were paid to the owner's script, so that outcome is worse for owners. INFERENCE (80) for that judgement. The costs of covering the whole group fall on spends the owner makes without attaching her PACT, which can be redirected as before, and on the evidence-not-ownership limit: a former controller holding an older PACT can capture later receipts, as he could by re-registering. Tests cover old and new coins mixed in several combinations, a one-satoshi old coin with a large new receipt, value split over several escrows, a large fee, and re-registration.

**The policy, stated as a trade-off, with a worked example** (coverage\_example.py). Alice's claim registers; a customer then pays 500 to her script; one old 1-unit coin is still there.

| Case | Alice's bound destination | Thief | Merchant |
| --- | --- | --- | --- |
| Thief bundles the old coin with the new receipt into three escrows | 501 | 0 | — |
| Alice pays a merchant 400 from old and new coins without attaching her PACT | 501 | — | 0 |
| The same payment with her PACT attached and her post-quantum signature | 100 | — | 400 |

This rule is adopted deliberately. It prioritises recovering value bundled into an otherwise uncovered theft over the finality of an owner's own unbacked payments that mix old and new coins: the second row is the cost, borne by the merchant of an owner who did not attach her PACT. Per-coin coverage would reverse that trade, leaving post-registration receipts with a thief unless someone re-registered. Either way, attaching the PACT and the bound destination's signature protects the payment against claims from the same or a later PACT. It does not defeat an eligible registration of an older PACT, which may belong to a former controller, so a backed payment is protected, not unconditionally final, and stays pending until its escrow resolves.

**Wallet requirement.** Once a script's PACT has been disclosed, anyone can re-register it, so an unbacked payment from that script can be pulled back to the bound destination until its window closes. Wallets must therefore attach the PACT to every payment from a script whose PACT has been disclosed and must not make an unbacked one unless the user has explicitly accepted that the whole escrow group can be redirected. A merchant receiving an unbacked payment from such a script should not treat it as final.

**Payment status for merchants.** Every escrow payment is pending until its window closes at A + W, and who receives it is decided then, not at payment time:

| Escrow | Who receives it when the window closes |
| --- | --- |
| Unbacked | the bound destination of the eligible PACT registration with the oldest anchor, if there is one; otherwise, since an unbacked group has no anchor (R4's unanchored case), the destination of the valid commitment claim with the earliest commitment, if one confirmed before the window closed; otherwise the escrow's own settlement destination |
| Backed (PACT, binding statement and the bound destination's signature attached) | the bound destination of the eligible registration with the oldest anchor, if that anchor is strictly older than the payment's own; otherwise the escrow's own settlement destination. Commitment claims do not apply |
| Resolved | final |

*Eligible* (FACT (100), from the winner rule in Core, validation.cpp lines 2838–2860): the group was created before T + E; the registration confirmed between activation and T + E (claims and backings outside that range are invalid, lines 3080 and 3348) and before the group's window closed; and the group's oldest coin was created before the registration. Equal anchors go to the lowest PACT commitment. A registration made after the payment counts if it meets these conditions, so an unbacked payment is exposed to any eligible registration whatever its anchor, and a backed payment only to one with an older anchor. That PACT may be the payer's or another holder's, such as a former controller's; re-registering a disclosed PACT can trigger the outcome but cannot change its destination. Elsewhere in this paper, "an older PACT can override a backed payment" means an eligible registration with an older anchor.

A wallet that cannot sign with the bound destination's key can make only unbacked payments. Each origin in a transaction forms its own escrow group, so a payment from two origins can be partly backed. Not yet specified: custodial withdrawals and exchange payouts from scripts with a disclosed PACT, device restoration and several wallets holding one PACT, merchant software that checks backing, and how a wallet that cannot back a payment warns its user.

## The challenge

A claim is one transaction. It carries the PACT's opening (origin script, salt, BIP-322 control proof, recovery-key hash), the OpenTimestamps path for the PACT, and the binding statement: a message naming the PACT and a destination, signed by the recovery key. Whether this data travels in an OP\_RETURN or in the witness of the claimant's own input is an open detail; a zero-knowledge version is an alternative, left to a separate study. A claim spends nothing; it registers a standing claim on the script if all of the following hold:

- The control proof is a valid BIP-322 proof for the origin script over the PACT message, which names the network, the script, the salt and the recovery-key hash.
- The PACT commitment rebuilt from that opening reaches, through the timestamp path, the merkle root of a block below the trigger height T.
- The binding statement verifies under the recovery key the PACT names, and its destination is a single-key post-quantum output.
- If the PACT already has a binding, the statement names the same destination.
- The claim confirms before T + E (R7).

The first valid statement fixes the PACT's bound destination. Re-registering, by anyone, means resending the same statement; it covers coins that exist at that moment and always pays the bound destination. A one-time post-quantum key is enough for the recovery key, because it signs one statement once.

**Byte formats (proposed).** PACT commitment: tagged\_hash("PACT/v2", network ‖ ser(origin script) ‖ SHA256(control proof) ‖ salt ‖ recovery-key hash). Binding statement message: tagged\_hash("PACT/v2/bind", PACT commitment ‖ ser(destination script)). The network is the 4-byte network magic, and ser() is the CompactSize-prefixed serialisation used in transactions. The master secret is HMAC-SHA512("PACT/v2", seed), first 32 bytes. Salt and recovery-key seed are tagged hashes of master ‖ network ‖ ser(origin script), so each script on each network has its own one-time recovery key. The control proof signs tagged\_hash("PACT/v2/control", network ‖ ser(origin script) ‖ salt ‖ recovery-key hash). pact\_v2.py implements this, verifies openings, and publishes test vectors (pact\_v2\_vectors.json) for P2WPKH and P2PKH origins on two networks; r6\_v2.py uses the same construction, and a test checks that they agree. The recovery-key and destination-key algorithms and encodings are left to the post-quantum scheme Phase 2 adopts; the stand-ins affect only those fields. Generating the vectors exposed one flaw in the first derivation: without the network in it, a seed reused on a test network would sign a second statement with the same one-time key. The network is now part of the derivation, and a test checks it. The format is specified byte for byte, but its seed-derived cryptography is not validated for production wallets. Before deployment it needs independent cryptographic review of: seed handling across real seed formats; signing-device interfaces, so a device can derive and use the recovery key without exposing seed material or becoming a signing oracle; deterministic BIP-322 control proofs for every supported script type; the security level of the chosen post-quantum scheme and its derivation; and interoperability, meaning independent wallets produce identical PACTs for the same seed, network and script.

**Historical: the v1 two-step challenge.** Earlier revisions used PACTs without a recovery key. A claim was then two transactions: a commitment c = H(salt ‖ H(control proof) ‖ destination script), indexed by origin script, and at least k blocks later a reveal of the salt, proof and timestamp path. The earliest commitment confirmed before the PACT's disclosure fixed its destination. Round eleven showed that anyone holding a v1 PACT's material could make that earliest commitment and choose the destination, and v2 removes the race. The v1 rules remain in the model for comparison, with that attack recorded as a limitation.

**Effective deadline.** A claim counts only if it confirms before the group's window closes, so the last block in which it can confirm is A + W − 1, where A is the group's creation height. Under the v1 two-step claim the last commitment block was A + W − 1 − k; the model tests that boundary on both sides, and v2 tests confirm that a claim confirming in block A + W − 1 counts and one in block A + W does not. An owner who first learns of a theft after the deadline cannot claim it. Wallets should claim early, which also shortens the period in which a claim can be censored (see below).

**Resolution.** When a group's window closes, R4 fixes its winner: the oldest standing claim that covers the group's coins and beats its anchor; failing that, for an unanchored group, the earliest valid commitment claim; failing that, settlement. Anyone can broadcast the resolving transaction later, because it needs no signature, and the outcome cannot change after the window closes. One claim covers every group whose oldest coin from the script existed when the claim registered, so an owner facing 200 thefts makes two transactions, not 400. Each output of a group may be resolved separately, in any order and after any delay, and always pays the winner fixed at window close; tests resolve in random order, across a reorg of a partial resolution, after all PACT state is pruned, and with the fee escrow last. Coins stolen after a claim are covered by registering the same PACT again (measured in the model).

**Why PACTs carry a recovery key: stolen PACT material** (round eleven). Under the rules above, a PACT's destination is fixed by the earliest commitment revealed for it, and anyone holding the PACT material can make that commitment. In the model, Bob holds Alice's complete package from a stolen backup and commits with his own destination before Alice does. Alice claims and discloses; Bob reveals afterwards and his older commitment moves the binding to him. Alice gets 0 and Bob 100 (FACT (100); recorded as a limitation of v1 PACTs). What suffices, from the construction: the timestamp file alone never does; the salt alone does for anyone who can derive the key, because the PACT signature is deterministic and can be recreated; the complete package always does. A v1 PACT backup is therefore as sensitive as the key.

The fix, the **v2 PACT**, commits at creation to the hash of a post-quantum recovery key derived from the wallet seed. That needs no on-chain post-quantum output type, because a hash-based public key is just a hash, so wallets can do it today.

- A claim is valid only if its destination is signed by that recovery key.
- The same statement fixes the destination for PACT-backed spends, which are then signed by the destination's own key (R6), so the recovery key is used once.
- Stolen material is then useless without the seed, and the earliest-commitment race disappears.
- A copier cannot change a claim's destination, so a v2 claim needs no commit-and-reveal: it is one transaction. Resending it verbatim only helps the owner.
- A one-time Winternitz key is enough: it signs one fixed statement, and re-registering resends that statement rather than signing again.

Model tests (FACT (100) for the model): a stolen package cannot choose the destination; a one-step claim cannot be redirected by a copier; a v1 one-step claim is invalid; a thief's spend backed by stolen v2 material is invalid; and the owner's own backed payment cannot be redirected by a copier or by stolen material (an eligible registration of an older PACT can still win).

| Blocks left | f | q | Two-stage (v1) | One-step (v2) |
| --- | --- | --- | --- | --- |
| 36 | 0.9 | 0.5 | 54% | 16% |
| 144 (a day) | 0.9 | 0.5 | 0.7% | 0.06% |
| 144 (a day) | 0.99 | 0.5 | 85% | 49% |
| 1,008 (a week) | 0.99 | 0.5 | 4% | 0.6% |

**Sensitivity to q, and what a target requires** (censorship.py, round fifteen). A one-step claim is censored with probability P = \[f + (1 − f)(1 − q)\]ᴰ, where f is the coalition's hash share, q is the chance that an honest block includes the pending claim, and D is the number of blocks left when it is broadcast. The single-stage column of the earlier table is this formula with q = 1. P depends only on (1 − f)q, the expected rate of honest inclusion per block, so f = 0.9 with q = 0.1 is exactly as bad as f = 0.99 with q = 1.

| D | f = 0.99, q = 1 | q = 0.75 | q = 0.5 | q = 0.25 | q = 0.1 |
| --- | --- | --- | --- | --- | --- |
| 144 (a day) | 24% | 34% | 49% | 70% | 87% |
| 1,008 (a week) | 4 × 10⁻⁵ | 5 × 10⁻⁴ | 0.6% | 8% | 37% |
| 4,032 (four weeks) | 3 × 10⁻¹⁸ | 7 × 10⁻¹⁴ | 2 × 10⁻⁹ | 4 × 10⁻⁵ | 1.8% |

The 49% case is a serious failure probability, and the paper does not treat it as acceptable. What is acceptable is a design decision this paper does not make. The formula turns it into a requirement on the window instead: the table below gives the blocks that must remain when the claim is broadcast for a chosen target.

| f | q | P ≤ 10⁻² | P ≤ 10⁻³ | P ≤ 10⁻⁶ |
| --- | --- | --- | --- | --- |
| 0.9 | 0.5 | 90 | 135 | 270 |
| 0.99 | 1 | 459 | 688 | 1,375 |
| 0.99 | 0.5 | 919 | 1,379 | 2,757 |
| 0.99 | 0.25 | 1,840 | 2,760 | 5,520 |
| 0.99 | 0.1 | 4,603 | 6,905 | 13,809 |

FACT (100) for the formula. The assumptions are the ones stated above, and they are optimistic in the ways the reviewer listed: inclusion is not independent of the attack, a large claim carrying a post-quantum signature competes on fee, miners may have reasons to delay it, a claimant may lack direct access to miners, and a coalition may target one claimant rather than all claims. Each of these lowers q for that claimant, which the tables let a reader price. Direct submission to miners raises q but is not a consensus guarantee. INFERENCE (80): the practical lever is W together with early claiming, so a wallet that claims as soon as a theft confirms has nearly all of W left; with W = 4,032 and q = 0.5, a 99% coalition censors such a claim with probability about 2 × 10⁻⁹, while a claim left to the last day faces 49%. These are probabilities of censorship under the model, not probabilities of recovery in the real network: q is assumed, and nothing in the test suite establishes its value. The operational answer for an owner who is offline when a theft happens is to register before any theft. A claim is standing and covers every coin that existed when it was registered, and a claim already confirmed before the theft cannot be censored at all; censorship matters only for claims made after a theft. The price is the finality rule: once registered, the PACT is disclosed, and every later unbacked payment from that script can be redirected.

One step also removes the adaptive attack on the reveal, because there is no second stage. The cost: the PACT format changes before any PACTs exist, and a claim carries a post-quantum signature. The v1 rules remain in the model for comparison; the rules in this paper are v2.

**Why copying fails.** A claim or a PACT-backed spend shows the PACT's opening and its binding statement, so anyone can copy them. A copy can only resend the same statement, which pays the bound destination. Changing the destination needs a new statement signed by the recovery key, which only the seed holder has, and the PACT already has a binding in any case. Copies therefore only ever help the owner.

**Historical, v1: why junk commitments did no harm.** Under the two-step v1 claim, priority was decided by PACT age, not by who committed first, so meaningless challenge commitments could not block an honest claim; they only cost state until they expired after R blocks. v2 has no challenge commitments, so this concern does not arise; the v2 state is described under Costs.

**Commitment claims.** An owner whose own spend was censored while a thief's competing spend confirmed can publish their earlier spend commitment and the transaction it named. If that commitment carried a valid SDP, is earlier than the thief's, and the owner can sign the transaction, the group pays the owner. The SDP requirement matters: a test in which a thief commits to a theft before the key is public, then waits for the owner to broadcast, fails only because of it.

## State transitions

*Life of an escrow output: created at height A by an escrowed spend; challenges during the window decide where it pays; it pays out at A + W.*

An escrow output has one state and one exit, at A + W. Challenges recorded during the window do not change its state; they decide where it pays when the window ends.

## Why this is a soft fork

A change is a soft fork if every block valid under the new rules is also valid under the old ones. Each rule passes that test:

- **R0 adds a requirement** that a commitment exist earlier in the chain. The commitment is an ordinary OP\_RETURN and the spend is unchanged in form, so old nodes accept both.
- **R1 to R3 restrict which outputs a transaction may create.** Old nodes accept the escrow outputs (an unused witness version) and the OP\_RETURN map.
- **R4 restricts how escrow outputs are spent**, and R3 restricts how the coinbase pays fees. Old nodes accept any spend of an unused witness version, and accept coinbase outputs of any type, so resolutions, settlements and coinbase escrow outputs are all valid to them. Reveals are ordinary transactions carrying data.

No rule relaxes an old one, and no transaction type appears that old nodes reject. Two standard soft-fork caveats apply:

- **Wallets that have not upgraded** will produce elliptic-curve spends without commitments or escrow outputs after T. New nodes reject them, so those wallets stop working until updated.
- **Old miners** could mine such transactions into blocks that upgraded nodes reject. As with earlier soft forks, activation needs most hash power enforcing the rules, and Bitcoin Core's relay policy already treats spends of unused witness versions as non-standard.

INFERENCE (80), now partly tested against an unmodified node (below): the soft-fork property holds for the rules as written. What it does not settle is whether the rules can be checked cheaply, which is the subject of the costs section.

**Tested against an unmodified node** (softfork\_regtest.py, round thirteen). An unmodified Bitcoin Core v32.1, built from the release tag, ran on regtest. Real coins were mined to a P2PK key and a P2WPKH key. Each block built under the proposed rules was first checked by the Python validator, standing in for an upgraded node, and then submitted to the unmodified node.

| Step | New rules (Python validator) | Unmodified Core: block | Unmodified Core: relay |
| --- | --- | --- | --- |
| R0 spend commitment (100-byte OP\_RETURN) | — | Accepted | Relays |
| Escrow spend of the P2PK coin into two witness-v3 escrows with a PQE0 map; coinbase with a fee escrow and a PQF0 record | Accepted | Accepted; escrow held as witness\_unknown | Escrow transaction relays |
| Early spend of an escrow output | Rejected (R4) | Accepted, as anyone-can-spend | Not relayed (nonstandard input) |
| Reorg removing the early spend | — | Escrow output unspent again | — |
| Resolution after W, paying the settlement script | Accepted | Accepted; pays the settlement script | Not relayed (nonstandard input) |
| Invalidate the escrow block, then reconsider it | — | Escrow removed, then restored to the same tip | — |

FACT (100) for this run: every block the new rules accepted, the unmodified node accepted, and the one block the new rules rejected the unmodified node also accepted. That is the soft-fork direction: the new rules are strictly tighter.

One deployment finding: unmodified nodes do not relay spends of witness-v3 outputs, so resolutions would reach miners only through upgraded nodes or direct submission until relay policy follows the soft fork. The paper's earlier argument did not mention this. INFERENCE (95): upgraded nodes would relay resolutions as standard under their own policy.

This check alone is not a two-node test; that is reported under “Enforcement in Core, stage 1”. Here, block templates were built by this script rather than by Core's miner, and only one escrow block was tested, not the full worked block. Templates built by Core's own miner still need code inside Core.

**Input classification in Core** (classify\_scripts.py, core\_v32.1\_classifier.patch, round fourteen). Bitcoin Core v32.1 was patched in three places. Tapscript opcode 0xbb, an OP\_SUCCESS today, becomes a research stand-in for a post-quantum CHECKSIGVERIFY behind a new verification flag. It verifies a Winternitz signature (w = 16, 2,144 bytes, split over five stack elements because of the 520-byte element limit) over the input's BIP-342 signature hash. The interpreter counts the signature checks that succeed during execution: ECDSA and Schnorr verifications, and stand-in checks split into authorizing and other. A stand-in check counts as authorizing only if the script pushed its key in the instruction immediately before it. The other two conditions of the definition hold by construction, because the interpreter fixes the signature hash and the opcode is verify-only, so its failure always fails the script. A hidden RPC, classifyinput, runs one input through the real VerifyScript with standard flags and reports the class.

| Script | Witness supplies | Class |
| --- | --- | --- |
| Elliptic-curve check only | Schnorr signature | elliptic-curve |
| Post-quantum check only | post-quantum signature | post-quantum |
| Post-quantum then elliptic-curve, both required | both | post-quantum |
| IF post-quantum ELSE elliptic-curve | post-quantum branch | post-quantum |
| IF post-quantum ELSE elliptic-curve | elliptic-curve branch | elliptic-curve |
| Stand-in opcode with a witness-supplied key, then elliptic-curve (round-thirteen bypass) | attacker's own post-quantum signature and key, Schnorr signature | elliptic-curve: the stand-in check ran and succeeded but did not authorize |
| Key pushed by the script, OP\_NOP, stand-in opcode, then elliptic-curve | both | elliptic-curve (conservative key rule) |
| Elliptic-curve check in the branch not taken | post-quantum signature | post-quantum |
| CHECKSIGADD 2-of-3 elliptic-curve | two Schnorr signatures | elliptic-curve |
| Post-quantum, then 2-of-3 elliptic-curve | post-quantum and two Schnorr signatures | post-quantum |
| Elliptic-curve check with an empty signature, result inverted, beside a post-quantum check | post-quantum signature | post-quantum |
| Optional post-quantum branch, mandatory elliptic-curve check | both | post-quantum |
| Optional post-quantum branch, mandatory elliptic-curve check | Schnorr signature alone | elliptic-curve |
| Post-quantum only | corrupted signature | invalid |
| Post-quantum only | signature replayed from another transaction | invalid |
| P2WPKH | ECDSA signature | elliptic-curve |
| P2TR key path | Schnorr signature | elliptic-curve |

All 17 cases classify as the definition says: FACT (100), classify\_results.txt, also run as a test that is skipped when no patched node is running. The case the reviewer asked for is the optional branch, where the post-quantum check runs and succeeds while the elliptic-curve signature alone would satisfy the script. Classification is per spend. The spend that runs the check is post-quantum, and calling it that is safe because its post-quantum signature covers this transaction under the script's key, which a quantum attacker cannot produce. The spend that skips the branch, which is all such an attacker can make, is elliptic-curve and falls under R0–R6. The protection therefore belongs to the spend, not to the coin: an output with an optional post-quantum branch is not protected until its owner spends through that branch. The witness-key case shows the round-thirteen bypass closed in real execution, because the stand-in check runs and succeeds under the attacker's key and the input is still elliptic-curve.

Limits. The stand-in is a research opcode, not a proposal, and its signature format, key rule and opcode number would change with a real scheme. Only tapscript was tested with it. The key rule is conservative: a key pushed earlier and moved by stack operations is not recognised, so such a script is classified elliptic-curve and its owner is delayed, not robbed, because an attacker without the post-quantum key cannot produce a competing spend. INFERENCE (80): following keys through stack operations would accept more scripts but enlarge the consensus surface, so the conservative rule is the safer starting point. The class now drives every rule inside Core: R0–R3 directly (stage 1), and R4, R6 and R7 through the escrow groups and backings it determines (stage 3 and round seventeen).

**Enforcement in Core, stage 1** (two\_node\_regtest.py, core\_v32.1\_pqrules.patch, round fifteen). The patched node now enforces R0–R3 and the escrow age rule in ConnectBlock, the path every block takes when it is connected, from an activation height set on the command line. For each transaction it classifies every input with the interpreter trace above, under the block's own verification flags plus the stand-in opcode. It checks each elliptic-curve input's commitment by the general revealed-data rule, reading commitments from the ancestor blocks k to R₀ − 1 deep. It checks the escrow map and the origin binding, checks that ordinary outputs are funded only by other inputs, and collects the fee each origin owes, which the coinbase must hold as fee escrows behind one PQF0 record. As first built, every check depended only on the block, its ancestors and the UTXO set; round seventeen replaced the ancestor reads with node state (see “Rule state, pruned nodes and R6 in Core”). Node A is an unmodified v32.1 built from the release tag; node B is the patched v32.1; they are peers on regtest.

| Block | Node B (patched) | Node A (unmodified) |
| --- | --- | --- |
| Elliptic-curve spend without commitment, before activation | accepted | accepted |
| Elliptic-curve spend without commitment, after activation | rejected: bad-pq-r0-commitment | accepted, then reorgs onto B's chain |
| Escrow spend, commitment aged 5 (< k) | rejected: bad-pq-r0-commitment | accepted, then reorgs |
| R1: elliptic-curve value paid to an ordinary output | rejected: bad-pq-r1 | accepted, then reorgs |
| R2: escrow program bound to another origin | rejected: bad-pq-r2-program | accepted, then reorgs |
| R3: coinbase without the fee escrow | rejected: bad-pq-r3-fee | accepted, then reorgs |
| Valid escrow block, commitment aged 13 | accepted | accepted, same tip |
| Escrow output spent at age 1 (< W) | rejected: bad-pq-escrow-early | accepted, then reorgs |
| Escrow spend, commitment aged 50 (≥ R₀) | rejected: bad-pq-r0-commitment | accepted, then reorgs |
| Escrow output spent at age 100 (= W) | accepted | accepted, same tip |
| Last pre-activation block invalidated on both, then reconsidered | rejects a post-activation spend without commitment on the shortened chain; returns to the original tip | returns to the same tip |

All 32 checks pass: FACT (100), two\_node\_results.txt. Every block B rejects, A accepts as its tip and then abandons for B's longer chain, so the two nodes converge on the chain the new rules accept. This is the soft-fork property shown with real nodes rather than a Python stand-in. One observation from the run: B announced each block to A as a compact block before fully validating it, as BIP 152 permits, so A often already had a block when the test submitted it. INFERENCE (95): reconsidering the invalidated block made B reconnect every post-activation block, which runs ConnectBlock and these checks again; the run confirms the outcome (the same tip) but does not log each check.

Found on the way: the byte-level worked block took a P2PK input's revealed data to be the bare public key, while this paper's general rule takes the whole scriptPubKey. Both sides of every earlier test used the same function, so no test failed. The worked block now uses the general rule, and the worked-block tests and the unmodified-node check were rerun and pass. In Core, the C++ revealed-data rule agreed with the Python one on the P2PK commitments used here; all twelve forms were later run through Core against the Python rule (stage 3).

Not in stage 1. In stage 1, Core's own miner did not build templates under the rules and mempool and relay policy were unchanged; round twenty adds both. Claims, resolution destinations (R4), PACT backing (R6) and the sunset (R7) are not enforced in stage 1; stage 3, below, adds all of them except R6. Stage 1 re-read up to R₀ ancestor blocks for any block with elliptic-curve inputs; round seventeen replaced that with a commitment index kept as node state. Stage 1 tested the boundaries k − 1 and R₀; stage 3 tests k and R₀ − 1.

**Enforcement in Core, stage 3: claims and resolution** (r4\_two\_node.py, revealed\_core\_check.py, core\_v32.1\_pqrules.patch, round sixteen). The patched node now also enforces R4 and the sunset. The byte formats are proposed here. A PACT claim is one OP\_RETURN record (PQK1) carrying the PACT's opening (origin script, origin public key, control proof, salt and recovery-key hash), an anchor height with an OpenTimestamps-style path (append, prepend and SHA-256 operations) from the PACT commitment to a transaction in that block, the destination, and the binding statement. A commitment claim (PQK2) names the group and the outpoint, gives the destination, and carries the committed transaction, signed. An input that resolves an escrow reveals the escrow's origin and settlement scripts (a fee escrow also reveals its transaction id), and output j must pay the group's winner the full escrowed value.

Nodes check a claim when it confirms. It must fall between activation and T + E; the origin key must match the script; the control proof and the binding statement must verify; the anchor path must reach a transaction in a block before the trigger; and a PACT's destination cannot change once bound. At resolution the node rebuilds the group from the creating block and its undo data (the origin coins, their creation heights and the group's own commitment), reads the claims from the chain, and applies R4. For groups created before T + E, the oldest anchor wins among PACT claims registered before the window closed and after the group's coins existed, with ties going to the lowest PACT commitment. Failing that, the earliest admissible commitment claim wins; failing that, the settlement script. As first built, stage 3 re-read the creating block, its undo data and every claim since activation at each resolution. Round seventeen showed that this fails on a pruned node and replaced it with node state (next section).

| Case | Patched node B |
| --- | --- |
| PACT claim anchored after the trigger | rejected: bad-pq-claim-anchor |
| Second destination for a bound PACT | rejected: bad-pq-claim-binding |
| A copier claims Frank's committed transaction to another destination | rejected: bad-pq-cclaim-dest |
| PACT claim after the sunset | rejected: bad-pq-claim-time |
| Stolen coin resolved to the thief, or to Carol's newer PACT | rejected; resolved to Alice's older PACT: accepted |
| Its fee escrow resolved to the miner | rejected; to Alice's PACT: accepted |
| Equal anchors, resolved to the higher PACT commitment | rejected; to the lowest: accepted |
| Coin received after Alice's claim registered, resolved to Alice | rejected; to the settlement script: accepted |
| Frank committed first and was censored; the thief's spend confirmed. Resolved to the thief | rejected; to Frank's committed destination: accepted |
| Claim registered after the window closed (Gina), resolved to Gina | rejected; to the settlement script: accepted |
| Second resolution of the same output | rejected by both nodes: input already spent |
| Partial resolution of output 0, a reorg removing it, reconsidered, then output 1 | output 0 unspent after the reorg; both outputs end with Alice |
| Group created after the sunset, resolved to Alice | rejected; to the settlement script: accepted |
| A reorg removes Hank's claim; resolved to Hank | rejected; to the settlement script: accepted |
| Thefts at commitment ages exactly k and R₀ − 1 | accepted |

All 81 checks pass: FACT (100), r4\_two\_node\_results.txt. Each rejection is by the reason shown (bad-pq-r4-dest for every wrong resolution), and in every case the unmodified node accepted the block and then followed the patched node's chain. One harness note: in the last case the unmodified node saw the patched node's two new headers but did not fetch the blocks. It still held a chain of more than 170 blocks that the test had invalidated by hand, which Core logged as an invalid chain more than 6 blocks longer, so the harness submitted the patched node's recent blocks to it directly, and it validated them and followed. INFERENCE (80): this is block-download behaviour after a manual invalidateblock, not a consensus difference; it was not investigated further.

Designing the commitment-claim format exposed a gap that the model hid. The rules said a commitment claimant must be able to sign the committed transaction. On chain, showing that means publishing the signed transaction, and anyone can copy a published transaction into a claim of their own with their own destination. The model represented the claimant as an actor who can sign, so it never had to fix a destination. The rule is now that a commitment claim pays the settlement destination named in the committed transaction's own escrow map, so a copy can only pay the original committer; the copier case above is rejected. The revealed-data rule as implemented in Core also agrees with the Python reference on all twelve script forms, honest and with fabricated hidden data (20 of 20, revealed\_core\_results.txt).

Not in stage 3. R6 was not enforced in stage 3; round seventeen adds it (next section). Core's own miner did not yet build templates and relay policy was unchanged (both added in round twenty), and there are no benchmarks. A commitment claim whose committed transaction spends a Taproot input could not be verified, because the node checked it without the transaction's other spent outputs; round seventeen lets the claim carry them. PACT claims are supported only for origins whose public key the record can name and the node can match: P2PK, P2PKH and P2WPKH; round nineteen extends this to the twelve tested forms. The values T = 125, activation 130, E = 200, k = 6, R₀ = 50 and W = 100 are test values.

**Rule state, pruned nodes and R6 in Core** (pruned\_node\_test.py, r6\_two\_node.py, core\_v32.1\_pqrules.patch, round seventeen). The reviewer pointed out that stage 3 could not work on a pruned node: Core guarantees to keep only the last 288 blocks and their undo data, while resolution comes at least W blocks after the escrow was created. The test confirms it. With W = 300 and the escrow's creating block pruned, the stage-3 node rejected even the correct resolution, with bad-pq-r4-group (3 of 6 checks, pruned\_node\_results\_before.txt). A pruned node and an archival node would therefore have split. FACT (100).

The fix implements the state this paper's costs section already assumes, built as blocks connect and restored when they disconnect, as the UTXO set is. The node keeps spend commitments for R₀ blocks; PACT registrations, bindings and verified openings until T + E + W; and one record per open group. A group record holds its origin, its coins and their creation heights, its own commitment height, the commitments that were evidence when it formed, its commitment claims and its backing. Each group's winner is fixed at the start of the block in which its window closes, and the record is deleted when its last output resolves. A PACT claim's anchor is now checked against the merkle root in the anchor block's header, through a branch the claim carries, so it never needs the anchor block itself. INFERENCE (95): every validating node derives the same state from the same blocks, so this is not a local index in the sense the reviewer warned about; it is consensus state of the same kind as the UTXO set. A node started from an assumeUTXO snapshot would lack it, so the snapshot format now carries it, with its hash checked (see the snapshot section). As first built in round seventeen, the state was saved to one file after every block, not atomically with the coins database, and the state before each block was kept for only 400 blocks. Round eighteen replaced both (see “State integrity” below).

With that change the same pruned-node test passes 8 of 8 (pruned\_node\_results.txt): the escrow's creating block and the PACT's anchor block are both pruned, a re-registration is checked against the anchor block's header, the node is restarted and reloads its state, and resolution 700 blocks after the window closed pays Alice's PACT and rejects the thief. The stage-1 and stage-3 two-node tests were rerun on the new implementation and pass unchanged, 32 of 32 and 81 of 81.

R6 now runs in Core too. A PQA1 record must name an elliptic-curve input, a PACT already disclosed on chain for that input's script and recovery key, a single-key post-quantum destination, and a binding statement that verifies under the recovery key and agrees with any earlier binding; otherwise the transaction is invalid. The spend signature under the destination's many-time key decides whether the group takes the PACT's anchor. As first built, Core accepted a backing only for a PACT already disclosed by a claim, which contradicted the rule that a first PACT-backed spend can carry the binding itself. Round eighteen lets the backing entry carry the opening, so a first backed payment needs no prior claim.

| Case | Patched node B |
| --- | --- |
| Backed payment, resolved to Alice through her own claim, or to Carol's newer PACT | rejected; to the merchant: accepted |
| Backed payment on a script where a former co-signer's PACT is older | to the merchant or Alice: rejected; to the older PACT: accepted, as R4 says |
| One payment backed from two origins (P2PK and P2WPKH), each resolved | to Alice: rejected; to the merchant: accepted |
| A reorg removes the two-origin payment, then restores it | both nodes back on the same chain, payment intact |
| A thief copies Alice's disclosed entry, statement and signature onto his own spend | valid transaction, no anchor; resolved to the thief: rejected; to the oldest PACT: accepted |
| Destination substituted with the statement unchanged | rejected: bad-pq-r6-statement |
| A different recovery key for a disclosed PACT | rejected: bad-pq-r6-pact |
| A PACT never disclosed | rejected: bad-pq-r6-pact |
| Taproot commitment claim without the spent outputs | rejected: bad-pq-cclaim-sig |
| Taproot commitment claim with them; resolved to the thief | rejected; to the committer: accepted |

All 68 checks pass: FACT (100), r6\_two\_node\_results.txt. Nine were added in round eighteen: a first backed payment that discloses its PACT in the payment itself is valid and stays with the merchant against the payer's own later claim, and one whose opening names the wrong anchor block is rejected (bad-pq-r6-opening). The first row is the one that needs R6: without the backing, Alice's own registered claim would win that group, so the merchant's resolution could not be accepted.

**Coverage in Core, as of round twenty-two.**

| Capability | Evidence in Core | Limits |
| --- | --- | --- |
| Input classification | 17 interpreter cases | stand-in opcode, tapscript only |
| Revealed-data rule | 12 forms, honest and fabricated, against Python | — |
| Commitments, escrow, origin binding, fee escrows (R0–R3) | two-node, 32 checks, and inside every later test | test parameters |
| PACT claims | two-node | the twelve tested forms since round nineteen (BIP-322 control proofs); not scripts with timelocks |
| Commitment claims | two-node, including a copier and Taproot | — |
| Winner selection, resolution, sunset (R4, R7) | two-node, 81 checks; pruned node, 8 checks | test parameters |
| PACT-backed payments (R6) | two-node, 68 checks | a first backed payment may disclose the PACT itself |
| Block templates from Core's own miner | Core's miner builds them with fee escrows, 13 checks | templates drop transactions the rules have invalidated since round twenty-one; such transactions are not yet evicted from the mempool |
| Mempool and relay policy | rules enforced at upgraded mempools; relay between upgraded nodes; RBF by fee ladder, TRUC resolution packages; 13 + 10 checks | unmodified nodes refuse resolutions, also as a TRUC package; invalidated transactions are not evicted |
| Realistic parameters and benchmarks | bench\_state.py in memory (rounds 22–23); bench\_groups.py on the database: 1 million groups through validated transactions (round 26) | database on disk; snapshot creation, loading and the background check streamed (round 27); crash matrix tested; 10 million groups measured on round-26 code |
| Starting from an assumeUTXO snapshot | snapshot with authenticated rule state, 14 checks, including a wrong but consistent one | expected hashes come from a research flag |

**State integrity** (crash\_recovery\_test.py, deep\_reorg\_test.py, round eighteen). *Historical: the storage described in this paragraph was replaced by per-block changes in round twenty-two, updates in place in round twenty-three and a database on disk in round twenty-six (see "On disk"); the tests below were re-run against each.* The reviewer pointed out two defects in the round-seventeen state. It was saved to one file, not atomically with the coins database, so a crash could leave the two at different heights. And it could be rewound only 400 blocks, so a deeper reorg would stop the node while others continued. Both were real. Round eighteen kept the state after each block in a file named by the block's hash, written and flushed to disk before the block counted as connected. Core flushes coins for a block only after it connects, so whatever tip the coins database recovers to after a crash already has its rule state on disk. Files were deleted only when the block after them had lost its undo data, so the rule state could be rewound exactly as far as the UTXO set can. The same two properties hold for the database: change records are flushed before the database write, and a pruned node deletes them with Core's undo data.

| Test | Result |
| --- | --- |
| Crash injected before the state is saved, at a claim (block 130), a commitment claim (139) and the sunset (375) | each restart recovered from a coin tip 5 blocks back and caught up |
| Crash injected after the state is saved, at a group's creation (137) and a resolution (238) | the same |
| Six random SIGKILLs while hundreds of blocks reconnect | each restart recovered and caught up |
| Crash injected during a disconnect | recovered |
| Rule state of the crashed node against an uncrashed reference, after every one of 380 blocks | identical |
| Two patched nodes and the unmodified node on branches forked below activation; one reorgs 450 blocks onto the other, across activation and the sunset, then 495 blocks back | all three on the same tip each time; the patched nodes' rule states identical after every block of the active chain (610 and 615 blocks) |

*Historical (round eighteen):* crash recovery passed 10 of 10 checks and the deep reorg 8 of 8, three runs in a row: FACT (100), crash\_recovery\_results.txt and deep\_reorg\_results.txt. The first version of the deep-reorg test had a bug that hid a weaker test: its helper for extending a branch could build on the wrong tip, so a “reorg back” check passed without a reorg. That run is not counted; the check now requires that the tip descends from the branch it should be on. The whole state was then stored for every block, which rounds twenty-two to twenty-six replaced; files for blocks on abandoned branches are still not cleaned up.

**Stored as changes (round twenty-two).** The state after a block is now written as a full copy every 144 blocks (a research flag sets the interval) and otherwise as the changes from its parent: for each map, the keys removed and the entries added or changed. It is rebuilt from the nearest full copy plus the changes after it. Files are still written and flushed before the block counts as connected, and a pruned node deletes them only below the full copy that its oldest rewindable block needs. The deep-reorg test now runs one node that stores full copies only and one that stores a full copy every 7 blocks; their rule states agree at every block after both reorgs and after a restart, and deleting one file of changes makes the dependent states unavailable, not wrong (11 of 11 checks, FACT (100), deep\_reorg\_results.txt). On reconnect, a recomputed state is now compared with the stored one only at a snapshot's base, because rebuilding the stored state for that comparison cost more than the block itself; the benchmark found it.

Not done in round eighteen, and since done with the limits stated in their own sections (the first two in round nineteen, the third in round twenty): bootstrapping from an assumeUTXO snapshot that carries an authenticated rule state; control proofs for every script form (a BIP-322-style proof checked by the script interpreter), so PACT claims are not limited to P2PK, P2PKH and P2WPKH origins; and block templates from Core's own miner. One correction from this round: the R6 mutation harness could not run from round fifteen until now, because the worked block began importing a file the harness did not copy. Its baseline check refused to report, no result was cited in between, and with the file added it catches 11 of 11 mutants.

**Snapshots and control proofs** (snapshot\_test.py, bip322\_claims\_test.py, round nineteen). A node started from an assumeUTXO snapshot of the coins alone could not validate the next block, because the rule state is consensus data too. A snapshot now carries the rule state after its base block, appended after the coins, and the node accepts it only if both match committed hashes: the UTXO hash as Core already requires, and the SHA-256 of the rule state. The state must also be the state after the snapshot's base block, not another. Once background validation reaches the base block, the node recomputes the rule state from the chain and compares it with the snapshot's. Core accepts snapshots only for heights and hashes in its chain parameters, and regtest's entries belong to Core's own test chain, so a research flag supplies the expected values here; a deployment would add the rule-state hash to the hardcoded entries.

| Case | Result |
| --- | --- |
| Snapshot at block 140, mid-window, with open groups, a commitment claim and a registered PACT | loaded |
| The snapshot node follows the chain to block 380 | same rule state as the reference after every block from 140 |
| Background validation reaches block 140 | recomputed rule state matches the snapshot's |
| Rule state tampered with | refused: does not match the committed hash |
| Wrong committed rule-state hash | refused |
| Coins-only snapshot, rule state missing | refused |
| The state after block 139, committed and supplied with a block-140 snapshot | refused: not the state after the base block |

All 11 checks passed in round nineteen. A snapshot whose rule state is wrong but internally consistent was added in round twenty-one (“Snapshot hardening” below), bringing the test to 14 checks: FACT (100), snapshot\_results.txt.

Control proofs now cover the twelve tested script forms; scripts with timelocks are not yet supported (see the end of this paragraph), and twelve forms are not all Bitcoin scripts. The control proof is a BIP-322 “full” proof: the virtual transaction that spends the origin script over the tagged hash of the control message, checked by Core's own script interpreter, so any script Core can verify is supported without special cases. For each of the twelve walkthrough forms (P2PK, P2PKH, P2WPKH, P2WSH, a branched P2WSH, Taproot key path and script path, P2SH multisig, P2SH-wrapped P2WPKH and P2WSH, bare multisig and a custom bare script), a v2 PACT with such a proof was anchored before the trigger and its claim accepted. Nine bad PACTs, anchored the same way so that only the proof check could reject them, were all rejected: six with a corrupted proof and three whose proof was made by a different script. 22 of 22 checks: FACT (100), bip322\_results.txt. The PACTs and proofs are published as bip322\_vectors.json, and Core accepting each claim is the check that Python and Core agree on them. INFERENCE (80): these are vectors from one implementation checked by another, not vectors from independent wallets, and scripts with timelocks need the BIP-322 rule that lets the signer set the virtual transaction's lock fields, which is not implemented.

**Mempool, relay and Core-built blocks** (mempool\_template\_test.py, round twenty). The patched node now applies the rules at its mempool, against the rule state at the tip as if each transaction were in the next block, and treats spends of escrow outputs as standard. Its own miner builds compliant blocks: after selecting transactions, it runs the same rules over them, pays itself only the fees that are immediately available, and adds a fee escrow for each origin's fee and the PQF0 record. In the test every transaction entered only through one upgraded node's mempool, was relayed to a second upgraded node, and was mined only by that node's own miner (generatetodescriptor, which builds blocks through Core's template code). The unmodified node followed every block. Invalid transactions were refused at the mempool with the rule's reason: an escrow spend whose commitment was younger than k, an elliptic-curve spend with no commitment, and a resolution paying the thief. 13 of 13 checks: FACT (100), mempool\_template\_results.txt.

Two findings. First, a resolution must pay the full escrowed value, so on its own it pays no fee and the minimum relay fee refuses it. The rules allow extra inputs that are not elliptic-curve inputs, so a resolution can bring its own fee input, as the test does; package relay would be the cleaner answer. Second, today's unmodified v32.1 policy, measured with testmempoolaccept, accepts a 2.5 KB PACT claim, a spend commitment and an escrow-creating spend, and refuses a resolution (witness version reserved for upgrades). Claims would therefore relay through today's network, which is the first real input on q, though it says nothing about inclusion by miners. INFERENCE (95): the same policy also accepts an elliptic-curve spend without a commitment, so after activation non-upgraded miners would build blocks that upgraded nodes reject. Unlike SegWit or Taproot, this soft fork restricts transactions that are standard today, so it depends on a hash-power majority upgrading before activation.

**Review package** (REVIEW.md). For outside reviewers: the frozen source revision (research commit 252d5db on top of v32.1), the exact patch, build steps for the unmodified and the patched node, the research flags, the test commands with their raw outputs, and a map of the consensus-critical code paths by file and line. It is kept locally.

**Adversarial mempool and template tests** (mempool\_adversarial\_test.py, round twenty-one). A spend commitment pins the exact transaction, so fee bumping changes what is needed. A replacement that was committed along with the original (a fee ladder: several fee versions committed at once, which the commitment format already allows) replaces it by RBF; an uncommitted bump is refused at the mempool. The ladder is wallet practice, not a rule: the rules only require that some commitment between k and R₀ blocks old covers the exact transaction. The rules permit a ladder; they cannot guarantee that a wallet predicts a competitive one. That is a wallet and fee-market problem, not a consensus one, and no test here exercises a real fee market. Child-pays-for-parent works only through an output that is not an elliptic-curve spend. Other cases:

- Two competing claims, sent to different nodes at the same moment, reach both mempools and are mined; the winner is decided by anchor age, not arrival order.
- Several spends from one origin are mined in one block, each with its own fee escrow.
- Committed spends survive a restart in the mempool. Core does not re-announce non-wallet transactions after a restart, so the test passes them on explicitly.
- A transaction can become invalid under the rules while it waits: its commitment can age past R₀, or a reorg can remove its commitment. The template now drops it, and anything that then fails, instead of refusing to build a block.
- A resolution is relayed as a zero-fee TRUC package: the parent pays the escrow out in full and carries an ephemeral P2A anchor, and a child spends the anchor and pays the fee. This answers the fee problem of round twenty without a fee input in the resolution itself. The same package paying a newer PACT is refused. It relays between upgraded nodes only: offered to the unmodified node, the package is refused (witness version reserved for upgrades), and after the upgraded nodes have relayed it the unmodified node's mempool still does not hold it (round twenty-two). Resolutions therefore need upgraded relay or direct submission to miners, as the round-twenty measurement found.

13 of 13 checks (11 in round twenty-one, plus the two unmodified-node package checks of round twenty-two): FACT (100), mempool\_adversarial\_results.txt. Writing the template fix exposed a bug in its first version: the fee bookkeeping assumed the fee list has an entry for the coinbase, which it does not, so a dropped transaction's fee was taken from the wrong entry. Core's validity check of its own template refused the block, which is how it was caught; it is fixed. Not yet evicted: a transaction that becomes invalid stays in the mempool until it expires; only templates skip it.

**Fee-ladder edge cases (fee\_ladder\_test.py, round twenty-two).** The node keeps every commitment for an outpoint, and a spend is valid if any of them covers it at an age between k and R₀. A ladder whose top rung is too low is therefore not stuck: the owner commits a new version and replaces by RBF once that commitment is k blocks old, not R₀. The replacement is refused one block and k − 1 blocks after the commitment, and accepted at k. A spend whose commitment has aged past R₀ is refused, and the same transaction re-committed is accepted after k blocks and mined. The commitment transaction is an ordinary transaction and is fee-bumped by ordinary RBF; the bumped one's commitment counts. Two committed versions from one outpoint that pay different parties compete under ordinary replacement policy, so the mempool decides which is mined, and the window and claims decide who is paid. "Too low" is simulated by the miner deprioritising the low rung, not by a fee market. 10 of 10 checks: FACT (100), fee\_ladder\_results.txt.

**Snapshot hardening** (round twenty-one). A snapshot whose rule state is wrong but matches its committed hash loads, as it must, since only background validation can tell. When background validation reaches the snapshot's block and recomputes a different rule state, the node now treats it exactly as Core treats a snapshot whose coins hash fails: it stops, deletes the snapshot chainstate, and on restart resumes from its fully validated chain. In the test the node then caught up to the reference node with the same rule state after every block. 14 of 14 snapshot checks: FACT (100), snapshot\_results.txt.

**Activation and deployment.** Testing the rules does not make activation follow, and this soft fork differs from SegWit and Taproot in the way that matters most: after activation it invalidates transactions that are standard today. An elliptic-curve spend without a commitment is accepted by today's policy (round twenty), so a miner running old software would build blocks that upgraded nodes reject. INFERENCE (95) for each of the following.

- **Two stages.** The rules would be deployed dormant and locked in by miner signalling, as BIP 9 or BIP 8 deployments are, long before any trigger. After lock-in nothing changes until the on-chain canary fires; activation then follows automatically at T + d, with no further signalling. The trigger may come with little warning, so the lock-in has to come first.
- **Hash-power threshold.** With an upgraded majority, blocks that break the rules are orphaned and old nodes follow the upgraded chain, as with any soft fork. With an upgraded minority, the majority would extend a chain the upgraded nodes reject, and the network would split. Lock-in therefore needs a high signalling threshold, and readiness of miners, exchanges and wallets should be measured before it.
- **Non-upgraded wallets.** After activation, a wallet that cannot make commitments cannot spend its elliptic-curve coins at all; its transactions are invalid. That is a stronger cut-off than a fee or delay, and it is the main reason wallet readiness matters as much as miner readiness.
- **Abort.** Before lock-in, a deployment can simply time out. After lock-in the rules are dormant but armed, not harmless: nothing changes until the canary fires, and then they activate automatically, without further signalling and possibly with little warning. A serious flaw found during dormancy could be withdrawn only by moving every enforcing node and miner to software without the rules before the trigger; any node still enforcing them when it fires would split from the rest. That is possible, but it needs the coordination of a hard fork against a deadline nobody controls, so a locked-in deployment should be treated as nearly as committed as an active one. After activation there is no abort: tightening the rules further is a soft fork, but loosening them is a hard fork. Both points argue for independent review before lock-in, not after it.
- **What the trigger means.** Consensus can verify that the canary was spent; it cannot verify why. A spend by a quantum computer, by someone who obtained the key another way, or through a flaw in how the canary was made all look the same on chain. Treating the spend as proof of a cryptographic break is therefore a social decision, taken in advance at lock-in by wiring activation to the spend. That decision, and the canary's construction (how its key was generated, who could know it, how that is shown), are what the activation process has to justify; the tests in this paper say nothing about either.
- **What readiness evidence could look like.** Miner signalling shows miner support, not ecosystem readiness. Evidence that an exchange, custodian, hardware wallet, multisig coordinator or Lightning implementation can still spend its legacy outputs after activation could be a commitment-backed spend, a PACT and a backed payment made by its production signing stack on a signet that runs these rules, published for others to check. Which parties must show it, and how many, are policy choices left open here.
- **Four kinds of compatibility.** Consensus compatibility: old nodes accept blocks that upgraded nodes constrain further, shown on regtest. Relay compatibility: only partly; claims and commitments relay under today's policy, resolutions only between upgraded nodes. Miner compatibility: upgraded miners must build compliant blocks, shown for Core's own miner, while old miners would build blocks that upgraded nodes reject. Deployment compatibility: wallets, exchanges and custodians must understand escrow outputs, commitments and delays, and nothing here tests that. Passing the first says nothing about the other three.
- **The trigger is a governance convention.** Deploying the rules is the agreement to treat the canary spend as the trigger; consensus never decides that a quantum computer caused it. After the trigger, a disputed spend has no consensus remedy: nodes either enforce the rules or move off them, which is a hard fork. Who proposes the canary, how its construction is verified, and how objections are heard before lock-in form a coordination process that this paper does not choose.

The mechanism, the signalling threshold and window, the readiness criteria for miners, exchanges, wallets and custodians, and the timetable are not chosen here. They are policy choices, and nothing in the tests decides them.

## Adversarial analysis

The attacker below can derive any elliptic-curve key whose public key they know, and may also mine. Each row is a test in the model's suite (\`test\_attacks.py\`); the last four rows assert limitations the design accepts, so the suite documents them rather than hiding them.

| Attack | Result in the model | Test |
| --- | --- | --- |
| Spend an exposed coin and move it on early | Stopped by escrow (R1, R4) | `test_escrow_cannot_be_spent_or_resolved_early` |
| Classical attacker spends an exposed key | Cannot sign | `test_classical_attacker_cannot_sign_exposed_key` |
| Thief races a hidden-key owner's broadcast | Stopped; thief's input is already spent | `test_hidden_key_race_owner_wins_without_censorship` |
| Thief races with miners censoring the owner for k blocks | Owner recovers with a commitment claim | `test_hidden_key_censored_owner_recovers_with_commit_claim` |
| Thief pre-commits before the key is public | Stopped by the SDP check | `test_hidden_key_precommit_without_pubkey_cannot_be_used_after_exposure` |
| Squatting with a commitment every block | No effect | `test_r2_squatting_every_block_has_no_effect` |
| Squatter uses commitment claims | Cannot sign | `test_non_quantum_squatter_cannot_use_commit_claims` |
| Mutate a committed transaction | Rejected (R0); also on real serialisation | `test_r2_commitment_binds_the_whole_transaction`, `worked_txs.py` |
| Relabel a victim's value, or label a non-input | Rejected (R2, R3) | `test_r1_relabel_...`, `test_r1_label_not_an_input_rejected` |
| Fees split across many inputs | Reclaimed with the group | `test_r2_fee_split_across_many_inputs_is_reclaimed` |
| Newer PACT challenges first | Older PACT still wins | `test_r2_newer_pact_challenging_first_loses_to_older_pact_later` |
| Copy a revealed PACT | Valid but pays the owner | `test_r3_copied_pact_after_disclosure_is_useless` |
| Copier races the reveal in the mempool | Cannot capture the binding | `test_r4_mempool_copier_cannot_capture_the_binding` |
| Copier registers first for coins the owner's claim does not cover | Still pays the owner | `test_r4_copier_reregistering_for_uncovered_coins_still_pays_owner` |
| Payer reverses a PACT-backed payment | Stopped; miner keeps fee | `test_r3_pact_backed_payment_cannot_be_reversed_and_miner_keeps_fee` |
| Force disclosure with one theft, then steal the rest | Claim covers coins that already existed | `test_r3_pact_burning_one_disclosure_protects_later_thefts` |
| Steal coins received after the owner's claim | Owner registers again and recovers | `test_r4_reregistration_protects_coins_stolen_after_disclosure` |
| Old claim captures a new payment from the same script | Not captured; merchant paid | `test_r4_script_reuse_new_coins_are_not_captured_by_old_claim` |
| 200 separate thefts from one script | Two owner transactions recover all | `test_r3_mass_theft_one_claim_protects_all_groups` |
| Claim after the sunset | Rejected; state pruned, late resolution unchanged | `test_r4_sunset_...`, `test_r4_state_is_pruned_...` |
| Reorg removes the PACT anchor block | Claim invalid on replay | `test_reorg_state_is_a_function_of_the_active_chain` |
| Reorg removes the trigger | Rules inactive again | `test_reorg_moving_the_trigger_changes_which_rules_apply` |
| **Accepted limitations** |  |  |
| Payer reverses an unbacked payment | Payer wins | `..._reversed_by_payer_LIMITATION` |
| Former controller of a key | Former controller wins | `..._former_controller_..._LIMITATION` |
| Quantum thief committed before an exposed-key owner without a PACT | Thief wins | `..._precommit_beats_unbacked_exposed_owner_LIMITATION` |
| Censored hidden-key owner who never claims | Thief wins | `..._owner_who_does_nothing_loses_LIMITATION` |
| Someone re-registers the owner's PACT; owner then spends an existing coin unbacked | Payment returns to the owner, merchant unpaid | `..._reregistration_by_others_..._LIMITATION` |

Round five added two further groups of tests. `test_r5_effective_deadline_*` checks both sides of the claim deadline. `test_r5_resolution_priority_table` covers six cases of R4: a group with no anchor; a group anchor older than every claim; a group anchor equal to a claim's; a group anchor between two claims; two claims with equal anchors; and a claim disclosed later but anchored earlier. All give the outcome R4 states.

Round six added a worked block in real serialisation (worked\_block.py). It holds four transactions: a quantum thief splitting a P2PK coin into two escrows; the owner of the same key paying a merchant from a second coin; a P2WPKH input mixed with a post-quantum stand-in input that pays an ordinary output at once; and a Taproot key-path spend into two escrows. Escrow maps are 5 + 36n bytes (77 bytes for two outputs); the coinbase carries three fee escrows (1,000, 500 and 200 sats) in canonical order and one PQF0 record. A byte-level validator accepts the block. Twenty-one malformed variants are then built as a key holder would build them, re-committed and re-signed so that signatures and R0 pass, and each is rejected by the rule it targets:

| Variant | Rejected by |
| --- | --- |
| Map entry duplicated, entries reordered | R2: entries must be strictly increasing |
| Map entry omitted, or naming a non-escrow output | R2: map must cover exactly the escrow outputs |
| No map, two maps, length byte wrong | R2: exactly one well-formed map |
| Escrow relabelled to another origin; settle hash in map differs | R2: program does not match origin |
| Map points at the post-quantum input | R2: must point at an elliptic-curve input |
| Elliptic-curve value moved to an ordinary output | R1 |
| Escrow above the origin's input | R3 |
| Commitment missing, too fresh (age < k), too old (age ≥ R₀) | R0 |
| Fee escrow wrong value, swapped, omitted, or added for nothing; PQF0 missing | R3, coinbase |
| Miner takes a legacy-input fee directly | Coinbase reward limit |

Breaking each validator check in turn (12 mutations) makes at least one test fail. One caveat: the escrow-above-input variant is also invalid under today's rules, because outputs exceed inputs, so it shows the R3 check fires but not that R3 is needed.

**Round seven found two attacks in the rules, both confirmed in the model and both now closed.** (1) PACT reuse: a thief attached the owner's already-disclosed PACT to his own spend, the group took her anchor, and her equal-anchor claim could not beat it; he kept the coin. Closed by the post-quantum authorization in R6. A race variant, in which the thief copies the PACT out of the owner's delayed payment and his spend confirms first, also fails: her later confirmation moves the binding back to her earlier commitment. (2) Bundling: judged by the newest coin, a thief escaped a registered claim by spending the owner's old coin together with a satoshi he had just sent to her script. Closed by judging coverage by the oldest coin. Each attack test fails on the previous model and passes on the current one, and four new mutants (22 in all) are each caught. The owner's own backed payments still cannot be reversed by her or by a claim from the same or a later PACT; only an eligible registration of an older PACT can override them.

**Round eight.** Three findings were accepted and fixed. First, listing input types and failing “anything else” under R0 would have frozen unlisted scripts; it is replaced by the general revealed-data rule, which excludes nothing. Second, R6 is now a byte-level rule with a worked two-origin payment. Third, commitment claims and PACT-backed groups were described inconsistently between the two documents. Since the R6 authorization, a thief can anchor his group only if he holds his own PACT for the script and the key it is bound to, which means he had control before the trigger. Against anyone else, an owner whose spend was censored wins with her earlier commitment; against such a former controller, only an older PACT does. One finding was not accepted as stated: that covering a whole group when any of its coins predates the claim “captures later receipts”. The behaviour is confirmed, but re-registration gives the same result under any coverage rule, and the alternative hands those receipts to the thief (see “Which coins a claim covers”).

**Rounds nine and ten.** Round nine asked for repeated post-quantum authorization under one bound key, adaptive censorship of the reveal, the coverage trade-off stated as policy, and the two documents synchronised; all are in this revision. Round ten found that off-chain knowledge of hidden data defeats the spend-commitment protection. It is accepted as a limitation of hidden-key protection, which depends on a PACT against anyone who holds that data. Checking it also exposed the unbounded commitment index in the model, now fixed and tested. Still open from both rounds: classifying inputs by actual script execution, which is stated, not implemented; a real post-quantum scheme with safe wallet state; and testing the soft fork against an unmodified node.

**Round eleven, and a correction to the mutation results.** Round eleven found destination substitution with stolen PACT material. It is confirmed in the model, recorded as a limitation of v1 PACTs, and closed by the proposed v2 recovery-key PACT, which also allows one-step claims (see Challenges).

While adding mutants for v2, one was reported caught by a test it could not affect. The cause was the mutation harness: since round nine it had copied the test suite into a temporary directory without the coverage example, so that test failed under every mutant and every mutant looked caught. The mutation counts reported in rounds nine and ten (22 and 24, “all caught”) were therefore not verified. The harness now copies every file and first checks that the unmutated suite passes, and all results were rerun.

One mutant was genuinely missed: the commitment-age filter, at the exact boundary where a commitment R₀ blocks old survives end-of-block pruning. A boundary test now catches it. The corrected result is 27 of 28 caught. The remaining one disables a winner-time recovery-key check that the backing rule already makes unreachable; it is kept as defence in depth and recorded as untestable.

**Round twelve: one protocol.** The reviewer found that the v2 fix sat beside v1 rules rather than replacing them, and that a one-time recovery key conflicted with re-registration. The first was a real inconsistency, and this revision makes v2 normative throughout (definitions, R6, the claim procedure and the byte format), with v1 kept as history. The second came from a rule in the model, not from re-registration: the model required the recovery key to sign every PACT-backed spend, which would exhaust a one-time key at once. The fix is that the recovery key signs one fixed statement, which claims and re-registrations resend, and each backed spend is signed by the bound destination's own many-time key. The rule mutation harness, rerun with its baseline check, catches all 28 mutants; the earlier unreachable branch was removed with this change.

**Round thirteen.** The review found v1 leftovers in the normative rules: R4's tie-break referred to challenge commitments that v2 no longer creates, and the definitions and state section still listed them. Equal-anchor ties now go to the lowest PACT commitment, decided before anyone claims, rather than to claim timing, which a censor could influence. A test shows the same winner whether Alice or Carol claims first or both claim in one block; it fails under the old rule, and a new mutant covers it. The definition of an elliptic-curve input now requires an authorizing post-quantum check: over the spending transaction, under a key fixed by the script, and with a result that matters. That closes the reviewer's bypass, in which a replayable signature over a fixed message passes while the elliptic-curve signature alone authorizes the spend; it remains stated, not implemented. New v2 edge-case tests cover the deadline on both sides, the same PACT claimed twice in one block, a claim and a backed spend disclosed in one block, and a reorg that removes a claim just before the window closes, where the winner comes from the active chain. The v2 PACT format now has a full derivation and published test vectors.

**Round fourteen.** The reviewer asked for classification by real script execution, including scripts where a post-quantum check succeeds while the elliptic-curve signature still suffices. It is now implemented in Bitcoin Core's interpreter with a stand-in opcode, and all 17 adversarial cases classify as the definition says (see “Input classification in Core”). The review's wording fixes are also in: the v1 junk-commitment paragraph is marked historical, the cryptographic review that the seed-derived construction still needs is listed, a stateful scheme is not suitable for PACT-backed payments until its recovery behaviour has been demonstrated, and wallets must not make unbacked payments from a script whose PACT has been disclosed.

**Round fifteen.** The reviewer accepted the classification result and named enforcement inside Core as the decisive milestone. Its first stage is done (see “Enforcement in Core, stage 1”): a patched node enforces R0–R3 and the escrow age rule beside an unmodified one, and the two converge. The review's other points are in. The definition now states the restricted key rule the code implements. The renewal limitation for anyone with off-chain knowledge is among the headline limits. Commitment claims have a worked example with heights. The censorship section states the one-step formula, its sensitivity to q and the window each target requires, without choosing a target. The worked block's P2PK revealed data was corrected to the general rule.

**Round sixteen.** The reviewer named R4 inside Core as the decisive milestone. They asked for a two-node test of resolutions to the wrong destination, ones that ignore an older PACT or honour an ineligible one, a second resolution of the same output, and a reorg that changes the winner. All are in “Enforcement in Core, stage 3”, which passes 81 of 81 checks, and the revealed-data rule now agrees between Core and Python on all twelve forms. Designing the byte format found a gap that the model hid: a published commitment claim could be copied to another destination. It is closed by paying the committed transaction's own settlement destination. The strawman now separates a PACT proof's scope from a registered claim's coverage.

**Round seventeen.** The reviewer found that stage 3 could not run on a pruned node, because it re-read blocks and undo data that pruning deletes. A test confirmed it: a pruned node rejected a correct resolution. The rules now run on node state built as blocks connect, and the same test passes, including after a restart and with the PACT's anchor block pruned. R6 now runs in Core, commitment claims over Taproot inputs carry the spent outputs they need, and a coverage matrix shows what Core does and does not yet cover. The censorship section now separates the model's probability from real-world recovery and gives the operational answer for offline owners: register before any theft.

**Round eighteen.** The reviewer found that the new state was not crash-consistent with the coins database and could not follow a reorg deeper than 400 blocks, and that Core required a claim before a first backed payment although the rules did not. All three are fixed and tested: the state is now kept per block and flushed before a block counts as connected, crash injection and random kills always recover to the same rule state as an uncrashed node, two patched nodes agree through a 450-block reorg and back across activation and the sunset, and a first backed payment can disclose its PACT itself. Snapshot bootstrap, control proofs for every script form and Core-built templates are next.

**Round nineteen.** The reviewer withdrew the state-integrity blockers and asked for snapshot bootstrap, control proofs for every script form, Core-built blocks and relay. The first two are done: a snapshot carries an authenticated rule state that a fresh node verifies and background validation confirms, and BIP-322 control proofs let PACT claims cover all twelve forms. Mempool and relay policy, Core-built templates and state at realistic scale are next.

**Round twenty.** The reviewer withdrew the snapshot and script-coverage blockers in their earlier form and asked for Core-built blocks, mempool and relay, state scaling, snapshot hardening, timelocked proofs and an independent review package. Core-built blocks, mempool policy, relay between upgraded nodes and the review package are done; the relay measurement found that claims relay on today's network and resolutions do not, and that the soft fork restricts transactions that are standard today. Snapshot hardening, timelocked BIP-322 proofs, and state as per-block changes with benchmarks were next at the time (later status: snapshot hardening done in round twenty-one, per-block changes and benchmarks in round twenty-two, timelocked proofs still open). The claim that control proofs cover “every script form” has been narrowed to the twelve tested forms throughout.

**Round twenty-one.** The reviewer found the coverage matrix and four passages contradicting the round-twenty results; they are corrected. The reviewer asked for adversarial mempool tests, snapshot hardening and an activation section. All three are done: a fee ladder makes RBF possible for committed spends, resolutions relay as zero-fee TRUC packages, templates drop transactions the rules have invalidated, a wrong but consistent snapshot is refused through Core's own invalid-snapshot path, and the activation section sets out why lock-in must precede any trigger and why there is no abort after activation. State as per-block changes with benchmarks, a stateless post-quantum destination key, and timelocked control proofs are next.

**Round twenty-two.** The reviewer found the strawman's snapshot count stale, three of its open questions already answered, and stale passages in this paper (the model's abstractions, the fee table's missing unit). Checking them turned up three more (two falsifiers and the next steps) and two coverage-matrix cells. All are corrected. The reviewer asked for activation, fee economics and state measurements ahead of more functional tests. The activation section now says that locked-in rules are armed, not harmless, and that the trigger's meaning is a social decision. The fee delay is priced under assumed discount rates. The rule state is stored as per-block changes and benchmarked at realistic sizes, which moved the bottleneck from disk to memory. Smaller additions: fee-ladder edge cases (10 checks), the TRUC package measured as refused by an unmodified node, and a deep-reorg test that compares the two storage layouts at every block (11 checks).

**Round twenty-three.** The reviewer found stale references in both documents (the count of review rounds, the strawman's status line and an unnamed item), and one more was found while checking them (the strawman said worst-case state was not measured). All are corrected. The reviewer asked for the state engine first. The rule state is now updated in place with undo records, and the full commitment worst case runs on a 7 GB machine (see "Updated in place"). Also added: the fee ladder's limit, stated as a wallet and fee-market problem; what readiness evidence could look like; evidence versus ownership as a central design choice that needs a custody framework; and a model of which transaction a miner includes. One point was partly disputed: a custodian's insolvency is not created by this protocol, since a custodian controls the keys today; the new risk is an earlier key holder's older PACT. Not done: an index on disk, which escrow groups at mainnet volume need.

**Round twenty-four.** The reviewer accepted the in-place state engine and named the escrow-group index on disk as the main scaling blocker, with key rotation and Lightning as the main design questions. The superseded round-twenty-two conclusion is now marked historical. New sections set out key rotation and succession, including why a later proof cannot safely supersede an earlier one, and candidate approaches for contracts with deadlines, now treated as a deployment blocker. The miner-choice model is labelled first-order, with two strategies answered by the rules. Independent cryptographic review and two wallet implementations are stated as gates. Two points were disputed: one former signer of a threshold script cannot make a PACT alone, and moving coins to a new script leaves older PACTs covering nothing, so the reviewer's treasury example applies only to coins left on the same script. Not done in this round: the index on disk.

**Round twenty-five.** The reviewer named the escrow-group index and Lightning as the two principal technical deliverables, and asked for clearer treatment of succession, trigger governance, commitment economics and compatibility. Done in this round, without the index: what the index must preserve, including why deleting PACT state at the sunset cannot change a resolution; the six kinds of change of control and which the rules handle; candidate 1 for contracts tested in Core for HTLC-style success and timeout paths (6 checks); the four kinds of compatibility; the trigger as a governance convention; the cost of keeping commitments alive, which shows the recurring fee is no defence for a few high-value coins; a block-composition model; and a worked example of a merchant losing an unbacked payment. An estimate given while discussing this review, about 0.004 BTC a year for one coin at R₀ = 144 and 10 sat/vB, was low by half; the computed figure is 0.008. Not done in this round: the index on disk, a whole Lightning channel, and the coordination process for the trigger, which is a policy choice.

**Round twenty-six.** The reviewer named the escrow-group index as the principal engineering deliverable, to be measured through validated transactions with claims, resolution, reorgs, restart, snapshots and pruning. The rule state is now a database on disk (see "On disk"), and a 1-million-group run through validated transactions passed every lifecycle check listed; the three defects it exposed are fixed. A 10-million-group run was then under way (results in "10 million groups, measured"). Not done: a snapshot that streams, the 19.5 million commitment worst case on the database, a whole Lightning channel and a trigger coordination process.

**Round twenty-seven.** Several review passes on the round-twenty-six documents corrected the payment-status wording (who receives an escrow, which PACT registrations are eligible, and that a backed payment is protected, not final) and asked for the database's crash windows to be closed before more scale work. Every durable step of recovery and of both directory swaps is now interrupted in a test (crash\_matrix\_test.py, 14 of 14); snapshot creation, loading and the background check stream; and restart timing is repeated five times. The work found four defects, all fixed. One was found by the new test: the swap that installs a loaded snapshot's rule state ran before Core had flushed the snapshot, so a crash in it left Core asking for a reindex; it now runs after Core's flush. Three were found by reading the recovery paths while writing the test, FACT (100) from the code: a loaded snapshot's rule state replaced the node's before Core decided to keep the snapshot, so a snapshot Core refused afterwards would have left the node with the wrong state (it now waits in its own directory until Core commits); a block whose parent state could not be prepared was marked invalid, permanently, for what is a local storage problem (it is now a local error); and a change record could be applied to a state other than the one it was made from (each record now carries the rolling hash before and after its block, and a mismatch is refused). Not done: the 10-million-group run on this code (the run reported in "10 million groups, measured" uses round-twenty-six code), the commitment worst case on the database, a crash during a forward replay step, snapshot loading measured at scale, a whole Lightning channel and a trigger coordination process.

**Censorship.** Keeping a claim's commitment or reveal out of the chain does not require orphaning blocks if every miner leaves it out of their own blocks. A coalition with a fraction f of hash power that does so, while mining normally on the best chain, keeps a transaction out of n consecutive blocks with probability fⁿ, because the first non-colluding miner to find a block includes it.

| Coalition share f | 6 blocks | 144 blocks (a day) | 1,008 blocks (a week) |
| --- | --- | --- | --- |
| 0.5 | 1.6% | 4 × 10⁻⁴⁴ | negligible |
| 0.9 | 53% | 2.6 × 10⁻⁷ | 7.5 × 10⁻⁴⁷ |
| 0.99 | 94% | 23% | 4.0 × 10⁻⁵ |

So censorship over a long period needs either nearly all hash power acting voluntarily, or a majority willing to orphan blocks that contain the claim. Under this single-stage model, a claim broadcast early in the window is censored only with very small probability by any coalition short of that; the two-stage figures below are less favourable. A claim broadcast in the last few blocks before the deadline is exposed to modest coalitions, which is another reason for wallets to claim early. Commitment claims mean that delaying an owner's spend for k blocks no longer hands a thief the coins. Bribery of a mining majority is not modelled. The design inherits Bitcoin's honest-majority assumption: a majority willing to orphan blocks that contain a claim can censor it for as long as it persists, just as it could censor a Lightning penalty transaction or any other deadline-bound spend today.

**The single-stage figures above are a best case. A claim has two stages.** Its commitment must confirm, then its reveal must confirm at least k blocks later, both before the deadline. A censor wins if either stage misses. censorship.py computes this exactly by dynamic programming (checked against a Monte Carlo run to within 0.001), with k = 6, coalition share f, and q, the chance that an honest block actually includes a pending claim. q below 1 stands for relay delay, template policy, fee competition, or a reveal filtered selectively after its commitment got through.

| Blocks left (D) | f | Single stage, q = 1 (fᴰ) | Two stages, q = 1 | Two stages, q = 0.5 |
| --- | --- | --- | --- | --- |
| 18 | 0.5 | 4 × 10⁻⁶ | 0.2% | 13% |
| 36 | 0.9 | 2.3% | 17% | 54% |
| 144 (a day) | 0.9 | 3 × 10⁻⁷ | 7 × 10⁻⁶ | 0.7% |
| 144 (a day) | 0.99 | 24% | 60% | 85% |
| 1,008 (a week) | 0.99 | 4 × 10⁻⁵ | 5 × 10⁻⁴ | 4% |

FACT (100) for the model: two stages make late claims much easier to censor than the single-stage figure suggested. These are conditional probabilities under the model's assumptions, not security guarantees, and no threshold for “acceptable” is defined here. The assumptions: blocks arrive independently; a coalition with hash share f never includes the claim; each honest block includes a pending stage with a fixed probability q; and both stages compete only with the deadline, not with each other. Coalition hash share and transaction inclusion are separate quantities: f is who mines, q is whether an honest miner's template carries the claim.

**Adaptive censorship of the reveal.** A censor can let the commitment through and then filter the reveal, once it has shown what is coming. The model gives each stage its own inclusion probability; here the commitment is included normally (q = 1) and the reveal at rate q₂ (exact dynamic programming, checked by Monte Carlo to within 0.0003).

| Blocks left | f | q₂ = 1 | q₂ = 0.5 | q₂ = 0.25 | q₂ = 0.1 | q₂ = 0.02 |
| --- | --- | --- | --- | --- | --- | --- |
| 144 (a day) | 0.5 | < 10⁻¹⁵ | 10⁻¹⁶ | 10⁻⁸ | 0.09% | 25% |
| 144 (a day) | 0.9 | 7 × 10⁻⁶ | 0.16% | 4% | 28% | 77% |
| 1,008 (a week) | 0.9 | < 10⁻¹⁵ | < 10⁻¹⁵ | 10⁻¹¹ | 0.005% | 14% |

Selective filtering of the reveal by honest miners themselves, through policy or fee competition, has the same effect as a lower q₂. Submitting both stages directly to several mining pools can raise q and q₂; it is a mitigation, not a consensus guarantee. Earlier claims, and a longer W, are the levers the protocol controls.

Two different failures produce the same outcome and should not be confused. A hostile coalition refuses to include claims (f). A relay or fee environment in which honest miners also fail to include the reveal is not malicious, but it lowers q or q₂ just the same. A longer window makes censorship harder under these assumptions; it does not make a claim safe.

## Costs

Timestamp checks and transaction sizes have been measured, and fees modelled; the rest are still estimates.

**New node state**

- **Spend commitments (R0).** Indexed by outpoint and dropped after R₀ blocks or when the outpoint is spent. State is bounded by the commitments of the last R₀ blocks.
- **Challenge commitments.** None under v2, where a claim registers directly; the historical v1 claim indexed them per script until they expired after R blocks.
- **PACT state:** standing claims per script, one bound destination and one disclosure height per disclosed PACT. All of it is deleted at T + E + W (R7). Without the sunset this state could never safely be deleted, because a claim might still matter to a later group.
- **Fixed winners.** One small record per group, from window close until resolution.
- **Coinbase fee escrows.** One output per (transaction, origin) pair with a positive fee.
- **No new per-output state for W**, because confirmation heights are already stored.

**Worst-case commitment state, by arithmetic** (INFERENCE (95); not yet measured in an implementation). A spend-commitment entry is 100 bytes on chain (36-byte outpoint, two 32-byte hashes) and about 104 bytes in the index once its height is added. Carried outside the witness it costs 400 weight units, so a full 4,000,000-unit block holds at most about 10,000 entries. A reviewer's test case of 100,000 commitments per block therefore cannot occur. If entries were carried in witness data at one weight unit per byte, the ceiling would be about 40,000 per block.

| Carrier | Entries per block, at most | New index state per block | Retained for R₀ = 144 | For R₀ = 2,016 |
| --- | --- | --- | --- | --- |
| Outside the witness | \~10,000 | \~1.0 MB | \~150 MB | \~2.1 GB |
| In the witness | \~40,000 | \~4.2 MB | \~600 MB | \~8.4 GB |

This bound only holds if every block is filled with commitments; ordinary use is far below it. Under v2 there are no challenge commitments to bound.

**Measured in Core (bench\_state.py, round twenty-two).** One patched node mined blocks that each carried 9,690 commitments (38 records of 255 entries, close to the block weight limit), the worst case above. After R₀ = 144 blocks the state held 1,395,360 commitments, and each block added and expired about 9,690. The rules were switched on but not active, which records and expires commitments as after activation; PACT registrations and escrow groups were not loaded. A control run mined the same blocks with the rules off. FACT (100) for every figure, bench\_\*.json, on a 2-core machine with 7 GB of memory:

|  | Rules off | Full copy every block (round 21) | Changes per block, full copy every 144 (round 22) |
| --- | --- | --- | --- |
| Rule state on disk | 0 | 16.5 GB | 0.24 GB |
| Written per block | — | 147 MB in 0.62 s | 1.4 MB in 0.15 s |
| Parent state copied and expired, per block | — | 0.21 s | 0.21 s |
| Commitments recorded, per block | — | 0.02 s | 0.02 s |
| Mining one block (generateblock, median) | 0.03 s | 2.6 s | 2.1 s |
| Peak memory | 0.16 GB | 4.7 GB | 4.1 GB |
| 50-block reorg, reconnecting | 0.1 s | 58 s | 33 s |
| First block after a restart, loading the state | — | 0.9 s | 2.6 s |

Storing changes solves disk growth: about 70 times less disk, and about 100 times less written per block. It costs a slower restart, because the state is rebuilt from the last full copy plus up to 143 sets of changes. The benchmark also shows what it does not solve. Every block still copies the whole state in memory, once for the miner's template check and once to connect it. The node's own timings account for about 0.6 s of the 2.1 s per mined block; the rest was not broken down. Memory peaks at about 4 GB for 1.4 million commitments; after a restart, holding one copy, the node uses 0.56 GB.

*Historical (round twenty-two):* at R₀ = 2,016, with about a tenth of the fill (1,020 commitments per block, 2.05 million in state), blocks took about 3 s each near the end, and a 50-block reorg exhausted the machine's memory: the kernel stopped the node at 6.25 GB resident (FACT (100), kernel log; that run's per-block log was lost). The conclusion drawn then, that the state had to be updated in place with undo records instead of copied per block, was carried out in round twenty-three (next paragraph). An index on disk, the other half of that conclusion, is still open.

**Updated in place (round twenty-three).** Blocks are now validated against a view: the parent state plus only the entries the block changes. Connecting a block applies those changes in place and records each entry's old value with the block's changes on disk; disconnecting undoes them in place from that record. Commitment expiry and window closes use height indices, so a block touches only what it adds, expires or closes, and the full copies every 144 blocks are streamed to and from disk. Same blocks and machine as above; FACT (100), bench\_inplace144.json, bench\_inplace2016.json and bench\_groups1m.json:

|  | R₀ = 144, round 22 | R₀ = 144, round 23 | R₀ = 2,016, round 23 | R₀ = 144 plus 1 million groups and registrations, round 23 |
| --- | --- | --- | --- | --- |
| Commitments in state | 1.4 million | 1.4 million | 19.5 million | 1.4 million |
| Mining one block (median) | 2.1 s | 0.19 s | 0.35 s | 0.40 s |
| Memory, resident | 4.1 GB peak | 0.71 GB | 5.1 GB | 2.1 GB |
| 50-block reorg: disconnect / reconnect | 0.3 s / 33 s | 1.3 s / 4.6 s | 2.6 s / 8.8 s | 2.3 s / 8.9 s |
| First block after a restart, loading the state | 2.6 s | 2.6 s | 13 s | 6.4 s |
| Written per block | 1.4 MB | 2.1 MB | 2.1 MB | 3.7 MB |

The worst case the arithmetic above describes, full blocks for R₀ = 2,016 with 19.5 million commitments, now runs on this 7 GB machine, including a 50-block reorg and a restart. A first attempt was killed for memory at block 1,728, exactly when a full copy was written, because the copy was serialized in memory first; streaming it fixed that. Each block writes more than in round twenty-two, because the old values are kept for undo. The 1 million escrow groups (one coin each, all closing their windows during the run, about 5,000 a block) and 1 million PACT registrations add about 1.4 GB. They are synthetic, inserted by a benchmark-only flag, so this measures holding and closing them, not creating them through validated transactions.

*Historical (round twenty-three):* at about 1.4 GB per million groups with a registration each, escrow groups at mainnet volume would have needed tens of GB of memory, so an index on disk was required. It was built in round twenty-six (next paragraphs), and full copies of the state are no longer written.

**On disk (round twenty-six).** The rule state is now a LevelDB database: commitments, registrations, bindings, PACTs and escrow groups under separate key prefixes, beside two indices, commitments by the height they were recorded at and groups by the height their window closes. A block is validated against a view of the database plus the entries it changes. Its old and new values are written to a change record and flushed, then one atomic, synced database write applies them and moves the stored tip. Disconnecting undoes the block in place from its record. After a crash or a reorg, the node moves the database to the block it needs by undoing and replaying records, including blocks Core itself lost in the crash. A background chainstate validating up to a snapshot gets its own database, and if it finds the snapshot's rule state wrong, its database becomes the node's. The requirements listed above are met in the code; the sunset property is unchanged, because winners are still stored in the group before PACT state is deleted.

**Three kinds of state benchmark, not to be confused.** (1) Commitments: full blocks of spend commitments at R₀ = 144 and 2,016, measured in rounds twenty-two and twenty-three with the state in memory, up to 19.5 million live commitments in 5.1 GB. Not re-run on the database. (2) Escrow groups on the database: 1 million groups through validated transactions, round twenty-six, below; 10 million on the round-twenty-six code, below. (3) Both together at their worst case: not run. A result from one kind says nothing about the others.

**1 million groups through validated transactions (bench\_groups.py, round twenty-six).** Every group was created by a signed transaction mined by the patched node: about 1.6 million P2WPKH coins over 400,000 origins, each spend committed k blocks ahead, one to three coins of one origin per group, 9% of transactions mixing two origins, and the node's miner adding the fee escrows. 21,964 PACT claims were registered, a tenth of the claimed origins with two competing PACTs. The window was set so that every group stayed open until creation ended; then the windows closed and a sample was resolved. Measured on a 2-core machine with 7 GB of memory, FACT (100), bench\_groups\_g1m.json:

| Measure | Result |
| --- | --- |
| Groups created | 1,000,000 in 595 blocks, 9.5 min |
| Resident memory at the peak, all groups open | 0.9 GB |
| On disk at the peak: database / change records / blocks | 518 MB / 692 MB / 696 MB |
| Bytes the node process sent to storage by the peak (write\_bytes in /proc/\<pid>/io: Core and rule state together, including database compaction; not device writes) | 2.97 GB |
| Per creation block, median: rule checks / database write | 159 ms / 10 ms |
| 6-block reorg: disconnect / reconnect | 1.4 s / 1.1 s |
| 50-block reorg: disconnect / reconnect | 4.0 s / 15.7 s |
| SIGKILL mid-run (Core lost 3 blocks) | state at the last block Core kept equal to the hash recorded there before the crash |
| Restart, five trials of each kind (round twenty-seven): RPC ready / first block mined, median (range) | warm 0.19 s (0.14–0.35) / 0.072 s (0.055–0.53); after dropping the page cache 0.21 s (0.19–0.36) / 0.086 s (0.064–0.092). The rule-state work in each first block took 12 to 25 ms; the one slow first block, 0.53 s on the first restart after the reorgs, was outside it. Inside a virtual machine the host may still have cached the data (bench\_groups\_g1m\_r27.json) |
| Resolutions accepted | 48,707, of which 1,225 to PACT winners; a payment to the wrong party refused |
| After the sunset | 36,515 resolved, 602 to PACT winners fixed before PACT state was deleted |
| After pruning the creating blocks up to height 362 | 17,134 more resolved, including PACT winners |

The runs found three defects, all fixed: a store ahead of a block Core lost in a crash could not move; generateblock did not add the fee escrows its transactions need; and re-admitting a disconnected block's transactions recomputed the next block's start for every transaction (a 6-block disconnect took 32 s, now 1.4 s).

**Two hashes, two purposes.** The per-block state hash used to compare nodes in tests (pqstatehash) is a rolling sum of SHA256 over entries, a test oracle, not a commitment. The hash that authenticates a snapshot's rule state is SHA256 over the streamed state (format PQS2: the block hash, then every entry in database key order), returned by dumptxoutset as pq\_rule\_hash and checked when the snapshot is loaded and again when background validation reaches the snapshot block. FACT (100), from the code.

**Crash tests on the database.** crash\_recovery\_test.py (10 checks) and crash\_matrix\_test.py (14 checks, round twenty-seven) inject crashes before the change record, between the record and the database write, after both, during a disconnect, during the undo that recovery runs and again during the resumed undo, after a snapshot's rule state is loaded but before Core commits the snapshot, and at every step of both directory swaps; random kills are added, and bench\_groups adds one kill at 1 million groups. After each crash the node recovers by itself and its rule state equals that of a reference node that never crashed, after every block. A crash during a forward replay step is not injected, because the recovery paths tested undo. FACT (100), from the code and the results files.

**10 million groups, measured.** The same benchmark ran at 1 million and 10 million groups on one machine (4 cores, 15.6 GB, the node capped at 8 GB of memory), on the round-twenty-six code (commit c127e23), without a snapshot at 10 million. FACT (100), bench\_groups\_g1m\_bs1.json and bench\_groups\_g10m\_bs1.json:

| Measure | 1 million | 10 million |
| --- | --- | --- |
| Groups created: blocks / time | 595 / 17 min | 5,889 / 2 h 59 min |
| Resident memory at the peak, all groups open | 0.9 GB | 3.4 GB |
| Highest resident memory over the run | 2.3 GB (snapshot built in memory) | 5.1 GB (while windows closed) |
| On disk at the peak: database / change records / blocks | 0.5 / 0.7 / 0.7 GB | 4.6 / 7.2 / 6.2 GB |
| Bytes written by the node process by the peak | 3.1 GB | 61.6 GB |
| Per creation block, median: rule checks / database write | 288 ms / 23 ms | 285 ms / 24 ms |
| Per closing block, median: start of block / applying changes | 81 ms / 68 ms | 640 ms / 625 ms |
| 6-block reorg: disconnect / reconnect | 2.2 s / 1.8 s | 2.2 s / 1.8 s |
| 50-block reorg: disconnect / reconnect | 7.0 s / 27.4 s | 7.4 s / 28.2 s |
| SIGKILL mid-run (Core lost 3 blocks) | state at the last kept block equal | state at the last kept block equal |
| Resolutions after pruning the creating blocks | 17,134 | 154,112 |
| To PACT winners; payment to the wrong party | 1,225; refused | 770; refused |
| After the sunset | 36,515 (602 to PACT winners) | 30,000 (159 to PACT winners) |

What changed with ten times the state. Memory, creation cost per block, reorgs and crash recovery did not grow, or grew far less than the state: rule checks per creation block were the same at both sizes, and peak memory grew less than fourfold. Two things grew more. Each closing block changed about as many entries at both sizes (about 1,650), yet its start-of-block work and its writes took about eight and nine times longer respectively, 1.3 s together at the median, with a slowest start of 2.5 s and a slowest apply of 4.8 s. The mechanism is not identified; HYPOTHESIS (<50): random reads into a database larger than its cache, or deleted index entries that iteration still skips before compaction removes them. And the node's own writes grew twentyfold for ten times the groups, INFERENCE (60): LevelDB compaction rewriting a larger database. On the host disk, 170 GB was written between the middle and the end of the run, an upper bound that includes everything else the host wrote. The 96,395 groups left unresolved at the end are a limit of the benchmark, not of the node: it resolves at most 2,000 held-back groups a block after the sunset and stopped 15 blocks after it (bench\_groups.py). Not measured at 10 million: a snapshot, the crash matrix, and the round-twenty-seven code.

**Limits of these measurements.** Snapshot creation now streams: at 1 million groups it wrote 517 MB in 4.6 s with 773 MB peak resident memory, against 2.4 GB when it built the state in memory (round twenty-seven, bench\_groups\_g1m\_r27.json). Loading a snapshot and the background check also stream, but neither has been measured at scale, and no snapshot was taken at 10 million. About 430,000 commitments were live (R₀ = 144); the 19.5 million worst case has not been re-run on the database, alone or with groups. Every group stayed open until creation ended and then closed, so groups arriving and expiring continuously, and long-running compaction, are not measured; the closing-phase slowdown at 10 million is the first sign that they matter. The write figures are the node's own accounting, not the device's. Beyond 10 million groups, behaviour is extrapolation.

**What an index on disk must preserve (round twenty-five).** A key-value store alone is not the answer; the index has to serve the operations the rules use: every group for an origin, whether a registration covers a group, the winner at window close, partial resolution that keeps the group's remaining outputs, undo for reorgs and restart, the snapshot and the background chainstate, and deletion of PACT state at the sunset. The last one is already safe by construction. FACT (95), from the code: claims are valid only below T + E; registrations count only for groups created below T + E; each such group's winner is fixed at its window close, before T + E + W, and stored in the group; PACT state is deleted from T + E + W. So a resolution long after the sunset reads the stored winner and never needs the deleted state, and the index must keep exactly that property. The measurement still owed: tens of millions of groups created through valid transactions, with several coins per origin, claims, competing origins and resolutions, then restart, snapshot, pruning and reorgs against the index.

**Keeping a commitment alive (commit\_cost.py, round twenty-five).** Someone who learned a coin's hidden spend data off-chain can hold a standing commitment against it by renewing it once every R₀ − k blocks, so that a new one is k blocks old before the old one expires. A renewal costs about 100 vbytes per coin, plus about 110 vbytes of carrier overhead that many coins can share. In BTC a year, arithmetic under assumed fee rates (FACT (100) for the arithmetic, commit\_cost\_results.txt; the carrier size is INFERENCE (80)):

| Coins targeted | R₀ = 144 at 10 sat/vB | R₀ = 144 at 50 sat/vB | R₀ = 2,016 at 10 sat/vB | R₀ = 2,016 at 50 sat/vB |
| --- | --- | --- | --- | --- |
| 1 | 0.008 | 0.040 | 0.0005 | 0.003 |
| 100 | 0.39 | 1.9 | 0.026 | 0.13 |
| 1,000 | 3.8 | 19 | 0.26 | 1.3 |
| 10,000 | 38 | 191 | 2.6 | 13 |

Batching does not weaken the guarantee, because each entry names its own outpoint and commits to its own transaction. The conclusion is plain: the recurring fee deters standing commitments against many ordinary coins, but against a few high-value coins it is no defence at all. A longer R₀ makes it cheaper still. Hidden keys are protected only from people who do not know the hidden data, as stated above.

**Validation work**

- **Timestamp checks (measured).** Replaying the OpenTimestamps project's hello-world proof to its attestation took 38 hash operations over about 609 bytes of path, about 23 microseconds in Python, and reproduced the merkle root of block 358391 (`8a1b66ec…e47e00`), which matches an independent block explorer. Bitcoin Core keeps every block's merkle root in memory (`hashMerkleRoot` in `CBlockIndex`) and indexes the active chain by height (`CChain::operator[]`), so finding the anchor block is an in-memory lookup. The check would run when a block is connected, with chain context, not inside the script interpreter.
- **BIP-322 verification** of a control proof, which is ordinary signature checking.

**Block space**

- **Spend commitments**: one per elliptic-curve input, or fewer if aggregated as Dryja suggests.
- **The escrow map**: roughly 33 bytes or more per escrow output (estimate).
- **Claims**: a commitment plus a reveal of about 609 bytes of timestamp path (measured) plus the control proof.
- **Spending transactions (measured, one input, one escrow output)**: P2PK 166 bytes, P2WPKH 203, P2WSH 2-of-2 314, Taproot key path 162, Taproot script path 231.
- **Fee escrows (modelled)**: 25 to 100 extra coinbase outputs per 100 legacy spends depending on the scenario, about 1 to 4.3 KB at an estimated 43 bytes each.

**Users**

- Every elliptic-curve spend after T takes two steps and waits the full W. Holding a PACT does not shorten the wait, but a PACT-backed payment cannot be reversed by the payer, and only an older PACT can override it. A recipient should ask for PACT-backed payments.
- Wallets, exchanges and merchants must recognise escrow outputs and treat them as pending.

  **A merchant who does not know the rules (worked example, round twenty-five).** Alice made a PACT for her P2WPKH script in Phase 1. After the trigger, one of her coins is stolen and she registers a claim, which discloses her PACT and covers every coin then on the script. Later she pays Mia, a merchant, from another of those coins without attaching the PACT. The payment confirms as an escrow output with Mia's address as its settlement destination. When the window closes, the group is covered by Alice's registration, so the winner is Alice's PACT destination: the coin returns to Alice, and Mia, whose software showed a confirmed payment, receives nothing. FACT (95), from the winner rule in Core and the coverage tests. A backed payment, with the PACT attached, would have been protected against Alice's own claim and any later PACT, and would have gone to Mia unless an eligible registration of an older PACT for the script exists. The defences are outside consensus: wallets must not make unbacked payments from a script whose PACT has been disclosed, and merchants must treat escrow outputs as pending until settlement and ask for backed payments.
- Lightning and other time-sensitive contracts (commitment, HTLC success and timeout, and penalty transactions; some multisig and custody workflows) cannot run under a delay of months. This needs its own workstream: the trigger may come with little warning, so "migrate before T" is not a sufficient answer.

**Miners (modelled, illustrative values).** One block of 100 legacy-origin spends over 60 scripts, 15% of scripts stolen. "Split" wallets spend a script's coins separately; "sweep" wallets spend them together with the PACT attached. The last column is a count of transactions, not an amount: the number of honest transactions whose fee escrow went to a claimant instead of the miner. Split wallets make more transactions than sweep wallets, so its two values are out of different totals (fee\_scenarios.py).

| Scenario | Paid at once (split / sweep) | Miner's final share | Honest fees lost (transactions) |
| --- | --- | --- | --- |
| Low PACT adoption (10%) | 19% / 14% | 78% / 75% | 7 / 5 |
| High PACT adoption (70%) | 19% / 14% | 63% / 81% | 19 / 1 |
| Legacy-only fees | 0% / 0% | 64% / 75% | 18 / 5 |
| Most fees from PQ inputs (80%) | 68% / 64% | 78% / 83% | 4 / 0 |

Honest fee losses come almost entirely from spending a claimed script's coins separately or without the PACT. With sweeping wallets, high adoption is the best case for miners, not the worst. The rest of the shortfall is fees on stolen coins, which go to victims by design. Escrowed fees still wait W, and miners can be expected to price that delay.

**Price of the fee delay (fee\_delay.py, round twenty-two).** A fee paid from a legacy input reaches the miner only when its group settles, W blocks later. At an annual discount rate r, the delay costs the miner the fraction 1 − (1 + r)^(−W / 52,560) of the fee. The arithmetic is FACT (100), fee\_delay\_results.txt. Its use as a price is INFERENCE (80): the rate is assumed, not observed, and the table does not price the separate risk that a claim wins the group and the fee goes to the claimant.

| Window W | r = 5% | r = 10% | r = 20% | r = 50% |
| --- | --- | --- | --- | --- |
| 1 month | 0.4% | 0.8% | 1.5% | 3.3% |
| 3 months | 1.2% | 2.4% | 4.5% | 9.6% |
| 6 months | 2.4% | 4.7% | 8.7% | 18.4% |
| 12 months | 4.8% | 9.1% | 16.7% | 33.3% |

At six months, a legacy spend has to pay about 1.05 times the fee of an immediate one to be worth the same to a miner who discounts at 10% a year, and about 1.1 times at 20%.

**Which transaction a miner includes (miner\_choice.py, round twenty-three).** A miner filling block space compares fee per virtual byte. A legacy spend's fee arrives W blocks later, only if no claim wins its group, and it also costs the miner a 43-byte fee-escrow output in the coinbase. Per vbyte the miner values it at F × (1 − p) × (1 − d) / (s + 43), where p is the chance that a claim wins the group and d the delay discount above, so a legacy spend is mined ahead of an immediate-fee transaction only if its feerate is at least (1 + 43/s) / ((1 − p)(1 − d)) times the other's. For a 166-byte P2PK escrow spend and W of six months:

| Redirect probability p | r = 5% | r = 10% | r = 20% |
| --- | --- | --- | --- |
| 0% | 1.29 | 1.32 | 1.38 |
| 1% | 1.30 | 1.33 | 1.39 |
| 5% | 1.36 | 1.39 | 1.45 |
| 15% | 1.52 | 1.55 | 1.62 |

The arithmetic is FACT (100), miner\_choice\_results.txt; p and r are assumed, so what miners would do is INFERENCE (80) at best. About 1.26 of each multiple is block space alone, the coinbase output, which is larger for smaller witness spends. Legacy spends therefore need noticeably higher feerates when blocks are full. Claims are a separate case: a claim carried by a transaction funded from a non-elliptic-curve input pays its fee at once, as in every Core test here, so the fee escrow does not by itself make claims less attractive to include, and the censorship model's q is not changed by it.

This is a first-order fee-market model: it prices one transaction under assumed probabilities and does not model miners' strategies (round twenty-four). Two strategies need no separate model. A miner who spends a victim's coins with a large fee does not keep that fee if a claim wins, because the fee escrow joins the spend's group (R3) and goes to the winning claimant with the rest. Selective censorship of claims, by one pool or coordinated across pools, is the coalition share f in the censorship model below; what f and q a real network has is not known. None of this is evidence that miner incentives are compatible with the mechanism.

**Block composition (block\_mix.py, round twenty-five).** One block filled greedily by value per vbyte from candidates that are half legacy escrow spends and half immediate-fee transactions, with feerates drawn from the same distribution, so any difference comes from the escrow alone (r = 10% a year, W of six months). Share of offered transactions mined, legacy / immediate-fee:

| Redirect probability p | Demand 0.5 × block | 1 × | 2 × | 4 × |
| --- | --- | --- | --- | --- |
| 0% | 100% / 100% | 85% / 93% | 38% / 52% | 17% / 28% |
| 5% | 100% / 100% | 84% / 93% | 37% / 53% | 16% / 29% |
| 15% | 100% / 100% | 84% / 95% | 35% / 56% | 15% / 31% |

Below capacity nothing is displaced. In full blocks, legacy spends are mined at roughly two-thirds the rate of immediate-fee transactions at the same nominal feerate, and the redirect risk matters less than the delay and the extra coinbase output. Claim carriers pay immediate fees, so they are in the favoured group. Every input is assumed; FACT (100) only for the arithmetic, block\_mix\_results.txt.

## What would falsify the design

The design should be dropped, or sharply narrowed, if any of these turns out to be true:

1. **Timestamp checks cannot be made cheap and reorg-safe.** *Very likely false:* measured at microseconds with an in-memory lookup. In the patched Core the anchor is checked against the merkle root in the anchor block's header, and reorgs restore the rule state from per-block files, tested 450 blocks deep. The cost at mainnet scale has not been benchmarked for claims.
2. **Fee escrow breaks mining incentives or block construction.** *Narrowed:* losses on honest fees depend on wallet behaviour and nearly vanish with sweeping wallets, and Core's own miner builds blocks with fee escrows. The delay costs a miner about 2% to 9% of a legacy fee at six months for discount rates of 5% to 20% a year, computed under an assumed rate, not observed. The risk that a claim takes the fee is not priced.
3. **Spend commitments cost too much at migration volume.** *Open, measured in part:* the rule state is a database on disk. In Core, 10 million escrow groups created through validated transactions took 3.4 GB of memory with all groups open and 11.8 GB of rule state on disk (database and change records) at the peak, with the same rule-check time per creation block as at 1 million; closing their windows cost about eight to nine times more per block than at 1 million, for reasons not yet identified. The 19.5 million commitment worst case, measured in memory in round twenty-three, has not been re-run on the database.
4. **Too few owners hold PACTs.** *Open:* depends on wallet adoption before the trigger.
5. **A mining majority can be bribed to censor claims for W.** *Open:* not modelled.
6. **No commitment depth k works.** *Weakened:* commitment claims mean censorship must last W, not k, for an owner who committed first.
7. **Claim state grows without bound.** *Addressed by the sunset:* all PACT state is deleted at T + E + W.
8. **The rule-state database can be left unrecoverable by a crash.** *Narrowed, tested in round twenty-seven:* crash\_matrix\_test.py kills the node after a block's change record and before its database write; during the undo that recovery runs, and again during the resumed undo; after a snapshot's rule state is loaded but before Core commits the snapshot; and at each step of installing a loaded snapshot's state (five points) and of replacing a wrong snapshot's state with the background one (four points). After every crash the node recovered by itself and its rule state equalled that of a node that never crashed, after every block: 14 of 14, FACT (100), crash\_matrix\_results.txt. Both swaps write a marker first and are completed on start-up, and a change record applies only to the state it was made from. Still untested: a crash during a forward replay step, and crashes at 10 million groups.

## Open problems

- **The six-month fee delay.** Miners wait W for fees paid from legacy inputs. Paying fees from post-quantum inputs avoids it entirely.
- **Wallet behaviour.** Owners must spend a claimed script's existing coins together with their PACT. The design depends on wallets doing this.
- **Evidence is not ownership.** Custodians, former controllers, shared keys and inheritances can hold the oldest valid proof. The rules rank evidence; they do not adjudicate ownership. This is a central design choice, so institutional use needs a legal and custody framework for making, storing and superseding PACTs. The protocol does not create a custodian's control, which exists today; it adds that anyone who held a key earlier and made a PACT outranks a later PACT by the current controller.
- **The sunset is a policy choice.** Five years after the trigger is a placeholder, not a value selected on technical grounds. After it, PACTs carry no weight and only commitment claims remain.
- **Contracts with deadlines.** Lightning and similar contracts need their own workstream; "migrate before T" is not enough, because the trigger may come with little warning. It is a deployment blocker; candidate approaches are set out after this list.
- **The PACT format** must be fixed before wallets produce proofs at scale, with a construction for each key type, and the seed-derived variant needs cryptographic review. Independent cryptographic review of the v2 derivation and signing, and two independent wallet implementations that agree on the published vectors, should be gates before anyone encourages users to make PACTs at scale.
- **Parameters.** W, k, R₀, R, d and E are placeholders. They set payment delay, censorship resistance, node state, activation risk and the sunset, and none has been selected on technical grounds; the values in the tests and in the Core experiments are for testing only.
- **The zero-knowledge alternative** for claims needs its own study of proof size and verification cost.
- **What is still abstract.** Post-quantum signatures are stand-ins: a Winternitz check behind a research opcode in Core, and abstract in the model's state machine. Serialisation is real for the worked block, commitments, claims, PACT-backed payments and resolutions, and the patched Core enforces those byte formats; the formats themselves are proposals. Parameters in every test are test values.

**Key rotation and succession (round twenty-four).** Three facts from the construction bound the problem. A PACT's control proof is a BIP-322 proof that Core checks by running the origin script, so for a threshold script it needs as many signers as a spend does: one former signer of a 2-of-3 script cannot make a PACT alone. A PACT covers one origin script, so moving coins to a new script, the usual way to rotate keys, leaves every older PACT for the old script covering nothing. And a claim covers only coins created on the script before the claim registers. FACT (95), from the rules and the BIP-322 check in Core.

What the rules cannot safely do is let a later proof supersede an earlier one. The oldest PACT wins because someone who can break keys before the trigger can make PACTs dated after that capability arrived. A rule letting a later pre-trigger proof override an earlier one would let that attacker override the owner, and nobody knows when the capability arrived, so no cutoff separates the two cases. INFERENCE (95). The safe way to change control is to move the coins to a new script and make a new PACT for it.

That leaves cases the protocol does not fix: coins kept on the same script after authority changed (a departed signer who kept the PACT material and the recovery key, a custodian replaced without moving the coins), a lost signer who makes the threshold unreachable, and disputed succession. The remedies are outside consensus: move coins before the trigger, keep PACT material and recovery keys under the same governance as the signing keys, and settle disputes in law, not in the rules.

| Change of control | Handled by the rules? |
| --- | --- |
| Signing authority changes and the coins move to a new script | Yes: older PACTs cover nothing on the new script |
| Signing authority changes, same script | No: an older PACT whose material former signers kept still wins |
| Beneficial ownership changes, keys unchanged | Not a protocol question: the rules never see beneficial owners |
| Custodian changes | Yes if the coins move to the new custodian's script; no otherwise |
| A signer is lost or unavailable | No: a threshold that cannot be met can neither make a PACT nor spend |
| Succession is disputed | No: the oldest valid PACT wins regardless of the dispute |

This stays an explicit design limitation. Letting later PACTs supersede earlier ones would remove it only by reopening theft, as set out above.

**Contracts with deadlines: candidate approaches (round twenty-four).** This is a deployment blocker, not an integration task. Every elliptic-curve spend after activation waits W, and Lightning's commitment, HTLC and penalty transactions rely on elliptic-curve signatures and deadlines of days. Three candidates, each INFERENCE (80), for Lightning developers to test:

1. Contract outputs with an authorizing post-quantum check, opened before the trigger. A spend that runs such a check is not an elliptic-curve input, so it waits no window, and channels whose funding, HTLC and penalty paths include one keep their deadlines. It needs a post-quantum opcode activated well before the trigger and every channel reopened, and it protects only channels migrated in time.
2. An exemption for contract spending paths. Any path exempted for an honest party can be used by someone who has broken the key, because the exemption cannot tell them apart without a consensus list of script templates, which this construction does not propose. It would reopen theft through exactly the scripts it exempts.
3. Pre-committed exits. A spend commitment expires after R₀ blocks and pins one exact transaction, so a channel would have to re-commit its latest close on chain at least every R₀ blocks, and the close would still wait W. It neither scales nor restores deadlines.

Only the first keeps both security and deadlines, and it is "migrate before the trigger" with a specific target. The acceptable window length depends on what Lightning developers conclude.

**Tested in Core (pq\_htlc\_test.py, round twenty-five).** Candidate 1, one path at a time. HTLC-style tapscript outputs were funded before the trigger: a success path (preimage and the payee's post-quantum check) and a timeout path (a timelock and the payer's post-quantum check), each with the stand-in opcode, and a timeout path with an elliptic-curve signature as an unmigrated channel would have. After the trigger and activation, both post-quantum paths were spent in the next block straight to ordinary outputs, with no commitment and no escrow, and the unmodified node followed. The unmigrated path was refused without a commitment; by the rules its only route is a commitment at least k blocks old and then an escrow that waits W, so any deadline shorter than k + W is lost. A wrong preimage, and the payer's key on the payee's path, were both invalid, so the post-quantum check does not weaken the hashlock. 6 of 6 checks: FACT (100), pq\_htlc\_results.txt. Not built: a whole channel (funding, commitment, revocation and penalty transactions), both parties' strategies, and a trigger arriving during an active HTLC on a channel that was migrated on one side only.

**Next steps:** find why closing windows slows with the size of the state, and repeat 10 million groups on the round-twenty-seven code with a snapshot; then the commitment worst case together with escrow groups on the database, which needs a machine with more than 8 GB of memory (falsifier 3). Then ask protocol, wallet and Lightning developers whether the core idea is worth pursuing, with the patch, its review package and the tests attached so every claim here can be re-run.

## Sources

- Companion strawman, *Bitcoin post-quantum migration*: `docs/STRAWMAN.md` (its sources list covers the background reading)
- Tadge Dryja, *Post-quantum commit/reveal Fawkescoin variant as a soft fork*, bitcoindev, May 2025: https://groups.google.com/g/bitcoindev/c/LpWOcXMcvk8
- Dan Robinson (Paradigm), *PACTs: Protecting your Bitcoin from a quantum sunset*, May 2026: https://www.paradigm.xyz/2026/05/pacts-protecting-your-bitcoin-from-a-quantum-sunset
- BitMEX Research, *Avoiding an unnecessary quantum freeze*: https://www.bitmex.com/blog/Avoiding-An-Unnecessary-Quantum-Freeze
- BitMEX Research, *Mitigating the impact of the quantum freeze*: https://www.bitmex.com/blog/Mitigating-The-Impact-Of-The-Quantum-Freeze
- BIP-360, *Pay-to-Merkle-Root (P2MR)*: https://bips.dev/360/
- Glassnode, *Measuring Bitcoin's quantum-exposed supply*: https://insights.glassnode.com/measuring-bitcoins-quantum-exposed-supply/
- BIP-141 (witness versions), BIP-68 (relative timelocks) and BIP-341 are cited from general knowledge of the specifications and were not re-read for this draft.

Model and measurements (files available on request):

- `model.py`, `sim.py`, `test_attacks.py` (111 tests), `mutate.py` (29 rule mutations, all caught), pact\_v2.py with test\_pact\_v2.py and pact\_v2\_vectors.json (v2 PACT derivation, construction and test vectors, 6 tests), r6\_v2.py with test\_r6\_v2.py and mutate\_r6\_v2.py (v2 R6 at byte level, 18 tests, 11 validator mutations), `fee_model.py`, `fee_scenarios.py`, `worked_txs.py` (real serialisation, using the embit library), `ots_measure.py`, commit\_walkthrough.py with test\_walkthrough.py (adversarial commitments for twelve script forms under the general rule, including off-chain knowledge, 28 tests), r6\_payment.py with test\_r6\_payment.py (R6 byte rule and two-origin payment, 17 tests), r6\_manytime.py with test\_r6\_manytime.py (repeated payments to one bound key and leaf reuse, 13 tests), coverage\_example.py, censorship.py (one-step censorship and the sensitivity to q, with the historical two-stage case, exact and Monte Carlo), worked\_block.py with test\_worked\_block.py (25 tests; 12 validator mutations, all caught), fee\_delay.py with test\_fee\_delay.py (price of the fee delay, 5 tests), bench\_state.py (rule-state benchmark in Core).
- OpenTimestamps client examples, `hello-world.txt.ots`: https://github.com/opentimestamps/opentimestamps-client
- Bitcoin Core `src/chain.h` (`CBlockIndex::hashMerkleRoot`, `CChain::operator[]`): https://github.com/bitcoin/bitcoin/blob/master/src/chain.h
- Block 358391 merkle root, independent explorer: https://hashxp.org/en/bitcoin/blocks/358391
