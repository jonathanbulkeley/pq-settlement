# Phase 4 replacement: evidence-graded settlement

Dec 9, 2026 · Jonathan Bulkeley, Mycelia Signal

**Status: draft specification, the rules of revision 8.5.2 with the revision 8.6 draft (30 December 2026).** Revision 8.5 changed one rule: a challenge backed by a post-trigger commitment re-escrows instead of settling (ES5), which closes a flaw in 8.4.5 that let a spender challenge his own escrow and settle at once. Revision 8.5.2 made a challenge verify each committed carrier's signature against its declared prevout (ES8 §8). Revision 8.6 classes a P2TR script-path spend that satisfies the authorizing SHRINCS predicate as E0, and requires U's signature in E1 or E3 evidence for a P2TR coin to be a key-path signature (ES8 §1, §7). This document specifies the strawman's Phase 4, which replaced an earlier, stateful design described in the strawman's appendix. It activates at the same trigger and keeps the strawman's principles. Its byte-level companion, "ES8: committed form and evidence encoding", is at the same revision. ES8 is normative for bytes, encodings, validation and output matching; where this document and ES8 both speak (ES5 in particular), ES8 governs, and ES8 §0 lists the earlier rules that are superseded. The first soft fork excludes E2, and kind 0x02 stays reserved and invalid (`docs/MINIMAL_CORE.md`), so the E2 rules below describe the design's intended treatment, not the first soft fork. It is a research prototype for review, not a deployable proposal. The current test, vector and implementation results are in the README's release table and in ES8 §16; they are properties of an executable model, a serialized-transaction prototype and an independent Go implementation, not of Bitcoin Core.

**Model status.** `model_es.py` implements ES0–ES8 below and a first relay-policy model, with 102 passing tests (`test_model_es.py`), including the declared-bound cases and the revision 8.5 re-escrow cases; earlier tests are kept as regression tests. All 33 rule mutations in `mutate_es.py` are caught. The model represents a committed transaction as spending U alone; the byte-level rules allow U plus carrier inputs, and that case is tested only in `es8.py`. In the model, consensus state is only the UTXO set and block headers; a fresh node started from those two alone validates the rest of a chain identically; this is shown for the model, and that Core can do the same is likely but untested.

**Serialized prototype (rules of revision 8.7, draft).** `es8.py` implements the byte-level rules of "ES8: committed form and evidence encoding" on real Bitcoin transactions spending P2WPKH, P2WSH, Taproot (key path and script path), legacy P2PKH and bare P2PK coins, with the evidence in a carrier input. Revision 8 closes an attack in revision 7: carrier prevouts in a challenge were unauthenticated for non-Taproot coins, so the thief or a miner could present the owner's evidence with a forged prevout and turn the owner's post-quantum destination into fee. The commitment leaf now binds every input's prevout and an explicit carrier-change list. The prototype reproduces the official BIP143 vector, the BIP341 sighash vectors, all 500 legacy sighash vectors from Bitcoin Core, every Taproot case in Core's `script_assets_test.json` and the P2TR and P2WSH cases of the `OP_CHECKSHRINCS` reference vectors. It passes 290 tests and catches all 109 rule mutations in `mutate_es8.py`. Every transaction the tests accept is also checked against the rules of a node without the fork. An unmodified Bitcoin Core v32.1 node on regtest accepted every transaction the revision 8.6 rules accept in the tested cases, including five Taproot script-path steps, and every transaction they refuse among those steps (`realnode_check.py`, run on 31 December 2026 against the official v32.1.0 release). The prototype produces deterministic test vectors (`es8_vectors.json`). It does not yet cover segwit v0 sighash modes other than SIGHASH\_ALL, E2, Waystone's key-type prefixes, a real carrier leaf, or relay policy for carriers (ES8 §15). An independent Go implementation written from ES8 alone reproduces all 172 attempts of the 8.6 vectors and agrees with the prototype on every outcome and fee in 96,390 mutated rows before the d ≥ 1 change of 31 December 2026 and 97,524 after it; earlier differential rounds covered revisions 8.3 to 8.5.2 (`DIFFERENTIAL.md`).

## Governing principle

Protect what can be protected with evidence that predates the attacker's knowledge and can be checked mechanically. Settle what cannot. Do not make Bitcoin's consensus layer an ownership court.

A mechanism passes only if all three hold:

1. The attacker cannot forge its evidence.
2. A node can check it from the transaction, the spent coin's UTXO entry and block headers, with no judgement and no stored claim records.
3. It never stops a validly signed spend from settling in the end.

**What the replacement protects.** The first valid pre-trigger evidence (E1 or E2) to confirm before the escrow's settlement height wins. Among post-trigger commitments (E3), the one with the lowest declared bound wins, whatever the order of confirmation, provided its challenge confirms before the settlement height; its anchor must be at or below that bound. Between equal bounds, the first to confirm stands. A challenge backed by a post-trigger commitment never settles a coin; it moves it into a new escrow with the same settlement height (ES5), so only pre-trigger evidence or the settlement height ends an escrow. It does not protect the current beneficial owner as such; that is a governance choice, not a cryptographic proof of ownership.

**Horizon.** The design is meant to run unattended for a century: no registry, no committee, no state beyond the UTXO set and headers, and no process that does not end.

**What it does not protect.** Protection for owners who commit promptly after the trigger assumes the attacker does not already have the key. An attacker who learned a public key off-chain, or who can break a key faster than its owner commits, commits first and wins. That limitation belongs in every summary of this design.

## Settlement classes

Every elliptic-curve input of a transaction mined at or after the trigger T is classed by its entry in the transaction's evidence bundle, carried by the lowest-index post-quantum input (ES8 §6).

**Which inputs these rules apply to (stated in revision 8.4.5; output-type wording updated for Waystone and Hashcover).** An elliptic-curve input is one that spends an output of a type that exists before this soft fork, by whichever path it is spent: P2PK, P2PKH, P2SH, P2WPKH, P2WSH and P2TR. The class follows the output type, not the check that authorizes the spend, with one exception from revision 8.6: a P2TR script-path spend whose executed leaf satisfies the authorizing SHRINCS predicate (ES8 §1) is E0. Every other P2TR spend, the key path included, is an elliptic-curve input. Outputs of the new post-quantum output type are never elliptic-curve inputs under these rules, whichever key types their leaf uses. That includes spends of the new type whose checks use only elliptic-curve key types (secp256k1 alone, P-521, or both, under Waystone as published on 30 December 2026). Waystone, the revised output-type design, dropped the Tripwire that would have disabled those key types after a break, and its draft BIPs of 30 December 2026 allow secp256k1 alone. They remain governed by their own signature rules; Waystone provides no automatic disabling, and Phase 4 does not extend to them. Under Hashcover a P2MR leaf may also use secp256k1 alone, and those spends are likewise outside Phase 4. Whether they should be brought in is open, and it cannot be done later by extending ES8's bundle and escrow (ES8 §15; `docs/MINIMAL_CORE.md` §9, question 5). A carrier must spend the new type through a leaf that runs an authorizing post-quantum check on a 48-byte SHRINCS key. Under Waystone that is a SHRINCS key alone or in a hybrid key type that includes SHRINCS; under Hashcover it is `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY` or `OP_CHECKSHRINCSADD` on a 48-byte key, alone or beside other checks in the script. In either case the SHRINCS signature must sign this transaction under a key the script fixes, with a result the script depends on; a check that succeeds as an unknown key type, with no verification, does not count. A spend whose checks use only elliptic-curve keys cannot carry a bundle. The prototype's input classification (`es8.py`, `is_ec`) implements Hashcover's opcodes in P2TR script paths, with real SHRINCS 0.2.0 signatures, but not Waystone's key-type prefixes, and does not check that a real carrier leaf runs a SHRINCS check; its carrier is a stand-in.

| Class | Evidence carried by the spend | Outcome | Who can challenge it |
| --- | --- | --- | --- |
| E0 | Post-quantum input | Ordinary spend | Nobody |
| E1 | Pre-signed rescue: this transaction, committed in a block before T | Settles immediately | Nobody |
| E2 | PACT anchored before T, and a signature over the transaction by the PACT's recovery key (specified here at the rule level only and excluded from the first soft fork; ES8 reserves its encoding and no implementation exists, pending the choice and review of the recovery-key scheme) | Settles immediately | Nobody |
| E3 | A commitment to this transaction made at or after T and at least k blocks old | Escrowed until its settlement height, W blocks after it confirms | E1 or E2 evidence, or an E3 commitment with a strictly lower declared bound |
| E5 | None | Escrowed until its settlement height, W blocks after it confirms | E1, E2, or an E3 commitment whose declared bound is at least k blocks below the escrow's height |
| Re-escrow (0x13, revision 8.5) | Created by an E3 challenge, not by a spend of U | Escrowed until the settlement height of the escrow it replaced | E1 or E2 evidence, or an E3 commitment with a strictly lower declared bound |

A seed proof ("Tier 4") is excluded until it is specified. Its candidate form is a proof of knowledge of a hash preimage behind the private key, such as a minikey or a seed; where it would rank, how a challenge would carry it, and what verification budget it needs are open (ES8 §15).

## Rules

- **ES0 Trigger.** T is either a height fixed by the deployment or the height of the first header on the active chain that carries the canary, plus a fixed offset of at least one block, so the canary block itself is before the trigger (ES8 §7, revision 8.6). The canary proves that a secp256k1 key was broken; it does not depend on whether the break was quantum or classical. Either way every node computes it from headers. Because T is a function of the active chain, a reorg that moves or removes the canary changes which evidence counts as pre-trigger and which spends are escrowed, and every block after the fork point is revalidated under the new T. Evidence made close to a canary is only as final as the canary's block.
- **ES1 Classification.** Each elliptic-curve input mined at height ≥ T is classed E1, E2, E3 or E5. Before T, elliptic-curve spends are ordinary.
- **ES2 Self-contained evidence.** Every anchor is carried as a merkle path from its transaction to a block header on the active chain. Nodes look up nothing but headers.
- **ES3 Escrow output.** Each E3 or E5 input creates exactly one escrow output of the same value. The escrow output commits to the input's outpoint, its prevout (amount and scriptPubKey), its class, the spender's destination D\_s and, for E3, a **declared commitment bound** (commit\_h): a height the signer chooses before signing, by which the commitment must be mined. The node checks that the commitment's anchor is at or below the bound. An E5 escrow declares no bound. A re-escrow (class 0x13), created by an E3 challenge (ES5), also commits to a settlement height s, inherited from the escrow it replaced; nodes derive s and never accept one supplied by the transaction.
- **ES4 Fees.** An escrowed input pays no fee. The fee comes from E0 or E1 inputs in the same transaction, which may belong to a sponsor, and from E2 inputs if E2 is ever enabled. Without this, a quantum miner could take a victim's coin as fee in his own block.
- **ES5 Challenge.** Before the escrow's settlement height (W blocks after a spend of U created it; inherited by a re-escrow), a transaction may spend it with evidence of an allowed class for the committed outpoint:
  - E1 or E2 evidence may challenge any escrow, and pays the outputs it fixes. This is final.
  - E3 evidence may challenge an E5 escrow if its declared bound is at least k blocks below the escrow's creation height, and an E3 escrow or a re-escrow if its declared bound is strictly lower than the escrow's. Equal bounds cannot challenge each other. E3 evidence must declare exactly one bound, and its anchor must be at or below it. **An E3 challenge pays U's whole amount into a re-escrow carrying the challenger's bound and destination and the same settlement height** (revision 8.5), which can itself be challenged as an E3 escrow. Bounds can only fall and are never below T, so a chain of re-escrows is finite, and its end is fixed.
  - A committed transaction used as challenge evidence must have exactly one elliptic-curve input, the escrowed outpoint U, and any other inputs must be carriers (O4).
  - What counts as evidence of age is an observable fact: the committed digest (ES8) of the complete signed transaction appears in a block at that height on the active chain, and the transaction's signatures validate against the escrowed prevout. Consensus cannot know when a signature was made; it knows that the signed transaction existed by that block.
- **ES6 Settlement.** At or after its settlement height, an escrow can be spent only to its D\_s. For an E3 or E5 escrow that height is its creation height, from the UTXO set, plus W; a re-escrow carries it.
- **ES7 No sunset.** No claim state exists, so none needs deleting.
- **ES8 Committed form and evidence placement.** All evidence for a transaction's elliptic-curve inputs travels in one **evidence bundle**, the second witness item of a **carrier input** that spends a post-quantum output in the same transaction. The inputs spending legacy coins keep their witnesses and scriptSigs exactly as today, because nodes without the fork reject any extra witness data on them (revision 5 placed evidence there, which would have split the chain). The commitment is a tagged hash of the complete signed transaction, serialized with its witness, after removing the bundle, followed by every input's prevout (amount and scriptPubKey) and the list of carrier-change outputs (ES8 §3). Nothing else is removed or altered, and **signature hashes are unchanged**: no signature covers another input's witness, and the declared bound is an ordinary signed field chosen before signing, so the commitment, the signatures and the escrow output never refer to themselves. Changing any output field, any input or any signature byte produces a different digest. Priority comes from declared bounds, so the anchor a presenter chooses cannot make a commitment look older than its bound. The byte-level encoding is in "ES8: committed form and evidence encoding".

## What a challenge transaction must contain

**Names.** U is the original coin; E is the escrow output a spend of U creates; a carrier is a post-quantum input whose witness holds the evidence bundle. A committed transaction always spends U (plus carrier inputs), because it was made before E existed; a challenge spends E and presents that committed transaction. "The escrowed outpoint" in ES5 and below means U, as recorded in E's descriptor. A committed transaction that spends E, another elliptic-curve coin, or U more than once is invalid evidence. Outputs the committed change list names (carrier change) are not reproduced by a challenge; every other output is, whatever its script (ES8 §9).

- **Value.** The challenged escrow contributes exactly its recorded value, no more.
- **E1 or E3 evidence.** The challenge reveals the committed transaction. Its outputs, other than the carrier change its committed change list names, must appear in the challenge transaction unchanged (matched as in ES8 §9), except that an escrow output in the committed transaction is paid as a plain output of the same value to its destination. The committed transaction may pay several destinations. Any difference between the escrow's value and those outputs is fee.
- **E2 evidence.** The escrow's value is released to the transaction, which the recovery key signs; the recovery key chooses the outputs.
- **Other inputs and outputs.** A challenge may add other inputs, for example to pay a higher fee or to challenge several escrows at once. Outputs beyond those fixed by evidence must be funded by those other inputs.
- **Committed transactions with several inputs (O4).** A committed transaction used as challenge evidence must have exactly one elliptic-curve input, the escrowed outpoint U; its other inputs may only be carriers, whose change it does not reproduce.

## Pre-signed rescues with several inputs

A rescue commits to its whole transaction, so it is all or nothing. It settles as E1 only if every input it spends carries the rescue evidence and is still unspent. If one input lacks the evidence, that input must be escrowed, which changes the outputs; the commitment then no longer matches and the whole transaction is invalid. If one of its coins has already been taken, the rescue cannot be broadcast. Each outcome is deterministic. Wallets should therefore make one rescue per coin; consensus does not depend on them doing so.

## The recovery key

A PACT commits to a many-time post-quantum recovery key, of the same scheme consensus uses for E0 spends. After the trigger, the recovery key signs each PACT-backed spend or challenge directly and chooses its outputs. There is no separate destination statement, so there is nothing for a stateless node to police and no one-time key that a restored or concurrent wallet could reuse. The costs are a larger signature on these spends, and the need for wallets to hold the full post-quantum key when they make the PACT. The many-time scheme needs the same independent cryptographic and implementation review as the post-quantum spend path itself; the model assumes it is unforgeable.

## Prior control is not current authorization

A PACT or a pre-signed rescue proves that someone controlled a key when the evidence was made. It does not prove that they control it now. Custody changes, succession, staff departures and rotated multisig co-signers all break that link.

The earlier design ranked PACTs by age, which made a former custodian, co-signer or employee with an early PACT outrank the current controller every time (`test_r3_former_controller_beats_current_owner_LIMITATION`). The replacement does not rank pre-trigger evidence. The first valid E1 or E2 spend to confirm wins. A current controller keeps the coins by spending first, which it can do at any time because it holds the keys; a former controller who kept a PACT and its recovery key wins only by spending first. Institutions should treat PACT material like keys, and move coins when control changes.

## Post-trigger commitments: why the older one wins

E3 evidence is made after the trigger, when an attacker may already hold the key, so it cannot rank with E1 or E2. Among E3 commitments, however, the older one is the better evidence that its maker held the signed spend before the attacker did. Here and throughout, "older" means "with the lower declared bound": priority is decided by declared bounds, never by anchor height or confirmation order (see Censorship). Without that rule, a thief who obtains the key after the owner's commitment can make a commitment of his own, wait k blocks and win whenever his spend confirms first: by censoring the owner's broadcast for k blocks, or simply because the owner has committed but not yet broadcast.

With the rule, the owner's older commitment challenges the thief's escrow and wins, and the thief's only remaining route is to censor that challenge for the whole window. The rule is a priority over commitment age, compared from two declared bounds carried in transaction data and checked against their anchors, with no stored state. An owner gives up whatever margin she declares: a tighter bound is stronger but must be met, and an attacker faces the same trade. It also protects unprepared owners of exposed keys who commit promptly after the trigger, because a thief must break each key before he can commit to spending it. If the thief commits first, he wins; that is the accepted residue.

## How a challenge resolves without stored claims

1. **What can challenge** is fixed by the class table and ES5.
2. **Where the coins go** is fixed by the evidence; the challenger cannot choose. A copied challenge pays the same place.
3. **Competing challenges** all spend the same escrow output, so they are ordinary double spends: the first mined wins, and a reorg replays the outcome like any other spend.
4. **What the node reads**: the escrow output's program commits to a descriptor (outpoint, prevout, class, D\_s, declared bound) that the evidence supplies; the evidence carries its own merkle path; the coin's height is in the UTXO set.

## Deployment gates

Passing the executable model does not establish that the design is safe to deploy. Before wallets are encouraged to make PACTs or commitments:

1. **Recovery-key review.** The recovery key is a long-lived, high-value signing key. The actual many-time post-quantum scheme needs independent cryptographic and implementation review covering restores from backup, concurrent devices, crashes during signing, any signing state the scheme keeps, and multisig and institutional custody.
2. **PACT derivation review.** How wallets derive the PACT, its salt and the recovery key from the seed.
3. **Serialized-transaction prototype.** E1, E2, E3 and E5 classification, escrow construction, ES8 digests, challenges and settlement in real serialized transactions, checked against a second implementation. Done in `es8.py`: P2WPKH, P2WSH, Taproot key path and script path, legacy P2PKH and bare P2PK with E1, E3 and E5, and blocks accepted by an unmodified Core node (revision 8.6, 31 December 2026). Bare P2PK has been tested in the Python prototype only, not yet on a real node or in the vectors. Remaining: E2 and P2SH. A Go implementation written from ES8 alone reproduces every revision 8.6 vector (`independent_go/`, `DIFFERENTIAL.md`); the vectors have no bare P2PK case, so it has not been checked on bare P2PK.
4. **Core prototype.** Validation cost, UTXO impact, relay behaviour and reorg handling, measured.
5. **Post-quantum carrier interface.** The evidence bundle rides in a carrier input's witness, so the chosen post-quantum output type (for example BIP-360 P2MR) must define an unsigned extension slot: one witness item after the signature that its own rules ignore, that no signature hash covers, and that has a stated size limit. Without it the bundle has no place pre-fork nodes accept, and settlement cannot activate as specified. This is a precondition to agree with that output type's authors (ES8 §14). Two designs for the carrier type are now proposed. The output-type design ten Bitcoin developers proposed on 8 December 2026, revised on 17 December 2026 as Waystone, is a P2MR output (as in BIP-360) with one leaf type whose semantics match BIP-342, where each public key carries a prefix byte selecting P-521, SHRINCS or a hybrid of the two, each optionally with secp256k1 added; its draft BIPs of 30 December 2026 also allow secp256k1 alone, and appear to meet the carrier requirements through a leaf that drops the bundle, while signing the annex (`docs/WAYSCRIPT_CARRIER.md`). Hashcover (10 December 2026) adds only P2MR and the `OP_CHECKSHRINCS` draft, which defines three SHRINCS opcodes in ordinary tapscript (leaf version 0xc0) in place of `OP_SUCCESS210` to `OP_SUCCESS212`. That draft also enables them in P2TR script paths, but a P2TR output is an existing type, not the new output type, so under the definition above its spends, by any path, are elliptic-curve inputs and cannot be carriers. In such a leaf, a carrier can place the bundle in an element of the initial witness stack and remove it with `OP_DROP` before the signature check. Under the BIP-342 baseline rules that fails for a bundle over 520 bytes, because the element limit is checked on the initial witness stack before the script runs. The CHECKSIGMUX draft that Waystone links for its key prefixes (leaf version 0xc2, at commit 81bcdb2) raises the limit to 6,000 bytes for elements of the initial stack and for pushes, and at that commit restricts no opcode. Later discussion (Delving topic 3128; SHRINCS issue #110) proposed a different approach, making the opcodes that copy elements reject large ones while large witness elements can still be consumed; `OP_DROP` consumes without copying. Neither establishes which rules Waystone will adopt: its authors need to say whether a non-signature initial item may exceed 520 bytes, whether `OP_DROP` may remove it, and what maximum applies. The `OP_CHECKSHRINCS` draft settles this for Hashcover: in a script that contains one of its opcodes, every initial stack element and push may be up to 6,000 bytes, and all other opcodes, `OP_DROP` included, operate on such elements normally. The draft rejects the copy-restriction approach. Its reference implementation's relay policy allows tapscript stack items of up to 5,778 bytes in such scripts and 80 bytes otherwise, so a bundle between 5,778 and 6,000 bytes would be valid but would not pass that implementation's relay policy. Under a 6,000-byte limit the whole bundle, one element, must fit in 6,000 bytes. Encoded with its framing, an E5 entry with a 34-byte destination takes 42 bytes, and an E1 or E3 entry about 500 to 1,200 bytes with a minimal commitment transaction, a 12-level block branch and an inner path of 0 to 20 levels, so a bundle holds about 140 E5 entries but only 4 to 11 E1 or E3 entries. Revision 8.7 sets the maximum at 6,000 bytes (ES8 §6, `EV.BUNDLE_SIZE`). Evidence for one input that does not fit a direct spend can still be used by challenging the owner's own E5 escrow, because escrow evidence is not in the bundle (ES8 §6); whether 6,000 bytes is enough for every construction wallets will use stays open (ES8 §15). This concerns the carrier bundle only: escrow evidence is the sole witness item of the escrow input, parsed under ES8 §8, and is not on the carrier's stack.

## Relay policy

Consensus decides which block outcomes are valid; relay policy decides what nodes forward. The first policy model: a transaction is checked against the tip as of the next block; one transaction is kept per spent outpoint; a conflicting transaction replaces another only with a strictly higher fee; a minimum fee applies; and the pool is revalidated after every block and reorg. Under it, an attacker cannot displace an owner's challenge without valid evidence of his own (and a copied challenge still pays the owner); an owner can raise her challenge's fee; a challenge is dropped when the window closes or a reorg removes its anchor; conflicting valid challenges at different nodes resolve by whichever a block confirms; and a miner may include a valid challenge that policy would not relay. Package relay and fee estimation for challenges near the deadline are open.

## Censorship

No rule here guarantees recovery against miners who censor. A coalition that excludes an owner's challenge for the whole window W lets the escrow settle to the spender. The rules reduce what censorship achieves, and the terms need to be exact. Priority among E3 commitments is by **declared bound** (commit\_h), not by anchor height or confirmation order; "older" in this document means "with a lower declared bound". A commitment is valid only if its anchor a satisfies a ≤ bound, and a spend relying on it needs a ≤ h − k. A thief cannot anchor before he holds the key, so an owner who declared a tight bound before her key was broken holds the lower bound; an owner who declared a loose bound gives up the margin between her bound and the thief's earliest possible anchor.

Under first-confirmed-wins, a thief who censored the owner's E3 spend until his own confirmed, k blocks after his anchor, would win. Under the declared-bound rule, the owner's lower-bound commitment can challenge the thief's escrow, or any re-escrow that follows it, at any height below the settlement height s, which never moves; so the thief must instead censor her challenge until s. Revision 8.5 closed a way round this: under 8.4.5 an E3 challenge was final, so a thief could challenge his own escrow with his own commitment in the next block and finish before the owner acted. Censorship for all of W still succeeds. W bounds the protection; it does not guarantee it, and whether miners can profit from such censorship is an open question for review.

## Open decisions

Unresolved:

1. **Canary offset and finality:** the offset d after the canary (at least 1; ES8 §7), and any confirmation depth before evidence near the trigger is relied on.
2. **Parameters:** k (reorg depth for E3 commitments) and W.

Adopted in the rules, with an alternative left open to review:

3. **O1 Fees from escrowed inputs:** forbidden (ES4). The alternative is a fixed per-input cap.
4. **O4 Committed transactions used as challenges:** one elliptic-curve input U plus carrier inputs only (ES5). The alternative is a defined split for several elliptic-curve inputs.

Resolved:

5. **O5 Expiry of old commitments:** none is needed, because there is no claim state to expire (ES7).

Decided in revision 2: an older E3 commitment may challenge a newer one (formerly O2); the recovery key is a many-time key that signs spends directly (formerly O3). Decided in revision 4: commit\_h is a bound declared before signing, replacing revision 3's zeroed field, so no signature hash changes.

## Test plan and status

| Case | Expected outcome | Model |
| --- | --- | --- |
| Former controller's older PACT vs current controller's newer PACT | First confirmed spend wins | Passes |
| Attacker learns a hidden key off-chain before the owner commits | Attacker's older commitment wins (limitation) | Passes |
| Attacker obtains the key after the owner's commitment | Owner's older commitment wins | Passes |
| Owner E3 vs attacker E3 after the key is revealed, owner censored for k blocks | Owner's older commitment wins | Passes |
| Attacker E3 confirms before the owner has broadcast | Owner's older commitment wins | Passes |
| Owner holds the lower declared bound, and her E3 spend confirms first | The attacker's higher-bound commitment cannot challenge it | Passes |
| Attacker holds the lower declared bound | Attacker wins whatever the confirmation order (accepted residue) | Passes |
| Equal declared bounds | Neither challenges; first confirmed wins | Passes |
| Owner's challenge censored for W | Settles to the spender (limitation) | Passes |
| Escrow declaring a bound below its anchor, or editing it after committing | Invalid | Passes |
| Owner declares a loose bound; attacker commits later with a tighter one | Attacker's lower bound wins (margin cost) | Passes |
| Commitment mined after its declared bound | Invalid; re-sign with a new bound | Passes |
| Thief spends without evidence, then challenges his own escrow with his own commitment (8.5) | A re-escrow with the same settlement height; the owner's pre-trigger evidence or lower bound still reclaims it | Passes |
| Thief holds two commitments and challenges his own E3 escrow with the lower one (8.5) | Same | Passes |
| Equal declared bounds, both orders of confirmation (8.5) | The first challenge to confirm stands | Passes |
| Owner's lowest-bound challenge censored until the settlement height | Settles to the active escrow's destination (limitation) | Passes |
| Same flows on real serialized transactions (P2WPKH, P2WSH, Taproot key path, legacy P2PKH, bare P2PK), including forged prevouts, change-list relabelling and malformed encodings | As above | Passes (es8.py) |
| Two pre-signed rescues, different destinations | First confirmed wins | Passes |
| Multi-input rescue | All or nothing | Passes |
| Several challenges against one escrow | First mined wins | Passes |
| One transaction mixing E0, E2 and E5 inputs | Each input separately; no fee from escrowed inputs | Passes |
| Reorg removing a commitment or a challenge | Outcome follows the active chain | Passes |
| Reorg moving the canary | Evidence and classification follow the active chain | Passes |
| Recovery key lost | Evidence unusable; coins settle to whoever spends | Passes |
| Commitment in several blocks | Priority is the declared bound; an anchor above it is rejected | Passes |
| Signature changed after commitment | Digest no longer matches; the original still does | Passes |
| Committed transaction altered in one field (destination, value, class) | Evidence invalid | Passes |
| Reorg re-including the owner's commitment after her bound | Her evidence is invalid on that chain; the attacker's stands | Passes |
| Attacker trying to replace an owner's unconfirmed challenge | Refused without valid evidence | Passes (policy model) |
| Owner raising her challenge's fee | Replaces at a strictly higher fee | Passes (policy model) |
| Challenge evicted and re-added near the deadline | Accepted until the window closes, then dropped | Passes (policy model) |
| Conflicting challenges at two nodes | The block decides; the other node drops its copy | Passes (policy model) |
| Reorg removing a pending challenge's anchor | Dropped from the pool | Passes (policy model) |
| Miner including a challenge policy would not relay | Valid in a block | Passes (policy model) |
| Pruned-node validation from UTXO and headers alone | Same outcomes | Passes (fresh node from snapshot) |

## Sources

- Strawman: `docs/STRAWMAN.md`
- Working draft and baseline test matrix (historical): docs/history/SETTLEMENT\_DRAFT.md
- Model: model\_es.py, test\_model\_es.py, mutate\_es.py
- Serialized prototype: es8.py, test\_es8.py, mutate\_es8.py, es8\_vectors.py, es8\_vectors.json
- Byte-level rules: `ES8.md`
