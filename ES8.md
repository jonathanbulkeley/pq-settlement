# ES8: committed form and evidence encoding (byte level)

Dec 6, 2026 · Jonathan Bulkeley, Mycelia Signal

**Status: revision 8.4.5 (8 December 2026), frozen; 8.4.5 changes text only, stating which inputs are elliptic-curve inputs (§1) and how the 8 December output-type design meets §14. One independent implementation has passed the acceptance list (§16); further implementations and review are invited.** Byte-level rules for the evidence-graded settlement replacement. Revision 6 moved all evidence for spends of legacy coins into a **carrier input**, because revision 5's placement would have split the chain (§2). Revision 7 fixed which carrier holds the bundle, stated the batching rules, added wallet guidance on declared bounds, and made the post-quantum carrier interface a deployment gate. **Revision 8 closes an attack found while reviewing revision 7:** the carrier prevouts in a challenge were unauthenticated, so a presenter could turn an owner's post-quantum destination into fee (§9). The leaf now binds every input's prevout and an explicit carrier-change list (§3). The prototype (`es8.py`) builds and validates real serialized transactions spending P2WPKH, P2WSH, Taproot key-path and legacy P2PKH coins. Revisions 8.1 and 8.2 change no rule: 8.1 specifies output matching (§9), adds an acceptance list for a second implementation (§16), and adds tests and vectors; 8.2 makes this document the single normative text (§0) and lets the prototype run offline with a pure-Python secp256k1 fallback that reproduces the vectors byte for byte. Revision 8.3 writes down six definitions an independent implementer found missing (the carrier stand-in and its signature, the trigger, heights and depths, the outer merkle path, the pre-fork check and the script subset) and makes the outer anchor path reject unused position bits, as the inner path already did. Revision 8.4 settles the one ambiguity a differential test exposed: an independent Go implementation written from revision 8.3 alone reproduced all 45 attempts, but on about 23,000 mutated attempts it disagreed with the prototype on whether a transaction other than a post-trigger spend of U may create an escrow-form output. Both readings fitted the text; an escrow-form output now needs a naming entry in every transaction (§4). Revision 8.4 also fixes height arithmetic as plain integers (§7), maps malformed embedded transactions to `ENC.*` reasons (§17), and states the fee rule in one sentence (§9). Revision 8.4.1 changes no rule or vector: it states that the escrow-output rule applies to the transaction being validated, not to transactions inside evidence, and that activation is at height 0 in the vectors (§4), and it adds the escrow-output rule to the real-node check (§13). Revisions 8.4.2 to 8.4.4 are also text only: they update §15 and §16 with the second implementation's results and correct the status and freeze wording. It passes 105 tests, catches all 51 rule mutations in `mutate_es8.py`, and reproduces three external vector sets: the BIP143 native P2WPKH sighash, all seven BIP341 key-path sighashes, and all 500 legacy sighash vectors in Bitcoin Core's `src/test/data/sighash.json`. Every block the tests apply is also checked against the rules of a node without the fork, and an unmodified Bitcoin Core v32.1 node accepted blocks containing each kind of transaction (§13). An independent implementation in Go, written from this document and `VECTORS.md` alone, reproduced every revision 8.3 vector, both walkthroughs and every must-reproduce attack; against the revision 8.4 vectors it fails exactly the new cases until it adopts the new rules.

## 0. Authority and superseded rules

This document is the sole normative definition of the byte-level rules, including the leaf (§3), the evidence grammar (§6), validation (§7–§8) and output matching (§9). "Phase 4 replacement: evidence-graded settlement" defines the settlement classes and rules ES0–ES8 and defers to this document wherever both speak. Where text, code and vectors disagree, this document governs and the disagreement is a bug. The following earlier rules are **superseded** and must not be implemented:

- Evidence appended to the witness of the input spending U (revision 5): would split the chain (§2).
- A leaf over the committed form alone (revisions 6–7): replaced by the leaf binding prevouts and the change list (§3).
- Carrier change inferred from output scripts, with or without a value cap (revision 7): replaced by the committed change list (§9).
- A committed transaction with exactly one input, the escrowed outpoint (O4, specification revisions 4 and earlier): replaced by U plus carrier inputs (§8).
- A zeroed commit\_h field (specification revision 3): replaced by the declared bound (§4). Also superseded: accepting an outer anchor position with unused bits (before revision 8.3); it is now invalid (§5). Also superseded: reading the unnamed-escrow-output rule as limited to post-trigger spends of U (revision 8.3 left it open); it applies to every transaction (§4).

## 1. Names

- **U**: the original elliptic-curve coin being spent after the trigger.
- **E**: an escrow output created by a spend of U that is escrowed (classes E3 and E5).
- **Carrier**: an input spending a post-quantum output (class E0) in the same transaction. Its witness holds the **evidence bundle** for every elliptic-curve input of the transaction. The prototype uses a stand-in for the post-quantum type (a version-4 program checked with a BIP340 signature); it is not a proposal for that scheme.
- **Elliptic-curve input** (stated in revision 8.4.5): an input spending an output of a type that exists before this soft fork and is signed with secp256k1 (P2PK, P2PKH, P2SH, P2WPKH, P2WSH, P2TR). Outputs of the new post-quantum type are never elliptic-curve inputs, whichever leaf spends them. A carrier must spend that type through a leaf that runs an authorizing post-quantum check (SHRINCS, or hybrid SHRINCS+P-521); a spend through an ECC-only leaf (P-521) cannot carry a bundle. The prototype implements this scope (`is_ec`).
- **Committed transaction**: the signed transaction someone committed to. It spends U, plus carrier inputs, because it was made before E existed.
- **Challenge**: a transaction that spends E, presenting a committed transaction for U.

**The carrier stand-in, exactly (revision 8.3).** A carrier's prevout scriptPubKey is `OP_4 PUSH32 <32-byte x-only public key>` (`0x54 0x20` followed by the key). Its witness is `<sig>` or `<sig> <bundle>`, where `sig` is exactly 64 bytes: a BIP340 signature by that key over the BIP341 key-path signature message of this input with hash type 0x00 (SIGHASH_DEFAULT), extension flag 0 and no annex, computed over the amounts and scriptPubKeys of every input of the transaction. The bundle is not part of the message, and a second witness item is never treated as an annex. Escrow outputs are `OP_3 PUSH32 <32 bytes>` (§4). Every other output type is classified by the usual Bitcoin rules: P2PKH, P2WPKH, P2WSH and P2TR are elliptic-curve inputs.

## 2. Why the evidence is in a carrier input (soft-fork compatibility)

Revision 5 appended the evidence to the witness of the input spending U. Nodes without the fork would reject that, and every block containing it, because Bitcoin Core enforces these rules in consensus (`src/script/interpreter.cpp`, with `SCRIPT_VERIFY_WITNESS` and `SCRIPT_VERIFY_TAPROOT` always on for blocks, `src/validation.cpp:2290`):

| Input type | Rule | Location |
| --- | --- | --- |
| P2WPKH | The witness must have exactly two items | line 2014 |
| P2WSH | The last witness item is the witness script and must hash to the program | lines 2004–2009 |
| Taproot | Two or more items without an annex is a script-path spend; the control block check fails | lines 2046–2050 |
| Legacy (non-witness) | Any witness is "unexpected" | line 2191 |

Outputs of an unknown witness version accept any witness for nodes without the fork. Escrow outputs (version 3) and the post-quantum type are such versions, so evidence in their witnesses is invisible to old rules. The carrier's witness is also not covered by any other input's signature (BIP143 and BIP341 cover outpoints, amounts, scripts, sequences and outputs, not other inputs' witnesses), so nothing refers to itself.

The input spending U keeps its witness or scriptSig **exactly as today**, validated with its unchanged signature hash. A test (`test_revision5_layout_would_split_the_chain`) shows the revision 5 layout failing the pre-fork rules, and every transaction the tests accept is also run through those rules (`Node.check_legacy`).

Cost: rule ES4 already requires a post-quantum fee input in every transaction that escrows, so the carrier is usually an input the transaction needs anyway. A sponsor's post-quantum input can carry the bundle for an owner who has none. A pre-signed rescue must include a carrier when it is signed, which needs post-quantum outputs to exist before the trigger (Phase 2).

## 3. Committed form and commitment leaf

The committed form is the transaction's full BIP144 serialization (with witness) after removing the evidence bundle, which is the second witness item of the lowest-index carrier. Nothing else is removed or altered. Every signature byte, including U's, is inside it.

**The leaf (revision 8)** binds three things the owner fixes when anchoring:

`leaf = TaggedHash("ES/commit", committed_form || prevouts || change_list)`

- `prevouts`: compact count, then for every input in input order its amount (8 bytes, little-endian) and scriptPubKey (compact + bytes).
- `change_list`: compact count, then the index (compact) of each carrier-change output, strictly increasing.

When an E1 or E3 bundle spends U directly, the node rebuilds the leaf from the real prevouts in its UTXO set and the change list in the payload. In a challenge, the presenter supplies both, and they must reproduce the anchored leaf, so a presenter cannot substitute prevouts or relabel outputs.

## 4. Escrow output E and its descriptor

E's scriptPubKey is `OP_3 PUSH32 <TaggedHash("ES/escrow", descriptor)>`. The descriptor is rebuilt by the node when E is created and carried in E's witness when E is spent; it must hash to E's program.

| Field | Encoding |
| --- | --- |
| U: txid | 32 bytes, internal byte order |
| U: output index | 4 bytes, little-endian |
| U: amount | 8 bytes, little-endian |
| U: scriptPubKey | compact size + bytes |
| Class | 1 byte: 0x03 for E3, 0x05 for E5 |
| Spender's destination D\_s | compact size + bytes |
| Declared commitment bound commit\_h | 4 bytes, little-endian; 0 for E5, non-zero for E3 |

Compact sizes must be canonical in every field; trailing bytes are invalid; E's value equals U's amount.

**Escrow-form outputs need a naming entry, in every transaction (revision 8.4).** After activation, an output whose scriptPubKey is `OP_3 PUSH32 <32 bytes>` is valid only if an E3 or E5 entry in the same transaction's bundle names it by out\_index and it matches that entry's rebuilt descriptor (§7). This holds before the trigger, in challenges and settlements (which carry no bundle, so they may create no escrow-form output), and in transactions with no elliptic-curve input. A transaction with any other escrow-form output is invalid (`ALLOC.UNNAMED_ESCROW_OUTPUT`). Without this rule anyone could fund an escrow-form output whose descriptor names someone else's coin; no value moves, but wallets and monitors would see escrows that the coin's spend never created, and nodes reading the rule differently would split. Scenarios `unnamed_escrow_output: *` test four transaction kinds. The rule applies to the transaction being validated, not to a transaction carried inside evidence: an E3 challenge's committed transaction contains an escrow output by design, named by the bundle that was removed to form it (§3, §8). In this document and the vectors, activation is at height 0: every height of a scenario is after activation, and the trigger (§7) is the only height at which rules change (revision 8.4.1).

## 5. Anchor proof, with batching

`height (4) || commitment_tx (compact + non-witness serialization) || vout (4) || inner_count (compact) || inner (32 each) || inner_position (4) || branch_count (compact) || branch (32 each) || position (4)`.

The output at `vout` is `OP_RETURN PUSH32 <root>`. The inner path takes the leaf to that root using `TaggedHash("ES/agg", left || right)`, the last node duplicated on odd layers; an empty inner path means the output carries the leaf itself. The outer path takes the commitment transaction's txid to the header's merkle root at `height`.

**Paths, exactly (revision 8.3).** Both paths climb the same way. Start from the leaf (inner path) or the commitment transaction's txid in internal byte order (outer path). For the i-th sibling `s`, if bit i of the position is 1 the node is `H(s || h)`, otherwise `H(h || s)`; then shift the position right by one. H is `TaggedHash("ES/agg", ·)` for the inner path and double SHA-256 for the outer path. After the last sibling the position must be 0: unused bits are invalid (`ANCHOR.INNER_POSITION`, `ANCHOR.OUTER_POSITION`). The outer result must equal the header's merkle root, in internal byte order. Header merkle roots are Bitcoin's: double SHA-256 over txids, duplicating the last node on odd levels.

The committed transaction and the commitment transaction are two different transactions: the first is hashed into a leaf, and the second carries the leaf (or a root over many leaves) in an OP\_RETURN. **One OP\_RETURN can anchor any number of commitments.** This matters at the trigger, when every unprepared owner commits at once: one output per commitment would crowd blocks exactly then. An aggregator (as with OpenTimestamps calendars) can refuse to include someone, but cannot forge an inclusion; an owner can always anchor directly. A test anchors five owners' commitments under one root and rejects a proof with the wrong inner position.

**Canonical batching rules.** Leaf order inside a batch is free; nothing depends on position except the proof itself. A duplicated leaf is harmless, because each copy proves the same commitment and priority comes from the declared bound, not the anchor. Odd layers duplicate their last node. Leaves (`ES/commit`) and inner nodes (`ES/agg`) use different tags, so a leaf cannot be passed off as an inner node or the reverse. An inner position that does not end at the root (position bits left over after the path) is invalid. `es8_vectors.json` carries batches of 3, 5 and 7 leaves with every leaf's path, and the tests check that every leaf of batches of 1, 2, 3, 5 and 7 climbs to the root.

## 6. Evidence grammar

**Evidence bundle** (the second witness item of exactly one carrier input):

`"ESEV" (4) || version 0x02 (1) || entry_count (compact) || entries`, where each entry is `input_index (compact) || kind (1) || payload (compact + bytes)`.

| Kind | Meaning | Payload |
| --- | --- | --- |
| 0x00 | E5, no evidence | out\_index (4), D\_s (compact + bytes) |
| 0x01 | E1, pre-signed rescue | change list, anchor proof |
| 0x03 | E3, post-trigger commitment | out\_index (4), D\_s (compact + bytes), commit\_h (4), change list, anchor proof |
| 0x02 | E2 (PACT) | Reserved until the post-quantum recovery-key scheme is chosen |

Rules: after the trigger, a transaction with elliptic-curve inputs must carry exactly one bundle, with exactly one entry per elliptic-curve input and none for other inputs; entries in strictly increasing input order; each payload read exactly to its end. A carrier's witness is `<signature>` or `<signature> <bundle>`. No bundle is allowed before the trigger or in a transaction without elliptic-curve inputs. A wrong tag, unknown version or kind, truncation, trailing bytes or a non-canonical compact size is invalid.

**Which carrier holds the bundle.** Only the lowest-index post-quantum input may carry the bundle. A bundle on any other carrier is invalid, so a transaction has exactly one place where its evidence can be, and a relayer cannot move it between carriers. Every other carrier's witness is its signature alone. Every carrier's signature must verify; if the lowest-index carrier is invalid or missing, the whole transaction is invalid and nodes do not look for evidence on the next carrier (`test_invalid_lowest_carrier_fails_the_transaction_with_no_fallback`).

**Escrow evidence** (the only witness item when spending E): `"ESEV" || version 0x01 || kind || payload`.

| Kind | Meaning | Payload |
| --- | --- | --- |
| 0x10 | Challenge | E's descriptor (compact + bytes), the committed transaction (compact + BIP144, without its bundle), its own escrow descriptor (compact + bytes; empty for E1), the prevouts of its inputs other than U (compact count; each amount (8) and scriptPubKey (compact + bytes)), its change list, anchor proof |
| 0x11 | Settlement after W | E's descriptor (compact + bytes) |

**Malleability.** No signature covers the bundle or the escrow evidence. A relayer can alter them, which changes the wtxid but not the txid. By the rules above, an alteration either makes the transaction invalid (the rebuilt escrow descriptor or the evidence-fixed outputs no longer match; the tests cover these cases) or leaves it equivalent (another valid anchor for the same commitment, since priority comes from the declared bound, not the anchor; tested by test\_batch\_with\_a\_duplicated\_leaf\_proves\_both\_positions, where two proofs of one leaf are both accepted). A copied or altered challenge still pays the destinations its evidence fixes.

## 7. Validation of a transaction spending U after the trigger

**The trigger and heights, exactly (revision 8.3).** Parameters are T or d, W and k. T is either a fixed height or, if none is fixed, the height of the first header on the active chain that carries the canary, plus d; until such a header exists there is no trigger. A transaction in a block at height h is after the trigger when a trigger exists and h ≥ T. In what follows, a is an anchor's height, e is the height at which E was created (its coin height in the UTXO set), and bound is a declared commit\_h. **Heights are plain integers (revision 8.4):** no comparison wraps around, so a ≤ h − k means a + k ≤ h, and an implementation using unsigned types must not compute h − k when h < k. If the first canary height plus d exceeds 2³² − 1, there is no trigger (scenario `trigger_beyond_32_bits`).

- E1 evidence: a < T.
- E3 evidence spending U at height h: T ≤ a ≤ bound and a ≤ h − k ("at least k blocks deep").
- Settlement of E at height h: h ≥ e + W. A challenge of E at height h: h < e + W.
- An E3 challenge of an E3 escrow: the challenger's bound < the escrow's bound. An E3 challenge of an E5 escrow: the challenger's bound ≤ e − k. In a challenge, evidence anchored at or above T (or when there is no trigger) is E3 and must satisfy a ≤ its own bound; evidence anchored below T is E1.

1. Every carrier's signature must verify. Collect the one bundle.
2. Validate each elliptic-curve input's own witness or scriptSig with its unchanged signature hash.
3. Per entry: E1 (anchor below T, for the transaction's leaf: U may fund outputs and fees); E3 (anchor at or above T, at or below the declared bound, at least k blocks deep; the node rebuilds E's descriptor from U, class 0x03, D\_s and commit\_h, and the output at out\_index must match); E5 (as E3 without anchor, class 0x05, commit\_h 0).
4. Across the transaction: no two entries name the same out\_index; no escrow output exists that no entry names (this applies to every transaction, §4); escrowed inputs fund no fee (ES4).

## 8. Validation of a spend of E

1. E's descriptor must hash to E's program.
2. Settlement only when E is at least W blocks old, paying the amount to D\_s.
3. Challenge only before W:
   - The committed transaction must spend **U**, as recorded in E's descriptor, exactly once, and every other input must be a carrier (its prevout, supplied in the evidence and bound by the anchored leaf, must be a post-quantum output). A committed transaction spending E, another elliptic-curve coin, or U twice is invalid evidence.
   - It must carry no bundle. U's signature must verify against U's prevout from the descriptor (and, for Taproot, against the supplied carrier prevouts, which BIP341 commits to; tested by test\_taproot\_u\_challenge\_with\_forged\_prevout\_fails\_twice). Its leaf must be anchored.
   - Anchor below T: E1; the committed transaction may have no escrow output and no descriptor is allowed. Anchor at or above T: E3; it must have exactly one escrow output, whose descriptor is class E3 for the same U, anchored at or below its bound; that bound must be strictly lower than E's (E3 escrow) or at least k blocks below E's creation height (E5 escrow).

## 9. Value allocation

- **E funds only the outputs its evidence fixes**: the committed transaction's outputs, **minus carrier change** (the outputs the committed change list names), with an E3 escrow output replaced by a plain output of the same value to its D\_s. Their sum may not exceed E's value; the difference is fee.
- **Fee, exactly (revision 8.4):** each escrow's surplus (its value minus its evidence-fixed outputs) can fund no other output and goes to fee; the transaction's fee is the sum of its inputs minus the sum of its outputs.
- **Every other output is funded by the transaction's carrier and other E0, E1 or E2 inputs.** Another escrow spent in the same transaction funds only its own evidence-fixed outputs.
- Each output is matched once.

Worked example with two escrows and a sponsor (`test_two_escrows_and_a_sponsor_every_satoshi_once`): one challenge spends E₁ (challenged with a rescue paying 60,000 and 39,000, so 1,000 surplus) and E₂ (challenged with an E3 commitment paying 100,000 to the owner), plus a 10,000 carrier. Outputs: 60,000, 39,000, 100,000 and 8,000 carrier change. Fee 3,000: 1,000 from E₁ and 2,000 from the carrier. Rejected: one 100,000 output serving both needs, carrier change taking E₁'s surplus, value moved between committed outputs, and a transaction where one of the two evidence packages is invalid.

**Output matching, exactly (revision 8.1).** The node builds one list of required outputs: for each escrow input, in input order, the (value, scriptPubKey) pairs its evidence fixes (a settlement fixes one; a challenge fixes the committed transaction's outputs not in its change list, in their committed order, with an E3 escrow output replaced by a plain output to its D\_s). It first removes the transaction's own escrow outputs, each matched to the input whose bundle entry names it; an escrow-form output that no entry names makes the transaction invalid (§4). Then, for each required pair in list order, it takes the lowest-index remaining output whose value and scriptPubKey are both exactly equal, and removes it; if none remains, the transaction is invalid. Each output is matched at most once; outputs are never merged or split; output order in the challenge is free. Because a match requires exact equality, outputs with identical value and script are interchangeable, so the result does not depend on which one is taken and nodes never solve an allocation problem. Every output left unmatched is funded by the transaction's non-escrowed inputs. Two escrows whose evidence fixes byte-identical outputs need one output each (`test_byte_identical_outputs_from_two_escrows_each_need_their_own`).

**Carrier change is listed, not inferred (revision 8).** Revision 7 treated any output paying a carrier's script as carrier change. That failed in two ways. An owner paying a real destination that happened to equal a carrier's script lost it to fee whenever the total stayed under the cap (the reviewer's 5,000 + 5,000 case). Worse, the carrier prevouts in a challenge were supplied by the presenter and authenticated by nothing unless U was Taproot, so **anyone presenting the owner's evidence, including the thief or a miner rewriting the owner's challenge, could claim a carrier's script equalled the owner's post-quantum destination and an inflated amount.** The destination was then dropped as change: in the prototype, a rescue paying 60,000 to the owner's new address was accepted with a 51,300 fee instead of 1,000. Now the change list is part of the leaf: each listed index must be in range and strictly increasing, each listed output must pay a carrier's script, and their total may not exceed the carriers' value. Every unlisted output is funded by U, whatever its script. A presenter cannot alter the list or the prevouts without missing the anchored leaf (`test_forged_carrier_prevout_cannot_turn_a_destination_into_fee`, `test_reviewer_collision_destination_on_carrier_script_is_reproduced`). An owner whose own wallet lists a destination as change loses that value to fee; that is an owner mistake that nobody else can cause. The same list rules apply to a direct E1 or E3 spend, so an anchored leaf is valid evidence in both places or in neither.

**What the anchor proves, and what it does not.** (1) U's owner signed the committed transaction: proven, by U's signature checked against U's prevout from E's descriptor. (2) The owner declared these prevouts and this change list at anchor time: proven, by the leaf. (3) The carriers existed as UTXOs at the anchor height, or are still unspent at the challenge: **not proven, and not needed.** Allocation uses U's amount, which the node authenticates through E's descriptor, and the carriers' declared values only for the change cap. A historical carrier may have been spent since, and a different sponsor may pay for the challenge (`test_historical_carriers_need_not_exist_and_a_different_sponsor_pays`). The commitment is evidence of the owner's intent, not a promise that the committed transaction could still be broadcast.

## 10. Walkthroughs

`es8_vectors.json` holds two complete walkthroughs as serialized objects.

**E3, U to E to challenge:** Alice's committed transaction (spends U and her carrier; bound 100), Bob's E3 spend (spends U and his carrier, with the bundle in its witness; bound 101; creates E), E's descriptor, and Alice's challenge spending E.

**E1, a rescue with a fee:** the rescue committed at height 10 (spends U and Alice's carrier; pays 60,000 to her destination and 39,000 change, 1,000 fee from U, plus carrier change), Bob's spend creating E, and the rescue challenge, which reproduces the 60,000 and 39,000 outputs, drops the carrier change, and leaves 1,000 fee from E.

Each scenario vector records the transaction, txid, committed form, leaf, result and whether pre-fork rules accept it. The file also holds the batching vectors of §5. Two runs produce byte-identical files.

## 11. Signature hashes

All unchanged. Taproot key-path inputs accept every BIP341 hash type; legacy P2PKH and segwit v0 inputs are built with SIGHASH\_ALL in the prototype, and the legacy signature hash implementation reproduces all of Core's sighash vectors across hash types. The committed form covers the whole transaction whatever the signatures commit to.

## 12. Wallet guidance on declared bounds

The declared bound, not the anchor height, decides priority between E3 commitments. A wallet should declare the tightest bound it can meet: the next block or two. A loose bound buys nothing and can lose to a later but tighter commitment. In the reviewer's example, Alice anchors first at height 101 but declares 120; Bob anchors at 105 and declares 106. Bob's bound is lower, so Bob's commitment wins even though Alice's was anchored earlier (`test_reviewer_bound_example_anchored_first_but_loses`). A wallet should monitor its commitment until it is anchored at or below its bound; if the bound passes first, the commitment is useless, and the wallet re-signs with a new bound rather than waiting.

A wallet must keep every signed commitment it has anchored or tried to anchor, with its prevouts, change list and anchor proof, until one is anchored within its bound on the active chain and the coin is settled. Re-signing with a new bound produces a different committed transaction and leaf; the wallet must not discard the old one, because a reorg can change which commitment is anchored and usable. It must list as change only the outputs it pays back to its own carriers.

## 13. Real-node check

`realnode_check.py` runs an unmodified Bitcoin Core v32.1 node on regtest, funds real P2WPKH, legacy P2PKH and carrier coins, builds each transaction with `es8.py` from those coins, validates it under the new rules against the node's real headers, and mines it with `generateblock`, which applies consensus checks but not relay policy.

| Step | New rules | Unmodified Core |
| --- | --- | --- |
| Revision 5 layout (extra item in a P2WPKH witness) | not applicable | rejected: witness program hash mismatch |
| Commitment transactions (OP\_RETURN leaf), three | accepted | accepted |
| Bob's E3 spend of U, with the bundle on his carrier, creating E | accepted | accepted |
| Alice's E3 challenge spending E | accepted | accepted |
| E5 theft of a legacy P2PKH coin (scriptSig untouched) | accepted | accepted |
| Settlement of the E5 escrow after W | accepted | accepted |
| Pre-trigger rescue broadcast after T, with an E1 bundle | accepted | accepted |
| Revision 8: Alice's challenge with a forged carrier prevout (not mined) | rejected: misses the anchored leaf | not submitted |
| Revision 8.4: a carrier-only transaction creating an unnamed escrow-form output | rejected: `ALLOC.UNNAMED_ESCROW_OUTPUT` | accepted |

This confirms on a real node what §2 derives from the source: the carrier layout is invisible to nodes without the fork, and the revision 5 layout would have split the chain. The revision 8.4 step shows that the escrow-output rule only tightens: unmodified nodes accept what it rejects, so it is a soft-fork rule like the others. It shows only that the tested transactions are valid in blocks under an unmodified node's consensus rules. It does not show that they would be relayed (escrow spends and carriers use witness versions that relay policy treats as non-standard), that package relay works for sponsored challenges, that miners would include them, or that the design is ready to deploy. Results are in `realnode_results.json`.

## 14. Deployment gate: the post-quantum carrier interface

The carrier depends on the real post-quantum output type giving its witness an **unsigned extension slot**: one witness item, after the signature, that the type's own rules ignore and that no signature covers. The prototype's stand-in has one. If the chosen output type (for example BIP-360 P2MR) does not, the bundle has no place a pre-fork node will accept, and this design cannot deploy as specified. Settlement therefore cannot activate before that output type defines the slot, with its size limit and its exclusion from the signature hash. Agreeing that with the output type's authors is a precondition, not a detail, and comes before a Core implementation. Revision 8 keeps the requirement to the slot alone: because the leaf binds the prevouts, challenges do not verify carrier signatures, so the output type's signature hash need not commit to other inputs' prevouts for this design.

**The 8 December 2026 output-type design (revision 8.4.5).** The output-type design ten Bitcoin developers proposed on 8 December 2026 (a P2MR-like Merkle tree of Tapscript-like scripts with SHRINCS leaves) is the expected carrier type. In a Tapscript-like leaf, a carrier leaf that drops the bundle before its signature check provides such a slot without any change to the output type; what must be agreed is a stack-item size limit large enough for the bundle, which SHRINCS signatures already need raised above today's 520 bytes. Nothing in §2–§13 changes.

## 15. Not yet covered

E2 and PACT challenges (waiting for the post-quantum scheme); Taproot script path; segwit v0 sighash modes other than SIGHASH\_ALL; and relay policy for carriers and bundles, including package relay for owners who need a sponsor. A second implementation written without this code now reproduces the vectors (§0 status, `DIFFERENTIAL.md`).

## 16. Acceptance list for a second implementation

**Results so far (revision 8.4.4).** One second implementation has met this list: in Go, written from this document and `VECTORS.md` with no access to the prototype, by a separate AI model and not reviewed by a person (`independent_go/PROVENANCE.md`). It reproduces every static vector, all 59 attempts in 26 scenarios with matching outcomes, fees and single-violation reasons, and every must-reproduce entry: 681 of 681 checks. In a differential round of 33,453 mutated attempts it agreed with the prototype on every outcome and fee (`DIFFERENTIAL.md`). The criteria below stay in force for any further implementation.

The second implementation is written from this document alone, without access to `es8.py`. It passes when it meets the criteria in `VECTORS.md`: every static vector byte for byte, and every attempt in every replayable scenario of `es8_vectors.json` with the same outcome and fee. Every rejection must name its reason (§17); for attempts marked `single_violation`, the reason must match.

| Test family | Required demonstration |
| --- | --- |
| Commitment reconstruction | Identical leaf bytes from the written rules (`leaf_preimage`, walkthroughs) |
| Prevout binding | No forged carrier amount or script accepted, for legacy, segwit v0 and Taproot U |
| Change-list binding | No output reclassified after anchoring; empty list handled |
| Output allocation | Exact, unique matching across several escrows, including byte-identical outputs |
| Carrier selection | Invalid lowest-index carrier means failure; no fallback |
| Batching | All odd, even and duplicate-leaf vectors reproduce; unused position bits rejected |
| Reorgs | Commitment, bound and trigger changes alter validity as specified |
| Signature hashes | BIP143, all BIP341 key-path and all 500 Core legacy vectors reproduce |
| Old-node compatibility | Every accepted transaction also passes pre-fork rules |
| Malformed data | Every non-canonical, incomplete or trailing encoding rejected (scenarios `malformed_challenge_encodings`, `malformed_embedded_commitment_tx`) |
| Escrow-form outputs | An unnamed escrow-form output rejected in every transaction kind (scenarios `unnamed_escrow_output: *`) |
| Height arithmetic | A trigger beyond 2³² − 1 is no trigger (scenario `trigger_beyond_32_bits`) |

**Must reproduce, without exception:** the forged-prevout pair and the destination-collision triple in `must_reproduce`. These are the two attacks revision 8 claims to close.

**Mandatory adversarial families** (all present as replayable scenarios): forged carrier amount and script, separately and together; a destination sharing a carrier's script; several escrows with byte-identical required outputs; reordered outputs and duplicate-output attempts; empty, duplicate, unordered and out-of-range change lists; a Taproot U challenge with altered carrier prevouts; reorgs moving or removing a commitment anchor, moving the canary, removing E, and changing which commitment has the lower bound; every malformed-encoding vector.

**Freeze.** Revision 8.4.5 is frozen. Revisions 8.1 to 8.4 clarify revision 8, and 8.4 settles an ambiguity rather than adding a feature; 8.4.1 to 8.4.5 change text only. One independent implementation has met every criterion in `VECTORS.md`. Further implementations are welcome on the same terms: written from this document without reading `es8.py`. No new settlement classes or features until the frozen rules have had independent review.

## 17. Rejection reasons

Every rejection has a stable identifier, so two implementations can compare which rule fired, not only that a transaction failed. When a transaction breaks several rules, the order of checks may legitimately differ, so the reason must match only for vectors marked single_violation. Identifiers beginning PROTO are limits of the prototype, not rules. The order of checks is not normative. **Embedded data (revision 8.4):** a malformed transaction inside evidence (the commitment transaction of an anchor proof, or a challenge's committed transaction) is rejected with the `ENC.*` reason of its fault: `ENC.TRUNCATED`, `ENC.TRAILING` or `ENC.NONCANONICAL`; a path count larger than the bytes that follow is `ENC.TRUNCATED` (scenario `malformed_embedded_commitment_tx`).

| Reason ID | Rule broken |
| --- | --- |
| `ALLOC.ES4` | Outputs not fixed by evidence exceed the value of non-escrowed inputs (ES4) |
| `ALLOC.ESCROW_OUTPUT_MISMATCH` | Escrow output does not match its input's rebuilt descriptor (ES3) |
| `ALLOC.MISSING_OUTPUT` | An output fixed by evidence is missing (§9 matching) |
| `ALLOC.UNNAMED_ESCROW_OUTPUT` | Escrow output without an escrowed input naming it (ES3) |
| `ANCHOR.INNER_POSITION` | Inner position has bits left over after the path |
| `ANCHOR.LEAF_MISMATCH` | The commitment output does not carry the leaf (or its root) |
| `ANCHOR.MERKLE` | Merkle path does not reach the header |
| `ANCHOR.OUTER_POSITION` | Outer position has bits left over after the path (revision 8.3) |
| `ANCHOR.NO_HEADER` | No header at the anchor height |
| `ANCHOR.WITNESS` | Commitment transaction given with witness |
| `CARRIER.SIGNATURE` | A carrier's signature is invalid |
| `CARRIER.WITNESS` | Carrier witness is not signature, or signature and bundle |
| `CHAL.E1_ESCROW` | E1 evidence with an escrow output or descriptor |
| `CHAL.E3_ABOVE_BOUND` | Challenge's E3 evidence anchored above its declared bound |
| `CHAL.E3_DESCRIPTOR` | Challenge's E3 evidence does not declare exactly one valid bound for U |
| `CHAL.E3_NOT_K_OLDER` | E3 challenge to an E5 escrow not k blocks older |
| `CHAL.E3_NOT_OLDER` | E3 challenge to an E3 escrow without a strictly lower bound |
| `CHAL.HAS_BUNDLE` | Committed transaction given with its bundle |
| `CHAL.OTHER_EC_INPUT` | Committed transaction has an elliptic-curve input other than U |
| `CHAL.OUTPUTS_EXCEED` | Committed outputs funded by U exceed the escrowed value |
| `CHAL.PREVOUT_COUNT` | Prevouts not given for exactly the committed inputs other than U |
| `CHAL.SPENDS_U` | Committed transaction does not spend U exactly once |
| `CHANGE.CAP` | Listed carrier change exceeds the carriers' value |
| `CHANGE.NOT_CARRIER` | A listed change output does not pay a carrier's script |
| `CHANGE.ORDER_RANGE` | Change indices not strictly increasing, or out of range |
| `CLASS.E1_AFTER_T` | Rescue anchored at or after the trigger |
| `CLASS.E3_ABOVE_BOUND` | E3 commitment anchored above its declared bound |
| `CLASS.E3_BEFORE_T` | E3 commitment anchored before the trigger |
| `CLASS.E3_YOUNGER_THAN_K` | E3 commitment younger than k |
| `CLASS.SAME_ESCROW_OUTPUT` | Two inputs name the same escrow output |
| `DESC.CLASS` | Unknown descriptor class |
| `DESC.E3_BOUND` | E3 descriptor without a bound |
| `DESC.E5_BOUND` | E5 descriptor with a bound |
| `ENC.NONCANONICAL` | Non-canonical compact size |
| `ENC.TRAILING` | Trailing bytes |
| `ENC.TRUNCATED` | Truncated encoding |
| `ESCROW.DESCRIPTOR` | Descriptor does not hash to E's program, or the amount differs |
| `ESCROW.EARLY_SETTLEMENT` | Settlement before W |
| `ESCROW.LATE_CHALLENGE` | Challenge at or after W |
| `ESCROW.WITNESS` | Escrow-spend witness is not exactly the evidence item |
| `EV.BUNDLE_NOT_ALLOWED` | Bundle before the trigger or without elliptic-curve inputs |
| `EV.BUNDLE_VERSION` | Unknown bundle version |
| `EV.ENTRY_COVERAGE` | Bundle entries do not cover exactly the elliptic-curve inputs |
| `EV.ENTRY_ORDER` | Bundle entries not in strictly increasing input order |
| `EV.ESCROW_VERSION` | Unknown escrow-evidence version |
| `EV.KIND` | Unknown evidence kind |
| `EV.MISSING_BUNDLE` | Post-trigger elliptic-curve input without a bundle |
| `EV.NOT_LOWEST_CARRIER` | Bundle on a carrier other than the lowest-index one |
| `EV.TAG` | Missing or wrong evidence tag |
| `LEAF.PREVOUT_COUNT` | Leaf built without one prevout per input |
| `PROTO.INPUT_TYPE` | Input type not supported by the prototype |
| `PROTO.OUTPUT_TYPE` | Output type not modelled by the pre-fork check |
| `PROTO.P2WSH_OPCODE` | Witness-script opcode not supported by the prototype |
| `SIG.P2PKH` | Invalid P2PKH signature |
| `SIG.P2PKH_KEY` | P2PKH key or sighash type mismatch |
| `SIG.P2PKH_WITNESS` | Witness on a P2PKH input |
| `SIG.P2WPKH` | Invalid P2WPKH signature |
| `SIG.P2WPKH_KEY` | P2WPKH key or sighash type mismatch |
| `SIG.P2WPKH_WITNESS` | P2WPKH witness is not signature and public key |
| `SIG.P2WSH` | Witness script failed or stack not clean |
| `SIG.P2WSH_EQUALVERIFY` | EQUALVERIFY failed |
| `SIG.P2WSH_NULLDUMMY` | Non-empty CHECKMULTISIG dummy |
| `SIG.P2WSH_SCRIPT` | Witness script does not hash to the program |
| `SIG.P2WSH_WITNESS` | Empty P2WSH witness |
| `SIG.TAPROOT` | Invalid Taproot key-path signature |
| `SIG.TAPROOT_ENCODING` | Bad Taproot signature encoding |
| `SIG.TAPROOT_HASHTYPE` | Invalid Taproot hash type |
| `SIG.TAPROOT_SINGLE` | SIGHASH_SINGLE without a matching output |
| `SIG.TAPROOT_WITNESS` | Taproot key path without exactly one signature |
| `TX.DUPLICATE_INPUT` | Duplicate input |
| `TX.MISSING_INPUT` | Missing or spent input |

## 18. Prototype scope: script subset and the pre-fork check

**Script subset.** Elliptic-curve inputs are validated with the unchanged Bitcoin rules for their type. The prototype implements P2PKH and P2WPKH with SIGHASH\_ALL, Taproot key path with every BIP341 hash type, and P2WSH scripts using only push opcodes, OP\_0, OP\_1–OP\_16, OP\_DEPTH, OP\_DROP, OP\_EQUAL, OP\_EQUALVERIFY, OP\_CHECKSIG and OP\_CHECKMULTISIG (with NULLDUMMY and a clean stack). Anything else is `PROTO.*`, a limit of the prototype rather than a rule; a full implementation uses Bitcoin's interpreter.

**The pre-fork check** (the `pre_fork_rules` field in the vectors) is the verdict of Bitcoin's existing consensus rules on each input, with no knowledge of this fork: P2PKH, P2WPKH, P2WSH and P2TR inputs must verify exactly as today; inputs spending an unknown witness version (escrow outputs, version 3, and carriers, version 4) are accepted whatever their witness. The vectors record it only for transactions whose every input is of these types.
