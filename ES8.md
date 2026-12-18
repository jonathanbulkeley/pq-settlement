# ES8: committed form and evidence encoding (byte level)

Dec 9, 2026 · Jonathan Bulkeley, Mycelia Signal

**Status: revision 8.5 (draft, 9 December 2026). Its two freeze conditions are now met (17 December 2026): an independent Go implementation written from this document reproduces every revision 8.5.2 vector (on the branch `draft/per-pair-e1`, with the per-pair draft), and the real-node check (§13) has been repeated for 8.5.2. It stays a draft until the author freezes it.** Revision 8.5 changes a rule. Under 8.4.5, a challenge backed by a post-trigger commitment (E3) settled at once, so a thief who derived a key could spend a coin without evidence and challenge his own escrow with his own commitment in the next block, which made the coin final and defeated both pre-trigger evidence and lower declared bounds. In 8.5 such a challenge pays into a re-escrow (class 0x13) that keeps the original settlement height (§4, §7–§9). Classes 0x03 and 0x05 are encoded exactly as before; of the 26 revision 8.4.5 vector scenarios, 25 are byte-identical in the 8.5 vectors, and the one that changes (`e3_race_and_e1_rescue`) contained an accepted E3 challenge paying U's amount directly, which 8.5 rejects. Byte-level rules for the evidence-graded settlement replacement. Revision 6 moved all evidence for spends of legacy coins into a **carrier input**, because revision 5's placement would have split the chain (§2). Revision 7 fixed which carrier holds the bundle, stated the batching rules, added wallet guidance on declared bounds, and made the post-quantum carrier interface a deployment gate. **Revision 8 closes an attack found while reviewing revision 7:** the carrier prevouts in a challenge were unauthenticated, so a presenter could turn an owner's post-quantum destination into fee (§9). The leaf now binds every input's prevout and an explicit carrier-change list (§3). The prototype (`es8.py`) builds and validates real serialized transactions spending P2WPKH, P2WSH, Taproot key-path and legacy P2PKH coins. Revisions 8.1 and 8.2 change no rule: 8.1 specifies output matching (§9), adds an acceptance list for a second implementation (§16), and adds tests and vectors; 8.2 makes this document the single normative text (§0) and lets the prototype run offline with a pure-Python secp256k1 fallback that reproduces the vectors byte for byte. Revision 8.3 writes down six definitions an independent implementer found missing (the carrier stand-in and its signature, the trigger, heights and depths, the outer merkle path, the pre-fork check and the script subset) and makes the outer anchor path reject unused position bits, as the inner path already did. Revision 8.4 settles the one ambiguity a differential test exposed: an independent Go implementation written from revision 8.3 alone reproduced all 45 attempts, but on about 23,000 mutated attempts it disagreed with the prototype on whether a transaction other than a post-trigger spend of U may create an escrow-form output. Both readings fitted the text; an escrow-form output now needs a naming entry in every transaction (§4). Revision 8.4 also fixes height arithmetic as plain integers (§7), maps malformed embedded transactions to `ENC.*` reasons (§17), and states the fee rule in one sentence (§9). Revision 8.4.1 changes no rule or vector: it states that the escrow-output rule applies to the transaction being validated, not to transactions inside evidence, and that activation is at height 0 in the vectors (§4), and it adds the escrow-output rule to the real-node check (§13). Revisions 8.4.2 to 8.4.4 are also text only: they update §15 and §16 with the second implementation's results and correct the status and freeze wording. It passes 105 tests, catches all 51 rule mutations in `mutate_es8.py`, and reproduces three external vector sets: the BIP143 native P2WPKH sighash, all seven BIP341 key-path sighashes, and all 500 legacy sighash vectors in Bitcoin Core's `src/test/data/sighash.json`. Every block the tests apply is also checked against the rules of a node without the fork, and an unmodified Bitcoin Core v32.1 node accepted blocks containing each kind of transaction (§13). An independent implementation in Go, written from this document and `VECTORS.md` alone, reproduced every revision 8.3 vector, both walkthroughs and every must-reproduce attack; against the revision 8.4 vectors it fails exactly the new cases until it adopts the new rules. Revision 8.5 closes a flaw found on 8 December 2026 while answering a review of an extension proposal: E3 challenges were final, which let a spender challenge his own escrow (§9). Both the prototype and the independent Go implementation followed the 8.4.5 text, so their agreement could not reveal it; the existing challenge tests only had owners challenging thieves. 8.5 also requires every carrier input of a committed transaction to carry only its signature (§8), and adds four rejection reasons (§17). Under 8.5 the prototype passes 128 tests and catches all 60 rule mutations in `mutate_es8.py`; the model passes 102 tests and catches all 33 in `mutate_es.py`. **Revision 8.5.2 (17 December 2026) changes two rules, after Faycal's review of the per-pair draft (Delving 3637/27).** Anyone can anchor a leaf, not only U's owner. Before 8.5.2, someone who held an owner's signed rescue before T could anchor a second leaf over it. In that leaf, a carrier prevout was declared paying the owner's post-quantum destination, and that destination was listed as carrier change. The challenge was then valid, and the owner's output went to fee (reproduced: 90,300 to fee, racing the owner's own leaf). The holder could also use a U signature that commits less than the whole transaction (NONE, SINGLE or ANYONECANPAY, which Taproot allows) to write outputs of its own. Two rules close this. (1) **In a challenge, each carrier of the committed transaction must have a signature that verifies against its declared prevout,** read as data, after the anchor check (`CHAL.CARRIER_SIGNATURE`). Carriers sign the BIP341 default hash, which commits every prevout, so a declared prevout other than the one signed fails. (2) **In E1 and E3 evidence, spent directly or presented in a challenge, U must be signed SIGHASH\_ALL** (`EV.U_SIGHASH`). In the prototype this matters only for Taproot, since the legacy and segwit v0 verifiers accept ALL alone. The 30 scenarios of 8.5.1 are byte-identical, and two are added. The prototype passes 156 tests and catches all 68 mutations. **Revision 8.5.1 (16 December 2026) changes one rule.** An escrow's destination D\_s may not have escrow form (`DESC.DEST_ESCROW_FORM`). This is checked when an E5 or E3 entry creates an escrow (§7) and on the committed descriptor CD in an E3 challenge (§8). Before 8.5.1 the text and the prototype disagreed. §4 allows an escrow-form output in only two ways, but §9's matching let a settlement to such a D\_s through, so the settlement created an escrow-form output that names nothing. No value moved to the wrong party, but an implementation following §4 literally would have rejected a settlement that the prototype accepted. The review of a draft extension found it. No 8.5 vector used such a D\_s: the 29 scenarios are byte-identical, and one scenario is added. After 8.5 the prototype also builds and validates bare P2PK inputs (33- and 65-byte keys), which this document already counted as elliptic-curve inputs (§1); with ten test cases and three mutations for them it passes 138 tests and catches all 63 mutations. Six tests of a reorg that removes, replaces or moves the canary were added later, bringing the total to 144; they change no rule (§12). Revision 8.5.1 adds three tests and two mutations: 147 tests, all 65 mutations caught. No rule or vector changes.

## 0. Authority and superseded rules

This document is the sole normative definition of the byte-level rules, including the leaf (§3), the evidence grammar (§6), validation (§7–§8) and output matching (§9). "Phase 4 replacement: evidence-graded settlement" defines the settlement classes and rules ES0–ES8 and defers to this document wherever both speak. Where text, code and vectors disagree, this document governs and the disagreement is a bug. The following earlier rules are **superseded** and must not be implemented:

- Evidence appended to the witness of the input spending U (revision 5): would split the chain (§2).
- A leaf over the committed form alone (revisions 6–7): replaced by the leaf binding prevouts and the change list (§3).
- Carrier change inferred from output scripts, with or without a value cap (revision 7): replaced by the committed change list (§9).
- A committed transaction with exactly one input, the escrowed outpoint (O4, specification revisions 4 and earlier): replaced by U plus carrier inputs (§8).
- A zeroed commit\_h field (specification revision 3): replaced by the declared bound (§4). Also superseded: accepting an outer anchor position with unused bits (before revision 8.3); it is now invalid (§5). Also superseded: reading the unnamed-escrow-output rule as limited to post-trigger spends of U (revision 8.3 left it open); it applies to every transaction (§4). Also superseded: paying an E3 challenge's escrow output as a plain output to its D\_s (revision 8.4.5 and earlier); it is now a 0x13 re-escrow (§9).

## 1. Names

- **U**: the original elliptic-curve coin being spent after the trigger.
- **E**: an escrow output created by a spend of U that is escrowed (classes E3 and E5).
- **Carrier**: an input spending a post-quantum output (class E0) in the same transaction. Its witness holds the **evidence bundle** for every elliptic-curve input of the transaction. The prototype uses a stand-in for the post-quantum type (a version-4 program checked with a BIP340 signature); it is not a proposal for that scheme.
- **Elliptic-curve input** (stated in revision 8.4.5; output-type wording updated for Waystone): an input spending an output of a type that exists before this soft fork and is signed with secp256k1 (P2PK, P2PKH, P2SH, P2WPKH, P2WSH, P2TR). Outputs of the new post-quantum type are never elliptic-curve inputs, whichever key types their leaf uses. A carrier must spend that type through a leaf that runs an authorizing post-quantum check: a SHRINCS key, alone or in a hybrid key type that includes SHRINCS, whose SHRINCS signature signs this transaction under a key the script fixes, with a result the script depends on. A spend whose checks use only elliptic-curve key types (P-521, or secp256k1 with P-521) cannot carry a bundle. The prototype's `is_ec` implements the input classification for the script types listed under Script subset. It does not implement Waystone's key-type prefixes or check that a real carrier leaf runs a SHRINCS-containing check; its carrier is a stand-in.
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

**The leaf (revision 8)** binds three things fixed when it is anchored. Whoever anchors fixes them, and that need not be U's owner (revision 8.5.2):

`leaf = TaggedHash("ES/commit", committed_form || prevouts || change_list)`

- `prevouts`: compact count, then for every input in input order its amount (8 bytes, little-endian) and scriptPubKey (compact + bytes).
- `change_list`: compact count, then the index (compact) of each carrier-change output, strictly increasing.

When an E1 or E3 bundle spends U directly, the node rebuilds the leaf from the real prevouts in its UTXO set and the change list in the payload. In a challenge, the presenter supplies both, and they must reproduce the anchored leaf, so a presenter cannot substitute prevouts or relabel outputs. The leaf does not show who anchored it, though. Someone holding the owner's signed transaction can anchor a second leaf with other declared prevouts. Revision 8.5.2 therefore checks each carrier's signature against its declared prevout (§8).

## 4. Escrow output E and its descriptor

E's scriptPubKey is `OP_3 PUSH32 <TaggedHash("ES/escrow", descriptor)>`. The descriptor is rebuilt by the node when E is created and carried in E's witness when E is spent; it must hash to E's program.

| Field | Encoding |
| --- | --- |
| U: txid | 32 bytes, internal byte order |
| U: output index | 4 bytes, little-endian |
| U: amount | 8 bytes, little-endian |
| U: scriptPubKey | compact size + bytes |
| Class | 1 byte: 0x03 for E3, 0x05 for E5, 0x13 for a re-escrow (revision 8.5) |
| Spender's destination D\_s | compact size + bytes; may not have escrow form (`DESC.DEST_ESCROW_FORM`, revision 8.5.1) |
| Declared commitment bound commit\_h | 4 bytes, little-endian; 0 for E5, non-zero for E3 and re-escrows |
| Settlement height s | Class 0x13 only: 4 bytes, little-endian. Absent for 0x03 and 0x05 |

Compact sizes must be canonical in every field; trailing bytes are invalid; E's value equals U's amount. A 0x03 or 0x05 descriptor ends after commit\_h; a 0x13 descriptor ends after s. A 0x13 descriptor with commit\_h 0 is invalid (`DESC.E13_BOUND`). An escrow's settlement height is e + W for classes 0x03 and 0x05, where e is its creation height (§7), and the stored s for class 0x13. **A 0x13 escrow is created only by an E3 challenge (§9) and is otherwise treated as an E3 escrow** with its own bound and destination.

**Escrow-form outputs must be accounted for, in every transaction (revisions 8.4 and 8.5).** After activation, an output whose scriptPubKey is `OP_3 PUSH32 <32 bytes>` is valid only if (a) an E3 or E5 entry in the same transaction's bundle names it by out\_index and it matches that entry's rebuilt descriptor (§7), or (b) it is consumed in output matching (§9) by the exact 0x13 required pair that one of the transaction's challenge inputs requires (§8). These are the only two ways: an escrow-form output that is neither named by a bundle entry nor consumed by a 0x13 required pair makes the transaction invalid (`ALLOC.UNNAMED_ESCROW_OUTPUT`), whatever kind of transaction it is. A challenge input is not itself an elliptic-curve input and carries its evidence in the escrow witness; the transaction containing it may separately contain elliptic-curve inputs, in which case the ordinary bundle rules apply to them. A 0x13 output is valid only through (b). A settlement pays D\_s, which never has escrow form (revision 8.5.1), so a settlement cannot create an escrow-form output either. A settlement requires no 0x13 pair, and a transaction before the trigger can carry no bundle and spends no escrow, so neither can create an escrow-form output. Without this rule anyone could fund an escrow-form output whose descriptor names someone else's coin; no value moves, but wallets and monitors would see escrows that the coin's spend never created, and nodes reading the rule differently would split. Scenarios `unnamed_escrow_output: *` test four transaction kinds. The rule applies to the transaction being validated, not to a transaction carried inside evidence: an E3 challenge's committed transaction contains an escrow output by design, named by the bundle that was removed to form it (§3, §8). A committed transaction is never validated as a transaction in its own right. Its single class 0x03 escrow output is authenticated instead by the challenge checks in §8: the supplied descriptor CD must hash to that output's program, and the committed transaction's leaf must be anchored. In this document and the vectors, activation is at height 0: every height of a scenario is after activation, and the trigger (§7) is the only height at which rules change (revision 8.4.1).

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
| 0x11 | Settlement at or after the escrow's settlement height | E's descriptor (compact + bytes) |

**Malleability.** No signature covers the bundle or the escrow evidence. A relayer can alter them, which changes the wtxid but not the txid. By the rules above, an alteration either makes the transaction invalid (the rebuilt escrow descriptor or the evidence-fixed outputs no longer match; the tests cover these cases) or leaves it equivalent (another valid anchor for the same commitment, since priority comes from the declared bound, not the anchor; tested by test\_batch\_with\_a\_duplicated\_leaf\_proves\_both\_positions, where two proofs of one leaf are both accepted). A copied or altered challenge still pays the destinations its evidence fixes.

## 7. Validation of a transaction spending U after the trigger

**The trigger and heights, exactly (revision 8.3).** Parameters are T or d, W and k. T is either a fixed height or, if none is fixed, the height of the first header on the active chain that carries the canary, plus d; until such a header exists there is no trigger. A transaction in a block at height h is after the trigger when a trigger exists and h ≥ T. In what follows, a is an anchor's height, e is the height at which E was created (its coin height in the UTXO set), and bound is a declared commit\_h. **Heights are plain integers (revision 8.4):** no comparison wraps around, so a ≤ h − k means a + k ≤ h, and an implementation using unsigned types must not compute h − k when h < k. If the first canary height plus d exceeds 2³² − 1, there is no trigger (scenario `trigger_beyond_32_bits`).

- E1 evidence: a < T.
- E3 evidence spending U at height h: T ≤ a ≤ bound and a ≤ h − k ("at least k blocks deep").
- **Settlement height (revision 8.5).** For an escrow of class 0x03 or 0x05 created at height e, s = e + W. For a class 0x13 escrow, s is the value in its descriptor, which was checked when it was created (§8). Settlement of E at height h: h ≥ s. A challenge of E at height h, with any evidence: h < s. A challenge and a settlement of the same escrow are never both valid at one height.
- **Eligibility of E3 evidence.** Against an escrow of class 0x03 or 0x13: the challenger's bound < the escrow's bound. Against an escrow of class 0x05: the challenger's bound ≤ e − k. A 0x13 descended from a 0x05 escrow is compared by bound only; the k-block rule is not reapplied, because its own bound already satisfied it. **Equal bounds cannot challenge each other**, so between two commitments with the same bound the first challenge to confirm stands. In a challenge, evidence anchored at or above T (or when there is no trigger) is E3 and must satisfy a ≤ its own bound; evidence anchored below T is E1.
- **Height range.** Every encoded height field, including commit\_h and the stored settlement height s of class 0x13, is an unsigned 32-bit integer. A settlement height derived for class 0x03 or 0x05 (e + W) is computed with integers wide enough not to overflow, as all height arithmetic here already is. If that derived s exceeds 2³² − 1, no 0x13 descriptor can record it, so an E3 challenge of that escrow is invalid (`ALLOC.REESCROW_HEIGHT_RANGE`); E1 and E2 challenges and settlement remain valid under the ordinary height rules, using the full derived s. (At ten-minute blocks, 2³² blocks is about 81,000 years.)

1. Every carrier's signature must verify. Collect the one bundle.
2. Validate each elliptic-curve input's own witness or scriptSig with its unchanged signature hash.
3. Per entry: E1 (anchor below T, for the transaction's leaf: U may fund outputs and fees; U signed SIGHASH\_ALL, revision 8.5.2); E3 (U signed SIGHASH\_ALL, revision 8.5.2; anchor at or above T, at or below the declared bound, at least k blocks deep; the node rebuilds E's descriptor from U, class 0x03, D\_s and commit\_h, and the output at out\_index must match); E5 (as E3 without anchor, class 0x05, commit\_h 0). For both, D\_s may not have escrow form (`DESC.DEST_ESCROW_FORM`, revision 8.5.1).
4. Across the transaction: no two entries name the same out\_index; no escrow output exists that no entry names (this applies to every transaction, §4); escrowed inputs fund no fee (ES4).

## 8. Validation of a spend of E

1. E's descriptor must hash to E's program. Compute E's settlement height s (§7).
2. **Settlement** only at height h ≥ s, paying E's amount to D\_s.
3. **Challenge** only at height h < s:
   - The committed transaction must spend **U**, as recorded in E's descriptor, exactly once, and every other input must be a carrier (its prevout, supplied in the evidence and bound by the anchored leaf, must be a post-quantum output). A committed transaction spending E, another elliptic-curve coin, or U twice is invalid evidence.
   - It must carry no bundle: **every input of the committed transaction other than U must have exactly one witness item** (its signature), which is the form the committed form (§3) gives every carrier (`CHAL.HAS_BUNDLE`). A bundle, or any extra item, in any position fails this check (revision 8.5; before, only a bundle in the second position was checked, and an item elsewhere already failed the anchor check because it changes the leaf, so this changes no outcome, only the reason). U's signature must verify against U's prevout from the descriptor (and, for Taproot, against the supplied carrier prevouts, which BIP341 commits to; tested by test\_taproot\_u\_challenge\_with\_forged\_prevout\_fails\_twice), and its hash type must be SIGHASH\_ALL (`EV.U_SIGHASH`, revision 8.5.2). Its leaf must be anchored. **After the anchor check, each carrier's signature must verify against its declared prevout,** as data, with the BIP341 default hash over the committed transaction and all declared prevouts (`CHAL.CARRIER_SIGNATURE`, revision 8.5.2). The carrier need not exist, but whoever anchored the leaf cannot declare a prevout its key did not sign. The check comes after the anchor check, so a presenter's forged prevout still fails at the leaf (`ANCHOR.LEAF_MISMATCH`), as before 8.5.2.
   - **Anchor below T: E1.** The committed transaction may have no escrow output, and no descriptor is allowed (`CHAL.E1_ESCROW`).
   - **Anchor at or above T: E3.** In this order (revision 8.5):
     1. After removing the change-list outputs, exactly one remaining committed output has escrow form; the evidence supplies its descriptor CD, which must parse as class 0x03 and whose program must equal that output's scriptPubKey byte for byte (`CHAL.E3_DESCRIPTOR`). CD's D\_s may not have escrow form (`DESC.DEST_ESCROW_FORM`, revision 8.5.1): the committed transaction is never validated itself, and the 0x13 re-escrow would settle to that D\_s. A committed transaction cannot contain a 0x13, because only an E3 bundle entry can name an escrow output in it, and that entry creates class 0x03 (§4).
     2. The anchor must be at or below CD's bound (`CHAL.E3_ABOVE_BOUND`).
     3. **CD's four U fields (txid, output index, amount, scriptPubKey) must each equal E's** (`CHAL.E3_U_MISMATCH`). E's fields are authenticated by a chain the node checked itself: when a spend of U created an escrow of class 0x03 or 0x05, the node rebuilt its descriptor from U's actual UTXO entry (outpoint, amount, scriptPubKey) and required the output's program to commit to it (§7); when a challenge created a 0x13, the node built its descriptor from its parent's already-authenticated U fields (step 7); and step 1 of this list requires E's descriptor to hash to E's program. So E's U fields are always U's real UTXO data, never values a presenter supplied.
     4. CD's bound must be eligible against E (§7) (`CHAL.E3_NOT_OLDER`, `CHAL.E3_NOT_K_OLDER`).
     5. **The committed escrow output's value must equal E's U amount** (`CHAL.E3_ESCROW_VALUE`).
     6. s must not exceed 2³² − 1 (`ALLOC.REESCROW_HEIGHT_RANGE`).
     7. Build the re-escrow descriptor RD from E's U fields, class 0x13, CD's D\_s, CD's bound and s. The output this evidence requires in place of the committed escrow output is (E's U amount, `OP_3 PUSH32 <TaggedHash("ES/escrow", RD)>`) (§9).

## 9. Value allocation

- **E funds only the outputs its evidence fixes**: the committed transaction's outputs, **minus carrier change** (the outputs the committed change list names), with the committed escrow output of E3 evidence replaced by the re-escrow output §8 requires (E's U amount, paid to RD's program; revision 8.5). Their sum may not exceed E's value; the difference is fee. For E3 evidence the re-escrow alone takes E's whole value, so E pays no fee and the challenge's fee comes from its other inputs (ES4).
- **Fee, exactly (revision 8.4):** each escrow's surplus (its value minus its evidence-fixed outputs) can fund no other output and goes to fee; the transaction's fee is the sum of its inputs minus the sum of its outputs.
- **Every other output is funded by the transaction's carrier and other E0, E1 or E2 inputs.** Another escrow spent in the same transaction funds only its own evidence-fixed outputs.
- Each output is matched once.

Worked example with two escrows and a sponsor (`test_two_escrows_and_a_sponsor_every_satoshi_once`): one challenge spends E₁ (challenged with a rescue paying 60,000 and 39,000, so 1,000 surplus) and E₂ (challenged with an E3 commitment paying 100,000 to the owner), plus a 10,000 carrier. Outputs: 60,000, 39,000, 100,000 and 8,000 carrier change. Fee 3,000: 1,000 from E₁ and 2,000 from the carrier. Rejected: one 100,000 output serving both needs, carrier change taking E₁'s surplus, value moved between committed outputs, and a transaction where one of the two evidence packages is invalid.

**Output matching, exactly (revisions 8.1 and 8.5).** The node builds one list of required outputs: for each escrow input, in input order, the (value, scriptPubKey) pairs its evidence fixes (a settlement fixes one; a challenge fixes the committed transaction's outputs not in its change list, in their committed order, with the committed escrow output of E3 evidence replaced by its 0x13 pair). It first removes the transaction's own bundle-named escrow outputs, each matched to the input whose bundle entry names it. Then, for each required pair in list order, including 0x13 pairs, it takes the lowest-index remaining output whose value and scriptPubKey are both exactly equal, and removes it; if none remains, the transaction is invalid (`ALLOC.MISSING_OUTPUT`). Any escrow-form output left after matching makes the transaction invalid (`ALLOC.UNNAMED_ESCROW_OUTPUT`, §4). Matching removes the outputs it consumes before this check. That is why no required pair may have escrow form except a 0x13 pair: a settlement's D\_s cannot (revision 8.5.1), and E1 evidence contains no escrow output (§8). When one transaction challenges several escrows with E3 evidence, each RD contains its own U outpoint, so two re-escrow pairs never have the same scriptPubKey, and the matching assigns each to exactly the input whose evidence required it. Each output is matched at most once; outputs are never merged or split; output order in the challenge is free. Because a match requires exact equality, outputs with identical value and script are interchangeable, so the result does not depend on which one is taken and nodes never solve an allocation problem. Every output left unmatched is funded by the transaction's non-escrowed inputs. Two escrows whose evidence fixes byte-identical outputs need one output each (`test_byte_identical_outputs_from_two_escrows_each_need_their_own`).

**Carrier change is listed, not inferred (revision 8).** Revision 7 treated any output paying a carrier's script as carrier change. That failed in two ways. An owner paying a real destination that happened to equal a carrier's script lost it to fee whenever the total stayed under the cap (the reviewer's 5,000 + 5,000 case). Worse, the carrier prevouts in a challenge were supplied by the presenter and authenticated by nothing unless U was Taproot, so **anyone presenting the owner's evidence, including the thief or a miner rewriting the owner's challenge, could claim a carrier's script equalled the owner's post-quantum destination and an inflated amount.** The destination was then dropped as change: in the prototype, a rescue paying 60,000 to the owner's new address was accepted with a 51,300 fee instead of 1,000. Now the change list is part of the leaf: each listed index must be in range and strictly increasing, each listed output must pay a carrier's script, and their total may not exceed the carriers' value. Every unlisted output is funded by U, whatever its script. A presenter cannot alter the list or the prevouts without missing the anchored leaf (`test_forged_carrier_prevout_cannot_turn_a_destination_into_fee`, `test_reviewer_collision_destination_on_carrier_script_is_reproduced`). An owner whose own wallet lists a destination as change loses that value to fee; that is an owner mistake that nobody else can cause. The same list rules apply to a direct E1 or E3 spend, so an anchored leaf is valid evidence in both places or in neither.

**What the anchor proves, and what it does not.** (1) U's owner signed the committed transaction: proven, by U's signature checked against U's prevout from E's descriptor, signed SIGHASH\_ALL so that the whole transaction is the owner's (revision 8.5.2). (2) These prevouts and this change list were declared at anchor time: proven, by the leaf. The leaf does not prove that the owner declared them, since anyone can anchor. From revision 8.5.2, each carrier's signature proves that its key signed over these prevouts, so a declared prevout cannot be invented. Before 8.5.2 this item said "the owner declared", which was wrong. (3) The carriers existed as UTXOs at the anchor height, or are still unspent at the challenge: **not proven, and not needed.** Allocation uses U's amount, which the node authenticates through E's descriptor, and the carriers' declared values only for the change cap. A historical carrier may have been spent since, and a different sponsor may pay for the challenge (`test_historical_carriers_need_not_exist_and_a_different_sponsor_pays`). The commitment is evidence of the owner's intent, not a promise that the committed transaction could still be broadcast.

## 10. Walkthroughs

`es8_vectors.json` holds two complete walkthroughs as serialized objects.

**E3, U to E to challenge:** Alice's committed transaction (spends U and her carrier; bound 100), Bob's E3 spend (spends U and his carrier, with the bundle in its witness; bound 101; creates E), E's descriptor, and Alice's challenge spending E.

**E1, a rescue with a fee:** the rescue committed at height 10 (spends U and Alice's carrier; pays 60,000 to her destination and 39,000 change, 1,000 fee from U, plus carrier change), Bob's spend creating E, and the rescue challenge, which reproduces the 60,000 and 39,000 outputs, drops the carrier change, and leaves 1,000 fee from E.

**E3 re-escrow (revision 8.5), `walkthrough_85_self_challenge`:** a thief's E5 spend creating E; his own E3 challenge creating a 0x13 with s = e + W; his second challenge with a lower bound creating another 0x13 with the same s; and the owner's pre-signed rescue (E1) reclaiming it, which is final. The E3 walkthrough above now also records Alice's 0x13 re-escrow and its settlement at s.

Each scenario vector records the transaction, txid, committed form, leaf, result and whether pre-fork rules accept it. The file also holds the batching vectors of §5. Two runs produce byte-identical files.

## 11. Signature hashes

All unchanged. Taproot key-path inputs accept every BIP341 hash type; segwit v0 inputs are built with SIGHASH\_ALL in the prototype, and legacy P2PKH and bare P2PK inputs with SIGHASH\_ALL or, from the per-pair draft (§19), SIGHASH\_SINGLE|SIGHASH\_ANYONECANPAY; and the legacy signature hash implementation reproduces all of Core's sighash vectors across hash types. In E1 or E3 evidence U must be signed SIGHASH\_ALL whatever its type (revision 8.5.2); 0x83 is accepted only in per-pair evidence (§19). The committed form covers the whole transaction whatever the signatures commit to.

## 12. Wallet guidance on declared bounds

The declared bound, not the anchor height, decides priority between E3 commitments. A wallet should declare the tightest bound it can meet: the next block or two. A loose bound buys nothing and can lose to a later but tighter commitment. In the reviewer's example, Alice anchors first at height 101 but declares 120; Bob anchors at 105 and declares 106. Bob's bound is lower, so Bob's commitment wins even though Alice's was anchored earlier (`test_reviewer_bound_example_anchored_first_but_loses`). A wallet should monitor its commitment until it is anchored at or below its bound; if the bound passes first, the commitment is useless, and the wallet re-signs with a new bound rather than waiting.

A wallet must keep every signed commitment it has anchored or tried to anchor, with its prevouts, change list and anchor proof, until one is anchored within its bound on the active chain and the coin is settled. Re-signing with a new bound produces a different committed transaction and leaf; the wallet must not discard the old one, because a reorg can change which commitment is anchored and usable. It must list as change only the outputs it pays back to its own carriers.

**Watch the active escrow, not the first one (revision 8.5).** An E3 challenge moves a coin into a new escrow with a new outpoint and the same settlement height. A pending challenge that spends the old escrow becomes invalid when that happens. A wallet or watchtower must follow the coin to its active escrow and rebuild and rebroadcast its challenge against that outpoint. Rebuilding is more than changing the spent outpoint: the wallet must supply the new escrow's descriptor, check that its evidence is still eligible against the new escrow's bound (an E3 commitment that was lower than the old bound may not be lower than the new one), and rebuild the sponsor and carrier inputs so that the transaction again meets every allocation and fee rule. It should challenge as soon as an escrow of its coin appears: an E1 or E2 challenge ends the process, and a challenge with the lowest bound cannot be displaced by any other commitment.

**Near a canary trigger.** When T is set by the canary (§7), a reorg that removes or replaces the first canary header moves T. A spend whose form is right for one T can then be invalid on the new active chain: a bundled spend confirmed at a height h ≥ T becomes invalid if T moves above h, and an ordinary spend at h < T becomes invalid if T moves to h or below. This changes no rule, since classification already follows the active chain. It does mean a wallet should not treat a bundled spend, or an escrow it created, as settled until the first canary header is buried deeper than any reorg it expects. Until then it should keep both forms of the spend signed and rebroadcast whichever one is valid on the active chain. For an E1 rescue the two forms differ only by the bundle: without it, the transaction is its committed form (§3), a valid ordinary spend before T with the same signatures. For an E5 or E3 spend the two forms pay different outputs (an escrow, or the destination directly), so they are two transactions, each signed separately. Bruce (bruce-104) found this in a model of a reorg that moved T from 4 to 6.

**What the rules guarantee, and what they do not.** If an owner's E1 or E2 challenge, or her challenge with the lowest eligible bound, confirms before the settlement height s, she decides where the coin goes. If it is censored until s, the active escrow settles to whatever destination it then carries. Between equal bounds, the first challenge to confirm stands. Monitoring and rebroadcasting reduce the operational risk; they cannot guarantee inclusion before s. A spender with several commitments can re-escrow repeatedly, each time with a lower bound, forcing the owner to rebuild her challenge; it costs him a fee and an anchored commitment per step, and cannot move s or pass a lower bound or pre-trigger evidence that confirms before s.

**Recipients (revision 8.5).** After the trigger, a payment funded by an elliptic-curve input is final when it confirms only if that input carries E1 or E2 evidence. Otherwise the payment is an escrow output (`OP_3 PUSH32`), and it is pending until it settles at or after its settlement height s: until then a challenge can redirect it, and an E3 challenge moves it into a re-escrow with the same s. A recipient's wallet should show such an output as pending and credit the payment only when the escrow settles to the recipient's destination. A recipient that does not enforce these rules can accept a coin that a challenge later takes back.

## 13. Real-node check

`realnode_check.py` runs an unmodified Bitcoin Core v32.1 node on regtest, funds real P2WPKH, legacy P2PKH and carrier coins, builds each transaction with `es8.py` from those coins, validates it under the new rules against the node's real headers, and mines it with `generateblock`, which applies consensus checks but not relay policy.

| Step | New rules | Unmodified Core |
| --- | --- | --- |
| Revision 5 layout (extra item in a P2WPKH witness) | not applicable | rejected: witness program hash mismatch |
| Commitment transactions (OP\_RETURN leaf), three | accepted | accepted |
| Bob's E3 spend of U, with the bundle on his carrier, creating E | accepted | accepted |
| Alice's E3 challenge spending E, paying a 0x13 re-escrow with E's settlement height (8.5) | accepted | accepted |
| The re-escrow settled one block before that height (not mined) | rejected: settlement before W | not submitted |
| The re-escrow settled at that height (8.5) | accepted | accepted |
| E5 theft of a legacy P2PKH coin (scriptSig untouched) | accepted | accepted |
| Settlement of the E5 escrow after W | accepted | accepted |
| Pre-trigger rescue broadcast after T, with an E1 bundle | accepted | accepted |
| Revision 8: Alice's challenge with a forged carrier prevout (not mined) | rejected: misses the anchored leaf | not submitted |
| Revision 8.4: a carrier-only transaction creating an unnamed escrow-form output | rejected: `ALLOC.UNNAMED_ESCROW_OUTPUT` | accepted |
| Revision 8.5.1: an E5 escrow whose destination has escrow form | rejected: `DESC.DEST_ESCROW_FORM` | accepted |

This confirms on a real node what §2 derives from the source: the carrier layout is invisible to nodes without the fork, and the revision 5 layout would have split the chain. The revision 8.4 and 8.5.1 steps show that those rules only tighten: unmodified nodes accept what they reject, so they are soft-fork rules like the others. Revision 8.5.2 only refuses transactions: a challenge whose committed carrier's signature does not verify against its declared prevout (`CHAL.CARRIER_SIGNATURE`), and whole-transaction evidence whose U is not signed SIGHASH\_ALL (`EV.U_SIGHASH`). Every accepted step here meets both rules. The forged-prevout step above fails earlier, at the anchor check, so it does not exercise the carrier-signature rule; the vectors pin both refusals, and on the per-pair branch the real-node pair check also mines one case of each (§19). It shows only that the tested transactions are valid in blocks under an unmodified node's consensus rules. It does not show that they would be relayed (escrow spends and carriers use witness versions that relay policy treats as non-standard), that package relay works for sponsored challenges, that miners would include them, or that the design is ready to deploy. Results are in `realnode_results.json`, from revision 8.5.2, run on 17 December 2026, on a fresh Google Cloud VM (e2-standard-2, Ubuntu 24.04) against the official Bitcoin Core v32.1.0 tarball checked against its `SHA256SUMS`. The 0x13 re-escrow outputs are witness version 3 outputs, which nodes without the fork accept as unknown witness versions; the node mined the challenge that creates one and the settlement that spends it. The revision 8.4 run gave the same verdicts on the steps the two have in common.

## 14. Deployment gate: the post-quantum carrier interface

The carrier depends on the real post-quantum output type giving its witness an **unsigned extension slot**: one witness item, after the signature, that the type's own rules ignore and that no signature covers. The prototype's stand-in has one. If the chosen output type (for example BIP-360 P2MR) does not, the bundle has no place a pre-fork node will accept, and this design cannot deploy as specified. Settlement therefore cannot activate before that output type defines the slot, with its size limit and its exclusion from the signature hash. Agreeing that with the output type's authors is a precondition, not a detail, and comes before a Core implementation. Revision 8 keeps the requirement to the slot alone: because the leaf binds the prevouts, challenges do not verify carrier signatures, so the output type's signature hash need not commit to other inputs' prevouts for this design.

**The expected carrier type (revision 8.4.5; updated for Waystone).** The output-type design ten Bitcoin developers proposed on 8 December 2026, revised on 17 December 2026 as Waystone, is the expected carrier type: a P2MR output (as in BIP-360) with one leaf type whose semantics match BIP-342, where each public key carries a prefix byte selecting P-521, SHRINCS or a hybrid of the two, each optionally with secp256k1 added. In such a leaf, a carrier can place the bundle in an element of the initial witness stack and remove it with `OP_DROP` before the signature check. Under the BIP-342 baseline rules that fails for a bundle over 520 bytes, because the element limit is checked on the initial witness stack before the script runs. The CHECKSIGMUX draft that Waystone links for its key prefixes (leaf version 0xc2, at commit 81bcdb2) raises the limit to 6,000 bytes for elements of the initial stack and for pushes, and at that commit restricts no opcode. Later discussion (Delving topic 3128; SHRINCS issue #110) proposed a different approach, making the opcodes that copy elements reject large ones while large witness elements can still be consumed; `OP_DROP` consumes without copying. Neither establishes which rules Waystone will adopt: its authors need to say whether a non-signature initial item may exceed 520 bytes, whether `OP_DROP` may remove it, and what maximum applies. Under the 6,000-byte limit the whole bundle, one element, must fit in 6,000 bytes. Encoded with its framing, an E5 entry with a 34-byte destination takes 42 bytes, and an E1 or E3 entry about 500 to 1,200 bytes with a minimal commitment transaction, a 12-level block branch and an inner path of 0 to 20 levels, so a bundle holds about 140 E5 entries but only 5 to 10 E1 or E3 entries. These are estimates, not a maximum: §5–§6 set none, and a long change list, a deep inner path or a large commitment transaction can make even one entry exceed the limit. ES8 must therefore set a maximum bundle size that fits, or specify another way to carry larger bundles (§15). This concerns the carrier bundle only: escrow evidence is the sole witness item of the escrow input, parsed under §8, and is not on the carrier's stack. Nothing in §2–§13 changes.

## 15. Not yet covered

E2 and PACT challenges (waiting for the post-quantum scheme); a challenge kind for a proof of a hash preimage behind the private key (SPEC_ES Tier 4, no encoding reserved), which would ride in the escrow witness, outside the carrier's size limit, but whose verification time, 87 ms per proof in one published benchmark, would need a consensus budget; Taproot script path; segwit v0 sighash modes other than SIGHASH\_ALL; relay policy for carriers and bundles, including package relay for owners who need a sponsor; and the bundle size limit: if the carrier's element limit is 6,000 bytes, as in CHECKSIGMUX, a bundle must fit in it (about 140 E5 entries or 5 to 10 E1 or E3 entries per transaction, §14), but §5–§6 set no maximum, so ES8 needs either a maximum bundle size or a way for a bundle to span several witness items, which would be a rule change. A second implementation, in Go, written without this code from this document and `VECTORS.md`, reproduces every revision 8.5.2 vector (§0 status, §16, `DIFFERENTIAL.md`; the code is on the branch `draft/per-pair-e1`, with its provenance in `independent_go/PROVENANCE.md`).

## 16. Acceptance list for a second implementation

**Results so far.** For revision 8.5.2 (17 December 2026), the Go implementation below, updated from the 8.5.2 text in stages and still without access to the prototype, reproduces all 83 attempts in 32 scenarios with matching outcomes, fees and single-violation reasons, both walkthroughs and all seven must-reproduce entries: 739 checks, none failing. In a differential round of 47,061 mutated rows of the 8.5.2 vectors it agreed with the prototype on every outcome and fee (`DIFFERENTIAL.md`, round 3). Its code and provenance are on the branch `draft/per-pair-e1`, because it also implements the per-pair draft (§19); after delivering it, its author was shown prototype code by mistake, so later work by that author does not count as independent (`independent_go/PROVENANCE.md`). **Earlier, for revision 8.4,** the same implementation met this list: in Go, written from this document and `VECTORS.md` with no access to the prototype, by a separate AI model and not reviewed by a person (`independent_go/PROVENANCE.md`). It reproduces every static vector, all 59 attempts in 26 scenarios with matching outcomes, fees and single-violation reasons, and every must-reproduce entry: 681 of 681 checks. In a differential round of 33,453 mutated attempts it agreed with the prototype on every outcome and fee (`DIFFERENTIAL.md`). The criteria below stay in force for any further implementation. For 8.5 they include the scenarios whose names begin `8.5`, `walkthrough_85_self_challenge`, and these invariants: along any chain of re-escrows descended from one escrow, s never changes, each bound is strictly lower than the one before and at least T, every escrow holds exactly U's amount, the chain ends only by an E1 or E2 challenge or by settlement at height ≥ s, and every re-escrow output is exactly the pair §8 step 7 requires. For bare P2PK inputs, added to the prototype after 8.5, the list also requires at least one positive and one negative vector for each key encoding: compressed and uncompressed E5 spend and settlement, an E1 rescue, an E3 commitment and challenge, and an invalid signature and sighash type. These vectors are not yet in `es8_vectors.json`; they are to be added before the next independent implementation is tested.

The second implementation is written from this document alone, without access to `es8.py`. It passes when it meets the criteria in `VECTORS.md`: every static vector byte for byte, and every attempt in every replayable scenario of `es8_vectors.json` with the same outcome and fee. Every rejection must name its reason (§17); for attempts marked `single_violation`, the reason must match.

| Test family | Required demonstration |
| --- | --- |
| Commitment reconstruction | Identical leaf bytes from the written rules (`leaf_preimage`, walkthroughs) |
| Prevout binding | No forged carrier amount or script accepted, for legacy, segwit v0 and Taproot U |
| Change-list binding | No output reclassified after anchoring; empty list handled |
| Output allocation | Exact, unique matching across several escrows, including byte-identical outputs |
| Carrier selection | Invalid lowest-index carrier means failure; no fallback |
| Batching | All odd, even and duplicate-leaf vectors reproduce; unused position bits rejected |
| Evidence is the owner's (8.5.2) | A second leaf over the owner's rescue, relabelling the destination as change, is rejected with `CHAL.CARRIER_SIGNATURE`, while the owner's own leaf succeeds; a Taproot U signed ALL\|ANYONECANPAY in an E1 rescue, and one signed NONE in a challenge, are rejected with `EV.U_SIGHASH` |
| Escrow destinations (8.5.1) | An E5 entry, an E3 entry and an E3 challenge's CD with an escrow-form D\_s are each rejected with `DESC.DEST_ESCROW_FORM` |
| Reorgs | Commitment, bound and trigger changes alter validity as specified. For a canary trigger, at least: the first canary header removed, replaced at the same height, moved later and moved earlier; an E3 commitment whose anchor falls below the new T, which is then E1 evidence containing an escrow output and is rejected (`CHAL.E1_ESCROW`), while a separate E1 rescue still succeeds; an escrow re-mined at a new height, with its settlement height and pending challenge following the active chain |
| Signature hashes | BIP143, all BIP341 key-path and all 500 Core legacy vectors reproduce |
| Old-node compatibility | Every accepted transaction also passes pre-fork rules |
| Malformed data | Every non-canonical, incomplete or trailing encoding rejected (scenarios `malformed_challenge_encodings`, `malformed_embedded_commitment_tx`) |
| Escrow-form outputs | An unnamed escrow-form output rejected in every transaction kind (scenarios `unnamed_escrow_output: *`) |
| Height arithmetic | A trigger beyond 2³² − 1 is no trigger (scenario `trigger_beyond_32_bits`) |
| Re-escrow (8.5) | A self-challenge re-escrows with the same s; lower bounds and pre-trigger evidence reclaim; boundary at s; value, U-field and naming checks (scenarios `8.5 *`) |

**Must reproduce, without exception:** the forged-prevout pair and the destination-collision triple in `must_reproduce`. These are the two attacks revision 8 claims to close.

**Mandatory adversarial families** (all present as replayable scenarios): forged carrier amount and script, separately and together; a destination sharing a carrier's script; several escrows with byte-identical required outputs; reordered outputs and duplicate-output attempts; empty, duplicate, unordered and out-of-range change lists; a Taproot U challenge with altered carrier prevouts; reorgs moving or removing a commitment anchor, moving the canary, removing E, and changing which commitment has the lower bound; every malformed-encoding vector.

**Freeze.** Revision 8.5 is a draft and is not frozen; it freezes when an independent implementation written from this document meets the 8.5 criteria and the real-node check has been repeated. Both were met on 17 December 2026 for revision 8.5.2 (the implementation is on `draft/per-pair-e1`; §13). Revision 8.4.5 was frozen and has been superseded because of the flaw 8.5 fixes. Revisions 8.1 to 8.4 clarify revision 8, and 8.4 settles an ambiguity rather than adding a feature; 8.4.1 to 8.4.5 change text only. One independent implementation has met every criterion in `VECTORS.md` for revision 8.4. Further implementations are welcome on the same terms: written from this document without reading `es8.py`. No new settlement classes or features until the frozen rules have had independent review.

## 17. Rejection reasons

Every rejection has a stable identifier, so two implementations can compare which rule fired, not only that a transaction failed. When a transaction breaks several rules, the order of checks may legitimately differ, so the reason must match only for vectors marked single_violation. Identifiers beginning PROTO are limits of the prototype, not rules. The order of checks is not normative. **Embedded data (revision 8.4):** a malformed transaction inside evidence (the commitment transaction of an anchor proof, or a challenge's committed transaction) is rejected with the `ENC.*` reason of its fault: `ENC.TRUNCATED`, `ENC.TRAILING` or `ENC.NONCANONICAL`; a path count larger than the bytes that follow is `ENC.TRUNCATED` (scenario `malformed_embedded_commitment_tx`).

| Reason ID | Rule broken |
| --- | --- |
| `ALLOC.ES4` | Outputs not fixed by evidence exceed the value of non-escrowed inputs (ES4) |
| `ALLOC.ESCROW_OUTPUT_MISMATCH` | Escrow output does not match its input's rebuilt descriptor (ES3) |
| `ALLOC.MISSING_OUTPUT` | An output fixed by evidence is missing (§9 matching) |
| `ALLOC.REESCROW_HEIGHT_RANGE` | E3 challenge of an escrow whose settlement height does not fit in 32 bits (8.5) |
| `ALLOC.UNNAMED_ESCROW_OUTPUT` | Escrow-form output neither named by a bundle entry nor consumed by a 0x13 required pair (§4) |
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
| `CHAL.E3_ESCROW_VALUE` | Committed escrow output of E3 evidence is not worth E's U amount (8.5) |
| `CHAL.E3_NOT_K_OLDER` | E3 challenge to an E5 escrow not k blocks older |
| `CHAL.E3_NOT_OLDER` | E3 challenge to an E3 escrow or re-escrow without a strictly lower bound |
| `CHAL.E3_U_MISMATCH` | Committed escrow descriptor's U fields differ from E's (8.5) |
| `CHAL.HAS_BUNDLE` | Committed transaction given with its bundle, or with any input other than U carrying more or less than one witness item (8.5) |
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
| `DESC.CLASS` | Unknown descriptor class (0x03, 0x05 and 0x13 are known) |
| `DESC.E13_BOUND` | Re-escrow descriptor without a bound (8.5) |
| `DESC.DEST_ESCROW_FORM` | An escrow's destination D\_s with escrow form (8.5.1) |
| `CHAL.CARRIER_SIGNATURE` | A committed transaction's carrier whose signature does not verify against its declared prevout (8.5.2) |
| `EV.U_SIGHASH` | U in E1 or E3 evidence not signed SIGHASH\_ALL (8.5.2) |
| `DESC.E3_BOUND` | E3 descriptor without a bound |
| `DESC.E5_BOUND` | E5 descriptor with a bound |
| `ENC.NONCANONICAL` | Non-canonical compact size |
| `ENC.TRAILING` | Trailing bytes |
| `ENC.TRUNCATED` | Truncated encoding |
| `ESCROW.DESCRIPTOR` | Descriptor does not hash to E's program, or the amount differs |
| `ESCROW.EARLY_SETTLEMENT` | Settlement before the escrow's settlement height |
| `ESCROW.LATE_CHALLENGE` | Challenge at or after the escrow's settlement height |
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
| `SIG.P2PK` | Invalid bare P2PK signature |
| `SIG.P2PK_SIGHASH` | Bare P2PK sighash type other than ALL or, from the per-pair draft, SINGLE\|ANYONECANPAY (prototype; §19) |
| `SIG.P2PK_WITNESS` | Witness on a bare P2PK input |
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

**Script subset.** Elliptic-curve inputs are validated with the unchanged Bitcoin rules for their type. The prototype implements P2WPKH with SIGHASH\_ALL, P2PKH and bare P2PK (33- or 65-byte key) with SIGHASH\_ALL or, from the per-pair draft (§19), SIGHASH\_SINGLE|SIGHASH\_ANYONECANPAY, Taproot key path with every BIP341 hash type, and P2WSH scripts using only push opcodes, OP\_0, OP\_1–OP\_16, OP\_DEPTH, OP\_DROP, OP\_EQUAL, OP\_EQUALVERIFY, OP\_CHECKSIG and OP\_CHECKMULTISIG (with NULLDUMMY and a clean stack). Anything else is `PROTO.*`, a limit of the prototype rather than a rule; a full implementation uses Bitcoin's interpreter. In particular, P2SH is an elliptic-curve input under §1 but is not implemented: the prototype rejects a P2SH input as `PROTO.INPUT_TYPE`, and bare P2PK is implemented only for the standard 33- and 65-byte templates. Every ECDSA verifier (P2PK, P2PKH, P2WPKH, and CHECKSIG and CHECKMULTISIG in P2WSH) normalises a high S before verifying, as Core does (consensus accepts it; LOW\_S is relay policy; per-pair draft v2.5 for the legacy verifiers, v2.5.1 for segwit v0), and read the scriptSig as data pushes, either direct (0x00–0x4b) or through OP\_PUSHDATA1, 2 or 4, which Bitcoin's consensus rules accept. Minimal pushes are only relay policy. A scriptSig containing any other opcode, which legacy consensus can also accept, is outside the subset (`PROTO.SCRIPTSIG_OPCODE`; before the per-pair draft v2.3 the verifiers read only direct pushes). **Three separate things.** First, Bitcoin's rule accepts any hash type and these push forms for an ordinary spend. Second, the prototype's subset is ALL or 0x83 with data pushes. Third, per-pair evidence (§19) requires 0x83 and direct pushes, as evidence. A full implementation executes the original script under Bitcoin's interpreter.

**The pre-fork check** (the `pre_fork_rules` field in the vectors) is the verdict of Bitcoin's existing consensus rules on each input, within the prototype's script subset (above), with no knowledge of this fork. For P2PK and P2PKH that subset is SIGHASH\_ALL or 0x83 with data pushes. An input that Bitcoin's consensus would accept but that falls outside the subset is reported as `PROTO.*`, not as accepted. A full implementation runs Bitcoin's interpreter and has no such gap. Within the subset: P2PKH, bare P2PK, P2WPKH, P2WSH and P2TR inputs must verify exactly as today; inputs spending an unknown witness version (escrow outputs, version 3, and carriers, version 4) are accepted whatever their witness. The vectors record it only for transactions whose every input is of these types.

## 19. Draft extension: per-pair E1 (not part of revision 8.5)

**Status.** This section is a draft for review (v2.5.1). It is not part of revision 8.5. **v2.5 follows Faycal's notes on v2.4 (Delving 3637/27).** His serious finding was that an assembler holding an owner's 0x83 pair before T could anchor a whole-transaction leaf of its own around it and be paid the whole coin through a challenge. That is closed in the main text by revision 8.5.2: in whole-transaction evidence U must be signed SIGHASH\_ALL, and committed carriers must verify. 0x83 is accepted only in kinds 0x04 and 0x12. v2.5 itself makes three changes:

- **Low S is part of the evidence form,** in both uses (`PAIR.HIGH_S`). Bitcoin's consensus accepts a high S in any ECDSA input; libsecp256k1 does not. The prototype's ECDSA verifiers now normalise S, as Core does (the legacy ones from v2.5, P2WPKH and P2WSH from v2.5.1), so an ordinary spend with a high S is accepted. Per-pair evidence must have a low S, so two implementations cannot split on a challenge.
- **A per-block budget for challenges:** the 0x12 challenges in one block may hash at most 80,000 blank outputs in all (`PAIR.BLOCK_BUDGET`; step 2). This is a parameter.
- **Stated:** nLockTime and sequence are hashed in a challenge but never evaluated (step 5).

Two acceptance cases are added: a direct pair and a challenge sharing an output, and the budget.

**v2.5.1 changes no rule.** Two gaps were found in the independent Go round. The prototype normalised a high S only in its legacy verifiers, while consensus accepts one in segwit v0 as well; P2WPKH and P2WSH now normalise it too. And the vector for the assembler's challenge used a placeholder carrier, so it broke two rules; its carrier is now genuinely signed, and `EV.U_SIGHASH` is the only rule it breaks.

**v2.4 changes how a direct pair is funded.** In a direct spend, U funds only its signed output i, and the rest of U's amount goes to fee. This matches a challenge, where E's surplus above out\_i is fee. Before v2.4, a direct pair funded outputs like a whole-transaction E1 input, so whoever assembled the batch could move U's unsigned surplus into an output of their own. The owner's signed output was never at risk. v2.4 also states the pre-fork check's scope (§18). **v2.3 changes one rule and states three things after review.** A pair must now have the challenge's form in both uses: direct pushes and a 0x83 signature, so an anchored pair is valid evidence as a direct spend and as a challenge, or in neither. The rule follows the change-list rule of §9. Before v2.3, a pair signed SIGHASH\_ALL or with a non-minimal push was accepted as a direct spend but could never challenge an escrow. v2.3 also states the accepted script templates and key encodings, restates the position ceiling as a protocol limit, and reconciles §11, §17 and §18 with this section. The changes the section needs when it is merged into the main text are listed at its end. It exists because the E1 leaf of §3 binds the whole rescue transaction: when several owners batch their rescues, one owner's early spend makes the whole batch unminable. A per-pair commitment binds each owner's input only to its own output.

**Credit.** The remedy is Faycal's. In [Delving thread 3637](https://delvingbitcoin.org/t/3637) he proposed independently signed pairs. This section applies his pair binding to the anchored E1 commitment, for P2PK and P2PKH.

**Scope.** U must be P2PK or P2PKH. Other elliptic-curve types are refused with `PAIR.SCRIPT_TYPE` in both uses below. The accepted templates are exactly the following:

- **P2PK** with a compressed key: `0x21 <33-byte key> 0xac`.
- **P2PK** with an uncompressed key: `0x41 <65-byte key> 0xac`.
- **P2PKH**: `0x76 0xa9 0x14 <20-byte key hash> 0x88 0xac`.

The key hash fixes the encoding. For P2PKH, the key in the scriptSig must be the one whose HASH160 is the recorded hash, so the right key in the other encoding is refused (`SIG.P2PKH_KEY`). A key that is not a valid point fails signature verification (`SIG.P2PK`, `SIG.P2PKH`).

**Signature hash types, and one change for every P2PK and P2PKH spend.** The prototype's P2PK and P2PKH checks accept SIGHASH\_ALL (0x01) and SIGHASH\_SINGLE|SIGHASH\_ANYONECANPAY (0x83), with the unchanged legacy signature hash (§11). This applies to **every** P2PK and P2PKH spend, not only to pairs: an ordinary spend signed 0x83, which the 8.5 prototype rejected, is now accepted (`test_an_ordinary_p2pk_spend_signed_0x83_is_now_accepted`). As in 8.5, an empty signature push is rejected with the sighash-type reason (`SIG.P2PK_SIGHASH`, `SIG.P2PKH_KEY`) and an empty scriptSig with `ENC.TRUNCATED`. Bitcoin's existing rules accept any hash type for these scripts, so the change moves the prototype towards them (§18); the pre-fork check uses the same verifier. A 0x83 signature covers only the signer's input (outpoint, script code, sequence), the output at the same position, nVersion and nLockTime. Accepting 0x83 in an ordinary spend is a property of the prototype's verifier. Requiring 0x83 is a rule of per-pair evidence, in both of its uses (v2.3).

**Pair leaf.** For the input at position i, with outpoint (txid, vout), sequence, prevout (amount, scriptPubKey), scriptSig and witness, and the output out\_i at the same position:

`pair_leaf = TaggedHash("ES/pair", i (4) || txid (32) || vout (4) || sequence (4) || amount (8) || scriptPubKey (compact + bytes) || scriptSig (compact + bytes) || witness item count (compact) || each witness item (compact + bytes) || out_i.value (8) || out_i.scriptPubKey (compact + bytes))`

All integers are little-endian. The leaf carries U's signature, so it can only be made by someone who could sign for U when it was anchored. The outpoint and the output are also covered by a 0x83 signature, so they are redundant in the leaf; they are kept so that it stands alone.

**Position rule.** A pair is valid only at the position at which it was signed: input i and output i. An assembler keeps each pair at its signed position, filling any lower position left by a dropped pair with a carrier input and a carrier output. All pairs in one transaction share its nVersion and nLockTime, which their signatures cover.

**Direct spend of U after the trigger.** A new bundle entry kind (§6):

| Kind | Meaning | Payload |
| --- | --- | --- |
| 0x04 | Per-pair E1 | anchor proof |

For the entry at input position i: U must be P2PK or P2PKH; U's signature is verified as for any elliptic-curve input (§7 step 2), with either accepted hash type; the transaction must have an output at position i (`PAIR.NO_OUTPUT`); pair\_leaf is computed from the transaction and U's prevout in the UTXO set; the anchor proof must carry it (§5), anchored below T (`CLASS.E1_AFTER_T`). **Funding (v2.4).** U funds exactly output i, and nothing else:

- Output i may not have escrow form (`CHAL.E1_ESCROW`).
- Its value may not exceed U's amount (`PAIR.OUTPUT_EXCEEDS`).
- Output i is removed before §9's matching, and U's amount is not added to the value that funds the remaining outputs. The difference, U's amount minus output i's value, goes to fee.

The rule is the same as step 8 of a challenge, so a pair is valid evidence with the same allocation in both uses. An output i with escrow form, or worth more than U, could not challenge an escrow (step 7), and so it cannot spend directly either. Here i is the input's real position, so it needs no further bound. U's scriptSig is first validated as an ordinary spend, by Bitcoin's interpreter, so every encoding Bitcoin accepts passes that check. **As evidence (v2.3), it must also have the form that step 4 of a challenge requires:** direct pushes only (`PAIR.SCRIPTSIG`) and a signature whose hash type is 0x83 (`PAIR.SIGHASH`). A pair that a challenge could not read is therefore not accepted as a direct spend either. The rule restricts only the 0x04 entry. An ordinary spend of the same coin, with no bundle entry before T, still accepts any encoding Bitcoin accepts.

**Challenge of an escrow of U.** A new escrow evidence kind (§6):

| Kind | Meaning | Payload |
| --- | --- | --- |
| 0x12 | Per-pair E1 challenge | E's descriptor (compact + bytes), i (4), nVersion (4), nLockTime (4), sequence (4), scriptSig (compact + bytes), witness item count (compact) and items (compact + bytes each), out\_i.value (8), out\_i.scriptPubKey (compact + bytes), anchor proof |

Valid only at height h < s (§7), against an escrow of any class, like any E1 evidence. In this order:

1. E's descriptor must hash to E's program (§8 step 1). Its prev\_spk must be P2PK or P2PKH (`PAIR.SCRIPT_TYPE`).
2. **Position limit.** i ≤ 19,998 (`PAIR.INDEX_RANGE`), checked before any work that depends on i. **Per block (v2.5),** the positions of all 0x12 challenges in the block add up to at most 80,000 blank outputs (`PAIR.BLOCK_BUDGET`, the parameter `pair_blank_budget`). That is about 720,000 bytes of hashing per block. Without it, about 4,300 challenges at the limit fit in a block, hashing several hundred megabytes between them (Faycal). Direct pairs hash nothing extra and are not counted. **This is a protocol resource limit (v2.3).** A challenge's pair is evidence and never has to be broadcast or mined (§9), so the size of a block does not bound i. The limit is needed because the verifier hashes i blank outputs to rebuild the 0x83 message (step 5). Each of them is 9 bytes, so the limit caps that work at about 180,000 bytes of hashing per challenge. A pair at a higher position is refused even if it was signed and anchored. The value is chosen so that the limit costs nothing for a pair that could also be spent directly: no transaction in a valid block can place a pair higher. Derivation: a 0x83 signature at position i is a signature for a transaction with at least n = i + 1 inputs and n outputs (the first i blanked by SIGHASH\_SINGLE). Every input has at least 41 non-witness bytes (outpoint 36, script length 1, sequence 4), every output at least 9 (value 8, script length 1), and for n ≥ 253 each count takes 3 bytes, so the transaction has at least 4 + 3 + 41n + 3 + 9n + 4 = 14 + 50n non-witness bytes, that is 4(14 + 50n) weight units. A block holds at most 4,000,000, so 14 + 50n ≤ 1,000,000, n ≤ 19,999 and i ≤ 19,998. The block header, the coinbase and every scriptSig make the exact maximum lower.
3. The witness must be empty (`PAIR.WITNESS`): a P2PK or P2PKH input has none.
4. **scriptSig, as evidence.** No script is executed in a challenge: the scriptSig is evidence data that the node parses itself, and its form is a rule of this evidence format, not a restriction on how P2PK or P2PKH coins may be spent. It must be canonical: for P2PK exactly one direct push (a length byte from 0x00 to 0x4b, then that many bytes), the signature; for P2PKH exactly two direct pushes, the signature then the public key; nothing else. A length byte above 0x4b (OP\_PUSHDATA1 and above, or any other opcode) is `PAIR.SCRIPTSIG`; a truncated push is `ENC.TRUNCATED`; bytes after the last push are `ENC.TRAILING`. Wallets produce this form for every signature of up to 73 bytes and every 33- or 65-byte key. It is read so that malformed data is always a rejection, never a fault: an empty scriptSig or a truncated push is `ENC.TRUNCATED`; the hash type is the last byte of the signature, and an empty signature has none, so it fails the hash-type check. For P2PK one push, the signature; for P2PKH two pushes, the signature and a public key whose HASH160 equals the key hash in prev\_spk (`SIG.P2PKH_KEY`). The signature's hash type must be 0x83 (`PAIR.SIGHASH`); a SIGHASH\_ALL rescue uses the whole-transaction E1 of §3.
5. **Signature hash, computed from the pair's fields** (no transaction is built): `HASH256(nVersion (4) || 0x01 || txid (32) || vout (4) || script code (compact + bytes) || sequence (4) || compact(i + 1) || i × (0xffffffffffffffff (8) || 0x00) || out_i.value (8) || out_i.scriptPubKey (compact + bytes) || nLockTime (4) || 0x83000000 (4))`, where txid and vout are E's, and the script code is E's prev\_spk with OP\_CODESEPARATOR removed. This is the legacy 0x83 hash of input i (`test_single_acp_sighash_equals_the_general_one`). The signature must verify against the public key (P2PK: from prev\_spk; P2PKH: from scriptSig) (`SIG.P2PK`, `SIG.P2PKH`). Its S must be at most n/2 (`PAIR.HIGH_S`, v2.5), and a direct pair must meet the same rule. **nLockTime and sequence are hashed and never evaluated (v2.5).** A pair its owner time-locked can therefore be executed early, through an escrow and a challenge, as §9 already says of whole-transaction evidence. A wallet must not rely on a lock time in a pair to delay a rescue.
6. pair\_leaf, built from i, E's txid, vout and amount, E's prev\_spk, and the given sequence, scriptSig, witness and out\_i, must be anchored (§5), below T (`PAIR.CHALLENGE_AFTER_T`).
7. out\_i may not have escrow form (`CHAL.E1_ESCROW`), and its value may not exceed E's amount (`CHAL.OUTPUTS_EXCEED`).
8. The output this evidence fixes is out\_i (§9). Any part of E's amount above out\_i's value is fee.

**Rejection reasons.**

| Reason ID | Rule broken |
| --- | --- |
| `PAIR.NO_OUTPUT` | The pair's transaction has no output at the input's position |
| `PAIR.SCRIPT_TYPE` | Per-pair E1 on a U other than P2PK or P2PKH |
| `PAIR.CHALLENGE_AFTER_T` | A per-pair challenge anchored at or after the trigger |
| `PAIR.INDEX_RANGE` | A per-pair challenge's position above the ceiling of 19,998 |
| `PAIR.WITNESS` | A per-pair challenge with a witness for a P2PK or P2PKH input |
| `PAIR.SIGHASH` | Per-pair evidence, direct or in a challenge, whose signature is not 0x83 (direct use from v2.3) |
| `PAIR.OUTPUT_EXCEEDS` | A direct pair whose signed output i is worth more than U (v2.4) |
| `PAIR.HIGH_S` | Per-pair evidence, direct or in a challenge, with S above n/2 (v2.5) |
| `PAIR.BLOCK_BUDGET` | A block whose 0x12 challenges hash more than `pair_blank_budget` blank outputs (v2.5) |
| `PAIR.SCRIPTSIG` | Per-pair evidence, direct or in a challenge, whose scriptSig is not direct pushes (direct use from v2.3) |
| `PROTO.SCRIPTSIG_OPCODE` | A P2PK or P2PKH scriptSig with an opcode other than a data push (prototype limit, §18) |

**Prototype tests.** `test_draft_pair_e1.py` (85 cases). v2.5.1 adds five: ordinary high-S spends of P2PKH, P2WPKH and P2WSH 2-of-2 are each accepted; the assembler's leaf with a genuinely signed carrier is refused only by `EV.U_SIGHASH`; and the same leaf with U signed ALL is a valid challenge. Before v2.5.1 the file had 80 cases. v2.5 adds six:

- the assembler's whole-transaction leaf around an owner's pair is refused (`EV.U_SIGHASH`);
- an ordinary high-S P2PK spend is accepted;
- a high-S direct pair is refused, and so is a high-S challenge;
- a direct pair and a challenge sharing an output are refused, while two outputs are valid;
- two challenges at position 3 exceed a budget of 5 in one block and are valid in two blocks.

Before v2.5 the file had 74 cases. v2.4 adds four: a direct pair's fee includes U's unsigned surplus; that surplus cannot fund the assembler's carrier change; a signed output worth more than U is refused; and an escrow-form output i is refused. v2.3 added twelve. An ordinary P2PK spend with its signature behind OP\_PUSHDATA1, 2 or 4 is accepted (3 cases). A direct pair behind OP\_PUSHDATA1 or 2 is refused (2 cases). A direct pair signed SIGHASH\_ALL is refused. Pairs on P2PK with a 65-byte key, P2PKH of a 65-byte key and P2PKH of a 33-byte key spend directly (1 case) and challenge (3 cases). A P2PKH pair carrying the other encoding of its key is refused (2 cases). The 58 cases of v2.2.7 cover: batches surviving early spends (the middle pair missing; only the last pair left); the same batch under the §3 leaf failing; one pair in two batches; a moved pair and a changed output; a pair anchored after T; an unsigned pair anchored before T; a post-trigger pair offered with someone else's anchor, directly and as a challenge; a reorg removing the anchor; P2PKH directly and as a challenge; segwit U refused in both uses; challenges of E5, E3 and 0x13 escrows; the window's last height and the settlement height; a bad signature; a challenge anchored after T; an output above E's amount; an escrow-form output; another coin's pair; positions 0, 2, 19,998, 19,999 and 0xFFFFFFFF (refused in under half a second); ALL-signed challenges at positions 0 and 2; a witness; a P2PKH pair signed with another key; the direct hash equal to the general one on 300 random transactions; an ordinary 0x83 spend; an empty scriptSig, an empty signature push and a one-byte signature, for P2PK and P2PKH, in an ordinary spend, a direct pair and a challenge (18 cases, each an `Invalid` rejection); a challenge scriptSig using OP\_PUSHDATA1 or a non-push byte (3 cases); and a replay of the vectors. Mutation check: 31 per-pair rules, each removed, each caught. Three are new in v2.5.1: S normalised in P2PKH (until then only P2PK's was mutated), in P2WPKH, and in P2WSH. Before v2.5.1 there were 28. Three were new in v2.5: low S in evidence, S normalised in the legacy verifiers, and the block budget. Before v2.5 there were 25. Three are new in v2.4: the direct pair's output not having escrow form, staying within U's amount, and U funding output i alone. Two were new in v2.3: the direct pair's evidence form, and the prototype's reading of OP\_PUSHDATA.

**Vectors.** `es8_vectors_pair_draft.json`, written by `es8_vectors_pair.py`, kept apart so that `es8_vectors.json` is unchanged. It has 9 scenarios with 37 attempts (20 marked single\_violation). v2.5.1 gives the assembler's challenge a genuinely signed carrier, so `EV.U_SIGHASH` is the only rule it breaks, and adds a scenario of two valid high-S segwit spends (P2WPKH, and P2WSH 2-of-2). The v2.5 scenario covers a high-S direct pair (`PAIR.HIGH_S`) and the assembler's challenge. The block budget is a block rule, which a per-transaction vector cannot show; the tests cover it. v2.4 adds an attempt in which the assembler takes 500 of U's surplus into its carrier change (`ALLOC.ES4`). The v2.3 scenario covers the three key encodings and the two direct-pair refusals. In it, `PAIR.SCRIPTSIG` and `PAIR.SIGHASH` are each the only rule broken, in the format of `VECTORS.md`, and replays with `python3 replay_vectors.py es8_vectors_pair_draft.json`. It also gives a pair-leaf preimage, a 0x83 signature-hash preimage at position 2, and the ceiling.

**Real node (v2.5.1, 17 December 2026).** `realnode_pair_check.py` runs the per-pair transactions on an unmodified Bitcoin Core v32.1.0 node on regtest, the same setup as §13. Of 29 steps, 26 were accepted by both the new rules and the node: pairs spent directly and as challenges of E5, E3 and 0x13 escrows, and ordinary high-S spends of P2PK, P2PKH, P2WPKH and a P2WSH 2-of-2. The last two are the claim v2.5.1 rests on: consensus accepts a high S in segwit v0. The other 3 were refused by the new rules and accepted by the node, so the rules only tighten: a direct pair with a high S (`PAIR.HIGH_S`); the assembler's challenge through its own whole-transaction leaf, U signed 0x83 (`EV.U_SIGHASH`); and a challenge through a leaf whose committed carrier signature is zeroed, U signed ALL (`CHAL.CARRIER_SIGNATURE`). For the last, a twin leaf with a genuine carrier signature was anchored in the same block, and its challenge passes the new rules, so the carrier signature is the only rule that refusal rests on. The script exits non-zero if any step's outcome under the new rules differs from the expected one. `check_realnode_pair_results.py` checks every recorded block and the unbroken chain from height 141 to 191 from the raw bytes alone. Results are in `realnode_pair_results.json`.

**Integration into the main text (when adopted).** This section is self-contained while it is a draft. Merging it changes the following, and nothing else:

- **§6.** The bundle table gains kind 0x04 (per-pair E1; payload an anchor proof). The escrow-evidence table gains kind 0x12 (per-pair E1 challenge; payload as above). Kind 0x05 stays unused, to avoid confusion with escrow class 0x05. Kind 0x06 is allocated to `EV_RELEASE`, the held release draft (`REMAINDER_DRAFT.md`, `SLICE_DRAFT.md`), and no other draft may use it.
- **§7 step 3.** Add: "0x04 (P2PK or P2PKH U only): U's scriptSig has the evidence form (direct pushes, a 0x83 signature); output i exists; pair\_leaf is anchored below T; output i has no escrow form and is worth at most U's amount. U funds output i alone: output i is removed before §9's matching, U's amount is not added to the value that funds other outputs, and U's surplus is fee (v2.4)."
- **§8 step 3.** Add the 0x12 path as a third kind of challenge, beside E1 and E3, with steps 1–8 of this section. It is valid against escrows of every class, at h < s.
- **§9.** A 0x12 challenge fixes one output, out\_i, in the list of required outputs at its escrow input's position. Its surplus goes to fee under the existing rule. A direct 0x04 pair's output i is removed before matching, like a bundle-named escrow output. It is funded by its own U alone, and U's surplus is fee.
- **§11, §17, §18.** As already amended in this draft. The seven `PAIR.*` reasons and `PROTO.SCRIPTSIG_OPCODE` move into §17.
- **§16.** The acceptance list gains the following (v2.5 adds: a direct pair and a challenge sharing an output; the block budget; high S in each use; v2.5.1 adds: high S accepted in ordinary P2PKH, P2WPKH and P2WSH spends):
  - a direct batch after an early spend;
  - a challenge at position 0, 2 and the limit, and one past the limit;
  - the evidence form refused in each use: a non-minimal push, an ALL signature, a witness;
  - the three key encodings, and a P2PKH key in the wrong encoding;
  - a challenge of E5, E3 and 0x13 escrows;
  - the pair-leaf and 0x83 preimages from `es8_vectors_pair_draft.json`.
- **Vectors.** The pair vectors join `es8_vectors.json` only at merge, so the published file stays unchanged until then.
