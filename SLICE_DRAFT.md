# Draft, for review: escrowed releases with fixed slices (v2.4.1)

**Status: text only, not implemented.** This draft is not part of revision 8.5. It builds on the held bounded-release draft (`REMAINDER_DRAFT.md`) and on per-pair E1 (ES8 §19 v2.3, on the branch `draft/per-pair-e1`; the §19 text is sent with this draft). Since v2.3 a pair must have the same form in both uses (direct pushes, a 0x83 signature), so any pair that can spend U directly can also challenge every piece of U. It writes down direction (a) from `REMAINDER_DRAFT.md`, using the cap that Faycal calls `L`. Faycal's with-evidence model (`FF-GardenFn/shrincs-plus-research`, `proposal/background/migration/rate-limit/with-evidence`, commit `27f88e4`) found no case in range where `L+` loses more than its expected loss `e`. Bruce (bruce-104) compared `L` with the running-allowance cap `C` in his own model and reached the same preference (Delving 3637).

**Changes in v2.4.1, after a sixth review.** All text, no rule changes:

- §6.2 states the one exception to ES8 §9's "never split": allocation may divide a committed output, while matching still may not.
- §7 states two reorg consequences: T moving below a whole-transaction anchor, and T moving to or below U's coin height.
- §11 adds the reviewer's operational cases.
- §12's §9 entry now includes §6.2.
- The conditions of the restored guarantee are stated below.

**Changes in v2.4, after a fifth review (17 December 2026).** A whole-transaction E1 rescue can now challenge a piece (§6.2). v2.3 refused it, and the reviewer showed what that cost.

- §3.0 lets only E1 rescues and releases spend an original, so a thief's only move is a release.
- Once a release happened, an owner whose evidence was whole-transaction could reach neither U nor any piece.
- Every ES8 rescue anchored before the per-pair draft is whole-transaction. For those owners, v2.3 was weaker than revision 8.5, where a thief's escrow can be challenged within W.

v2.4 extends the fixed-slice rule from one output to a list of outputs, and E3 against pieces stays refused. **The restored protection is conditional.** The rescue's anchor must stay below T on the active chain. The piece must exist, meaning every release in its ancestry is valid there. A challenge of a 0x15 escrow must be included before e + W. The evidence must pass revision 8.5.2's checks: U signed SIGHASH\_ALL, and carriers verified. Decision 2 in §10 is reversed. §5, §11 and §12 follow.

**Base (17 December 2026).** This draft now sits on revision 8.5.2 and §19 v2.5. In whole-transaction evidence U must be signed SIGHASH\_ALL, and a committed transaction's carriers must verify against their declared prevouts. Per-pair evidence must have a low S, and a block's 0x12 challenges have a budget. Those rules apply unchanged to challenges of pieces (§6). Each piece's challenge counts its position against the block budget, like any 0x12 challenge. Since the rebase of 17 December it sits on §19 v2.5.1, which changes no rule: the prototype's P2WPKH and P2WSH verifiers also normalise a high S, as consensus requires, and the independent Go implementation of 8.5.2 and §19 is on the base branch. Nothing here depends on either.

**Changes in v2.3, after a fourth review.** All text, no rule changes:

- §7 now states that a reorg moving T recomputes every release's period eligibility, even when T stays below the release.
- §3.0 now states that a successor's protection depends on the releases that created it.
- A new §12 lists what this draft changes in the main text when it is merged, including the refusal of E5 and E3 for originals.
- §11 has more period and reorg scenarios.

**Changes in v2.2, after a third review.** v2.2 makes six changes:

- **A release of U must be signed SIGHASH\_ALL** (§3.1). A 0x83 signature covers only output i. When a release empties the coin, output i is not the successor, so an owner's public 0x83 pair could have authorized a release escrow and a D\_s that it never covered. SIGHASH\_ALL covers every output, including the release escrow, whose program commits to D\_s.
- **Only P2PK and P2PKH coins are protected** (§3.0). Pieces can be challenged only by per-pair evidence, which exists for those two types alone. Other elliptic-curve coins keep revision 8.5's E5 and E3 rules and cannot be released, so none of them is left without a way to move.
- **Every release happens at or after T**, stated as a rule rather than implied (§3.3).
- **D\_s may not have escrow form** (§3.3), as revision 8.5.1 now requires of every escrow.
- **A successor's challenge has no deadline**, stated as an amendment to §19's text (§6).
- **The period rule is written out here** (§3.4), with boundary scenarios (§11).

v2.2 also builds on §19 v2.4. A direct pair now funds its signed output alone, with U's surplus going to fee, which is the allocation §6 gives a challenge of a piece.

**Changes from v1, after the first review.** v2 added the following:

- a third path in the escrow-output rule (§4), so that release outputs are allowed;
- a separate escrow evidence kind for releasing a successor, with its exact witness layout and signature message;
- the exact change to output matching (§9) for a challenge of a piece;
- the rules under a reorg that moves T;
- the settlement and spending rules for each new class;
- the list of scenarios that the implementation's vectors must cover.

The three questions left open in v1 are now decisions.

## What changes, and why

A release in the held draft pays its amount out at once and moves the remainder to a successor under the old script. An owner's pre-trigger rescue signs the original outpoint, so one release by someone else orphans the rescue. This draft fixes that in three ways:

- **Every release goes to an escrow.** The released amount goes to an escrow that settles to the releaser after W blocks unless it is challenged first.
- **The remainder becomes a successor in escrow form.** The successor records the original coin U and the cap, so the owner's evidence can still reach it under a soft fork.
- **Each piece records the slice of U it holds.** A challenge pays the signed destination only the part of that slice that lies below the signed amount. The rest of the slice is fee.

The slice is fixed when the piece is created. A challenge of one piece never changes what a challenge of another piece must pay, and nothing depends on the order in which challenges confirm. No record is shared between pieces, which keeps the property stated in the Delving 3615 post: nodes check everything from the transaction, the UTXO set and headers.

## 1. Slices

U's value V is divided into units 0 to V − 1. A slice is a half-open range [lo, hi) with 0 ≤ lo < hi ≤ V.

- **U itself** holds [0, V).
- **A successor** holds [lo, V). It always ends at V.
- **A release of x units** from a coin holding [lo, V) creates a release escrow holding [lo, lo + x) and, if lo + x < V, a successor holding [lo + x, V).

Releases always take the lowest units. The node builds both new descriptors from the coin being spent (§4), so the pieces of one coin share U's fields and never overlap, and no other record is needed.

## 2. Descriptors

Two new escrow classes use the descriptor of ES8 §4. The common fields are unchanged: U's txid, output index, amount and scriptPubKey, then the class, then D\_s (compact + bytes), then commit\_h (4). Class-specific fields follow commit\_h. All integers are little-endian.

| Class | Meaning | D\_s | commit\_h | Fields after commit\_h | Output value |
| --- | --- | --- | --- | --- | --- |
| 0x15 | Release escrow | the releaser's destination, non-empty | 0 | lo (8), hi (8) | hi − lo |
| 0x16 | Successor | empty (a single 0x00 byte) | 0 | cap (8), lo (8) | V − lo |

A 0x15 descriptor is invalid unless lo < hi ≤ V. A 0x16 descriptor is invalid unless 0 < lo < V and 0 < cap ≤ V. Here V is the descriptor's own U amount. A non-zero commit\_h, a non-empty D\_s in a 0x16 descriptor, an empty one in a 0x15 descriptor, trailing bytes, or a non-canonical compact size are all invalid (`DESC.SLICE_RANGE`, or the existing `ENC.*` reasons). The parser chooses the layout by the class byte, as it does today for 0x13.

## 3. Releasing

**3.0 Which coins are protected (v2.2).** A coin is an *original* if it is P2PK or P2PKH and its coin height is below T on the active chain. A *successor* (class 0x16) is protected as long as it exists, and it exists only while every release in its ancestry is valid on the active chain (§7). A successor is never protected on its own account. Only originals and successors can be released, and an original can then be spent only by an E1 rescue, either whole-transaction or per-pair, or by a release. Its E5 or E3 entry is refused, as in the held draft. Every other elliptic-curve coin, of any type or age, is unprotected and follows revision 8.5 unchanged. A release of such a coin is refused (`REL.NOT_PROTECTED`).

There are two forms of release, depending on what is spent.

**3.1 Releasing U itself.** U is an elliptic-curve input, so the release is a bundle entry (ES8 §6) of kind `EV_RELEASE` (0x06) at U's input position i. Its payload is x (8), out\_index (4) and D\_s (compact + bytes). U's own signature is validated as today (ES8 §7 step 2), and its hash type must be SIGHASH\_ALL (`REL.SIGHASH`, v2.2). A 0x83 signature, which the prototype accepts for ordinary spends from §19, is refused here, because it would not cover the release escrow. U must be an original (§3.0). The slice being released starts at lo = 0, and the cap is ceil(V / N).

**3.2 Releasing a successor.** A successor is an escrow-form output, not an elliptic-curve input, so it carries no bundle entry. It is spent with escrow evidence (ES8 §6), a new kind:

| Kind | Meaning | Payload |
| --- | --- | --- |
| 0x14 | Release of a successor | the successor's descriptor (compact + bytes), x (8), out\_index (4), D\_s (compact + bytes), signature (compact + bytes), public key (compact + bytes; empty for P2PK) |

The successor's descriptor must hash to its program and be class 0x16. Its recorded U scriptPubKey must be P2PK or P2PKH (`PAIR.SCRIPT_TYPE`). The slice being released starts at the recorded lo, and the cap is the recorded cap.

**The signature, exactly.** Let i be the position of the successor's input in the transaction being validated.

- **The message** is Bitcoin's legacy signature hash (Core's `SignatureHash` for non-witness scripts, the same function as ES8 §11) of this transaction at input i. The script code is the recorded U scriptPubKey, with OP\_CODESEPARATOR removed. The hash type is SIGHASH\_ALL (0x01). The message therefore covers every input's outpoint (including the successor's own), every output, nVersion and nLockTime. The witness is not part of the legacy serialization, so the signature does not cover itself. Because the message covers the successor's outpoint, a signature for one successor cannot release another.
- **The signature** is a DER ECDSA signature followed by one hash-type byte, which must be 0x01 (`REL.SIGHASH`). An empty signature has no hash-type byte and fails this check. Strict DER and low-S apply, as for every ECDSA signature in the prototype (§18).
- **The public key.** For P2PK it is the key in the recorded scriptPubKey, and the payload's key field must be empty. For P2PKH it is the payload's key, which must be 33 or 65 bytes and whose HASH160 must equal the recorded key hash (`SIG.P2PKH_KEY`).
- **Verification.** The signature must verify against that key (`REL.SIG`).

**3.3 Rules for both forms.** With lo the start of the released slice and V U's amount:

0. **After the trigger (v2.2).** The release is in a block at height h ≥ T on the active chain (`REL.BEFORE_T`). A release of U also needs a bundle, which is not allowed before T anyway. A successor exists only after T, but the rule is stated for both forms.
1. **Amount.** x must be positive and at most the cap (`REL.AMOUNT`).
2. **Timing.** The coin's period must be strictly later than its birth period (§3.4, `REL.PERIOD`).
3. **The release escrow.** The output at out\_index must equal (x, `OP_3 PUSH32 <TaggedHash("ES/escrow", RD)>`). RD is the 0x15 descriptor built from the spent coin's U fields, D\_s, lo and lo + x (`REL.ESCROW_OUTPUT`). D\_s may not have escrow form (`DESC.DEST_ESCROW_FORM`, revision 8.5.1). Otherwise the 0x15 escrow's settlement would create an escrow-form output that names nothing.
4. **The successor.** If lo + x < V, the output at position i must equal (V − lo − x, the program of the 0x16 descriptor built from the spent coin's U fields, the cap, and lo + x). If lo + x = V, output i, if it exists, must not have escrow form. out\_index must differ from i (`REL.SUCCESSOR_OUTPUT`).
5. **No fee from the coin.** The coin's value is V − lo, which is exactly the sum of the two required outputs, so the coin funds no fee and no other output. The release's fee comes from other inputs, as ES4 already requires of an input that escrows. A fee taken from the coin would fall outside every window, as Faycal's `I-` row shows.

**3.4 The period rule (copied from `REMAINDER_DRAFT.md`, unchanged).**

- **Enabling.** The rule is on when the parameter N is set. N and the period length P must be positive integers.
- **Periods.** Periods are P blocks long and aligned to T: period(h) = floor((h − T) / P).
- **The cap.** It is ceil(V / N), derived from U's own amount, so nothing is marked at activation. A successor records the cap and passes it on unchanged.
- **Birth periods.** A coin's birth period is period(e), where e is its coin height. An original counts as born in period −1.
- **When a release is allowed.** A release at height h is allowed only if period(h) is strictly greater than the spent coin's birth period. So there is at most one release per coin per period, and the successor a release creates cannot be released until the next period.
- **What N does and does not guarantee.** N sets the cap. It is not a minimum number of periods: when the cap rounds up, a coin can be emptied in fewer than N periods (V = 4, N = 3 gives a cap of 2, so two periods). Because periods are aligned, two releases can fall in consecutive blocks, one on each side of a period boundary.

## 4. The escrow-output rule (amends ES8 §4)

ES8 §4 allows an escrow-form output in exactly two ways: (a) it is named by an E3 or E5 bundle entry, or (b) it is consumed by a 0x13 required pair. This draft adds a third:

**(c) It is named by a release.** A release (§3.1 or §3.2) names exactly two outputs: the 0x15 escrow at out\_index and, if lo + x < V, the 0x16 successor at the release's position i. Each must match its rebuilt descriptor and value exactly (§3.3).

Before output matching (ES8 §9), the node removes the outputs that releases name, as it already removes bundle-named escrow outputs. Any escrow-form output left after matching is still invalid (`ALLOC.UNNAMED_ESCROW_OUTPUT`). No two releases, and no release and bundle entry, may name the same output (`REL.OUTPUT_NAMED_TWICE`).

## 5. Spending a piece

| Spent | Allowed | Refused |
| --- | --- | --- |
| 0x15 release escrow | settlement 0x11 at h ≥ e + W, paying hi − lo to D\_s; per-pair challenge 0x12, or challenge 0x10 with E1 evidence (v2.4), at h < e + W | challenge 0x10 with E3 evidence, and release 0x14 (`REL.SPEND_KIND`) |
| 0x16 successor | release 0x14 at any height after T; per-pair challenge 0x12, or challenge 0x10 with E1 evidence (v2.4), at any height after T | settlement 0x11 (a successor never settles), and challenge 0x10 with E3 evidence (`REL.SPEND_KIND`) |

Here e is the release escrow's creation height on the active chain. A whole-transaction E1 rescue or an E3 commitment can still spend or challenge U itself, and the existing whole-coin escrows 0x03, 0x05 and 0x13, exactly as today.

## 6. Challenging a piece (amends ES8 §8, §9 and §19)

**6.1 Per-pair evidence.** The per-pair challenge 0x12 (§19) is extended to classes 0x15 and 0x16. **§19's sentence "Valid only at height h < s (§7), against an escrow of any class" becomes:** "Valid at height h < s against an escrow of class 0x03, 0x05, 0x13 or 0x15, where s is that escrow's settlement height, and at any height after T against a class 0x16 successor, which has no settlement height." The anchor must still be below T on the active chain (§19 step 6). Steps 1 to 6 of §19 are unchanged, and both use the U fields of the piece's descriptor. Step 5's signature hash uses U's recorded outpoint and scriptPubKey, so the same anchored pair reaches every piece of U.

For classes 0x15 and 0x16, steps 7 and 8 become:

7. out\_i may not have escrow form (`CHAL.E1_ESCROW`). The signed amount is v = out\_i.value, and v may not exceed V (`CHAL.OUTPUTS_EXCEED`).
8. The piece holds [lo, hi), where hi = V for a successor. The challenge pays p = max(0, min(v, hi) − lo).

**Output matching, exactly.** A per-pair challenge has one signed output and no change list.
- For a piece with p > 0, the challenge contributes one required pair, (p, out\_i.scriptPubKey), to ES8 §9's list, in the escrow input's position.
- For a piece with p = 0, it contributes no pair.
- In both cases the piece's surplus, (hi − lo) − p, goes to fee under §9's existing rule that each escrow's surplus can fund no other output.

When one transaction challenges several pieces, each contributes its own pair. Pairs are never merged, so two pieces paying the same destination need two outputs, as two whole-coin escrows do today. For classes 0x03, 0x05 and 0x13 nothing changes: the piece is [0, V), so p = v.

**The total is capped at v.** The pieces of one coin are disjoint and lie inside [0, V), so the payments to out\_i add up to at most v, whichever pieces are challenged and in whatever order. A piece that settles before it is challenged loses exactly its own share below v.

**Bruce's example.** V = 100 and v = 75. A release of 80 creates [0, 80), and a later release of 10 creates [80, 90). A challenge of [0, 80) pays 75, with 5 to fee. A challenge of [80, 90) pays nothing, with 10 to fee, whether it is claimed first or second. The successor [90, 100) also pays nothing, with 10 to fee. The destination gets 75 in every order.

**6.2 Whole-transaction E1 evidence (v2.4).** The challenge 0x10 (ES8 §8) is extended to classes 0x15 and 0x16, with E1 evidence only, meaning an anchor below T. E3 evidence against a piece is refused (`REL.SPEND_KIND`, §10). The heights are those of §6.1: h < e + W against a 0x15 escrow, and any height after T against a 0x16 successor.

Everything in ES8 §8 up to the allocation is unchanged:

- the committed transaction spends U, as recorded in the piece's descriptor, exactly once;
- every other input is a carrier given without its evidence, and each carrier's signature verifies against its declared prevout (revision 8.5.2);
- U's signature verifies against U's prevout and is SIGHASH\_ALL (revision 8.5.2);
- the leaf is anchored below T;
- no committed output has escrow form (`CHAL.E1_ESCROW`).

The allocation then replaces "the committed outputs are the required outputs":

1. **The signed list.** Let (v₁, s₁), …, (v_m, s_m) be the committed transaction's outputs that are not in its change list, in output order. Let c₀ = 0 and c_k = c_{k−1} + v_k. The total c_m may not exceed V, U's amount from the descriptor (`CHAL.OUTPUTS_EXCEED`).
2. **What the piece pays.** The piece holds [lo, hi), where hi = V for a successor. It pays output k the amount p_k = max(0, min(c_k, hi) − max(c_{k−1}, lo)). This is the part of output k's range [c_{k−1}, c_k) that lies inside the piece.
3. **Output matching, exactly.** For each k with p_k > 0, in order of k, the challenge contributes one required pair, (p_k, s_k), to ES8 §9's list, at the escrow input's position. An output with p_k = 0 contributes no pair. The piece's surplus, (hi − lo) − Σ p_k, goes to fee under §9's existing rule.

**Properties.**

- With one output (m = 1), p₁ = max(0, min(v₁, hi) − lo), which is exactly §6.1's rule.
- For a whole-coin escrow, [0, V), p_k = v_k for every k. That is ES8 §8 as it stands, so nothing changes for classes 0x03, 0x05 and 0x13.
- The output ranges are disjoint, and so are the pieces, so each output receives at most v_k over all pieces, and in total at most c_m. That holds whichever pieces are challenged and in whatever order.
- What each piece pays is fixed when the piece is created, and no record is shared between pieces.

**Example.** V = 100. The owner's whole-transaction rescue pays 60 to A and 30 to B, with 10 to fee. A thief releases 80 and then 10, which creates [0, 80), [80, 90) and the successor [90, 100).

- [0, 80) pays 60 to A and 20 to B.
- [80, 90) pays 10 to B.
- [90, 100) pays nothing, and 10 goes to fee.

A receives 60 and B receives 30, in two parts, whatever the order of the challenges.

**Splitting is allocation, not matching.** ES8 §9 says outputs "are never merged or split". That rule stays as it is for matching. §6.2 is the one place where a *committed* output is divided, and only when evidence is allocated to a piece. Each piece contributes its own pairs (p\_k, s\_k). From there, §9's exact matching applies unchanged: each required pair matches one distinct output of the challenge transaction, and no required pair is merged or split. So when one transaction challenges two pieces that both pay part of output k to s\_k, it needs two outputs to s\_k, one for each part.

**Wallet guidance.** An output whose range straddles a piece's boundary is paid in parts, one output per piece. Each part is a separate output to the same script, and a part can be too small to relay. A wallet that expects releases should prefer one output per coin, or order its outputs so that a part is unlikely to be small. Per-pair evidence (§6.1) avoids straddling altogether.

## 7. Reorgs and the trigger

Every condition here is a function of the active chain: U's coin height against T, the heights at which pieces were created, and anchor heights against T. No wallet history enters.

- **T moves above a release's height.** A release carries a bundle (§3.1) or spends a successor that only a post-trigger release can create (§3.2). A release at a height below the new T is therefore invalid, and so is every piece descended from it. The coin is U again.
- **T moves to or below U's coin height.** U is no longer an original, so it cannot be released (`REL.NOT_PROTECTED`). **Every release of U already on the chain becomes invalid, and so does every release escrow and successor descended from it.** U is unspent again on the active chain and follows the ordinary post-trigger rules of revision 8.5.2. A wallet rebuilds its view from the active chain and stops watching pieces whose ancestry is gone.
- **T moves, but stays below a release.** Periods are aligned to T (§3.4), so a different T moves every period boundary, and every release's period test is recomputed against the active chain's T. A release can pass or fail the test on the new chain while staying after T. Example: P = 10, a successor born at 110 and released at 119. With T = 100 both heights are in period 1, so the release is refused (`REL.PERIOD`). With T = 101 they are in periods 0 and 1, so it is allowed. A release that fails is invalid, and so is every piece descended from it. Its parent is then unspent again, and the evidence reaches it as before.
- **T moves to or below a whole-transaction rescue's anchor height.** Under ES8 §8 the evidence is then E3, not E1, and E3 against a piece is refused (`REL.SPEND_KIND`). Its challenge of a 0x15 or 0x16 piece is invalid on the active chain, although U's signature is unchanged. The same evidence can still challenge a whole-coin escrow as E3, if it meets E3's rules.
- **T moves below a pair's anchor height.** The pair is no longer E1 evidence, so it cannot challenge any piece (`PAIR.CHALLENGE_AFTER_T`).
- **A reorg that removes a release.** Its release escrow and successor disappear with it. A challenge of either becomes invalid, as a challenge of a removed escrow does today (`test_reorg_removing_e_creation_block`). The evidence still reaches U.
- **A reorg that drops a challenge.** This counts as keeping the challenge out, so the window has to cover the expected reorg depth (§8).

## 8. Parameters

Faycal's model needs W ≥ k + 2, where k is the number of consecutive blocks a valid challenge can be kept out. A reorg that drops a challenge counts as keeping it out, so W must also cover the reorg depth that is expected. The loss is zero only when the evidence is included inside the first release's window.

## 9. New rejection reasons

| Reason ID | Rule broken |
| --- | --- |
| `REL.BEFORE_T` | A release in a block below T (v2.2) |
| `REL.PERIOD` | A release in the coin's birth period or earlier (§3.4) |
| `REL.AMOUNT` | x is zero or above the cap |
| `REL.ESCROW_OUTPUT` | The output at out\_index is not the required 0x15 escrow |
| `REL.SUCCESSOR_OUTPUT` | Output i is not the required 0x16 successor, is an escrow-form output when none is required, or out\_index equals i |
| `REL.OUTPUT_NAMED_TWICE` | One output is named by two releases, or by a release and a bundle entry |
| `REL.SIGHASH` | A release signature, of U (§3.1) or of a successor (§3.2), that is not SIGHASH\_ALL |
| `REL.SIG` | A successor release's signature does not verify |
| `REL.PROTECTED` | An E5 or E3 entry for an original, which only E1, per-pair E1 or a release may spend (§3.0; the held draft's `DRAFT.RL_PROTECTED`) |
| `REL.NOT_PROTECTED` | A release of a coin that is not an original or a successor, including any coin other than P2PK or P2PKH (§3.0) |
| `REL.SPEND_KIND` | A piece spent by an evidence kind §5 refuses for its class |
| `DESC.SLICE_RANGE` | A 0x15 or 0x16 descriptor breaks its range or field constraints |

## 10. Decisions on v1's open questions

1. **E3 against pieces: refused.** E3's challenge rules assume the escrow holds the whole of U. Extending them to slices is a separate design.
2. **Whole-transaction E1 against pieces: allowed from v2.4 (§6.2).** v2.3 refused it, which left every owner with only whole-transaction evidence unprotected once a release happened. v2.3 said: "Only per-pair E1 reaches a piece. A whole-transaction rescue still works on U itself and on whole-coin escrows."
3. **Class numbers: 0x15 and 0x16**, with escrow evidence kind 0x14 for releasing a successor.

## 11. Scenarios the implementation must cover

These become tests and, where they produce a transaction, vectors (`es8_vectors_slice_draft.json`, kept apart like the pair vectors). The vectors are generated by the prototype, so they follow the implementation rather than precede it. Every new rule will have a mutation in `mutate_es8.py`.

- **Releases.** A release of U and then of each successor until the coin is empty. A release of U signed 0x83, including one that empties the coin with the owner's pair as output i. A P2WPKH or Taproot coin, which is refused as a release and keeps E5 and E3. A release in the coin's birth period, in the next period's first block, and in the last block of a period followed by one in the first block of the next. A release in a block below T. A release whose D\_s has escrow form, for both forms. A release of x = 0, above the cap, and twice in one period. A wrong 0x15 or 0x16 output, a missing successor, a successor when lo + x = V, out\_index = i, and one output named twice. A coin that funds a fee.
- **Successor signatures.** SIGHASH\_ALL against the wrong key, the wrong hash type, an empty signature, a P2PKH key with the wrong hash, a P2PK release with a key field, and a signature replayed onto another successor of the same coin.
- **Challenges.** Bruce's example in both orders and with the stale-quote timing. p = 0 pieces. A piece settled before its challenge. Every piece challenged, totalling exactly v. Two pieces challenged in one transaction to the same destination (two outputs needed). A challenge of a 0x15 at e + W (refused) and at e + W − 1. A challenge of a successor long after T.
- **Operational (v2.4.1).** A straddling output split into two very small payments. A piece that pays nothing. Several pieces producing identical (value, script) pairs, which need distinct outputs. Several pieces challenged in one transaction. A whole-transaction challenge and a per-pair challenge against different pieces in the same transaction, sharing one required-output list. A reorg that moves T below a whole-transaction anchor, and one that moves T exactly to the anchor's height (where the evidence also becomes E3), each for a 0x15 piece and for a 0x16 piece. A reorg that moves T to or below U's height after releases, with every piece gone.
- **Whole-transaction E1 against pieces (v2.4).** The §6.2 example in every order of challenges. One output, matching §6.1. An output straddling two pieces, paid in two parts. A piece whose share is all fee (no pairs). A committed total above V, which is refused. A whole-transaction rescue and a per-pair challenge against different pieces of one coin. An E1 leaf anchored by a holder with a relabelled change list, refused by revision 8.5.2. U signed other than ALL, which is refused.
- **Refused spends.** 0x10 with E3 evidence against either class, 0x11 against a successor, 0x14 against a release escrow, and E3 against either class.
- **Reorgs.** T moving above a release, T moving to or below U's height, T moving below the pair's anchor, a removed release with a pending challenge, and a dropped challenge re-included. T moving but staying below every release: once when the period comparison is unchanged, once when it fails for U's first release, and once when it fails for a successor's release. A release that fails its period test after a reorg, with a later release descended from it, where both are rejected. A release re-included at a different height after a reorg, with its period recomputed.
- **Descriptors.** Every range violation, a non-zero commit\_h, D\_s empty or non-empty against its class, trailing bytes, and a non-canonical compact size.
- **Compatibility.** Every block passes the pre-fork rules (`Node.check_legacy`), and the published vectors and pair vectors are unchanged.

## 12. Integration into the main text (when adopted)

This draft stays separate while it is experimental. Merging it changes the following, in addition to the per-pair integration list at the end of ES8 §19:

- **§1.** Add the definitions of *original*, *successor* and *piece* (§1 and §3.0 of this draft).
- **§4.** The descriptor table gains classes 0x15 and 0x16 and their fields (§2). The escrow-output rule gains path (c), a release (§4). D\_s may not have escrow form in any class, as revision 8.5.1 already requires.
- **§6.** The bundle table gains kind 0x06, `EV_RELEASE`, with payload x (8), out\_index (4) and D\_s (compact + bytes). §19's list already allocates 0x06 to it. The escrow-evidence table gains kind 0x14, the release of a successor (§3.2).
- **§7.** Before step 3, add the following:
  - A P2PK or P2PKH input whose coin height is below T is an original (§3.0).
  - For an original, an E5 or E3 entry is refused (`REL.PROTECTED`). Only E1, per-pair E1 or a release is accepted.
  - A release entry follows §3.1 and §3.3: SIGHASH\_ALL, h ≥ T, the period test of §3.4, the two named outputs, and no fee from the coin.
- **§8.** Spending a 0x15 or 0x16 piece follows the table in §5. A 0x14 release follows §3.2 and §3.3. An E1 challenge 0x10 against a piece allocates by §6.2, and E3 against a piece is refused.
- **§9.** The outputs that a release names are removed before matching, like bundle-named escrow outputs. A per-pair challenge of a piece contributes (p, out\_i's scriptPubKey), or nothing when p is 0 (§6.1). A whole-transaction E1 challenge of a piece contributes (p\_k, s\_k) for each committed output with p\_k > 0, in output order (§6.2). The rule "outputs are never merged or split" gains its exception for allocation, as stated in §6.2; matching is unchanged.
- **§16.** The acceptance list gains the scenarios of §11.
- **§17.** The `REL.*` and `DESC.SLICE_RANGE` reasons of §9.
- **§19.** The challenge-height sentence changes as given in §6.
