# Can a Hashstone output carry an ES8 bundle? (draft note, 2 January 2027)

ES8 cannot deploy until the post-quantum output type gives the carrier an unsigned place for the
evidence bundle, and a signature mode that commits to every input's prevout (`ES8.md` §14). Hashstone
is the successor to Hashcover, whose `OP_CHECKSHRINCS` draft ES8 revision 8.6 pins. This note checks
Hashstone against §14 and against what ES8 pins. It reads the draft
`bip-tapscript-c2.md` on the `hashstone` branch of `bitcoin-hashstone/bips` at `8d59a4c3`, and the
reference implementation the draft names, branch `hashstone-c2-p521` of `bitcoin-hashstone/bitcoin`
at `643704dc` (BIP360, leaf version 0xc2 and SHRINCS keys in its parent `3a64817f`). It adds no rule.
Line numbers below refer to `bip-tapscript-c2.md` at that commit.

## Summary

Hashstone meets both requirements of §14 through a carrier leaf of version 0xc2 in a P2MR output that
removes the bundle with `OP_DROP`, and its reference vectors show the 6,000-byte element the
deployment gate asks for. It also removes the `OP_CHECKSHRINCS` opcodes that ES8 pins: SHRINCS keys are
checked by the ordinary signature opcodes in a new leaf version. So ES8's SHRINCS predicate, its
description of a carrier's authorizing check, the SHRINCS version it verifies and the budget charges
all have to be re-pinned. Those changes, listed at the end, would be a new revision of the rules
(8.8), not made here.

## What the draft says

- **Proposal.** Hashstone is BIP360 (P2MR) plus this document, intended to activate together as one
  deployment, `hashstone` (lines 57–61, 501–503). The reference implementation activates it at
  height 1 on regtest and leaves it unset elsewhere.
- **No new opcode.** Leaf version 0xc2 is BIP342 tapscript with three changes: `OP_CHECKSIG`,
  `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` select the scheme by key length (32 bytes secp256k1,
  48 bytes SHRINCS, 66 bytes P-521); stack elements may be 6,000 bytes; signature checks are charged
  to the sigops budget by key type. Leaf version 0xc0 is unchanged (lines 17–32).
- **Where it applies.** Taproot script-path spends and P2MR spends whose leaf version is 0xc2
  (lines 95–98). A P2TR output can therefore hold 0xc2 leaves too (rationale, lines 443–446).
- **Element size.** Every initial stack element, and every push, may be up to 6,000 bytes in a 0xc2
  leaf, whatever opcodes the script contains (lines 114–115, 129). Opcodes that copy, move or drop
  elements accept them (lines 135–136).
- **SHRINCS.** A SHRINCS key is BIP363's 48-byte `pk_seed || sl_root || sf_root` as of commit
  `19e39029f7` of its pull request (lines 165–168). The signature's length follows from its indicator
  byte: 5,777 bytes stateless, otherwise 1 + 16 + ⌈min(D, 32)/8⌉ + 2 + 512 + 16·D at depth D
  (line 208), so 548 to 4,615 bytes. It is verified with `shrincs_verify(msg, sig', ctx, pk)` and the
  context `bitcoin/tapscript` (lines 221–222). An empty signature returns unsatisfied and is not
  charged (lines 193–194).
- **Charges.** A stateful SHRINCS check costs 250 and a stateless one 1,000, against BIP342's 50 for a
  secp256k1 check (lines 154–159, 197–201). The budget is 50 plus the serialized size of the input's
  witness, as in BIP342 (line 251).
- **Signature message.** BIP342's message with `key_version` 0x03 for SHRINCS and the leaf version
  0xc2 in `tapleaf_hash` (lines 227–240). It commits to `sha_prevouts`, `sha_amounts` and
  `sha_scriptpubkeys` unless `SIGHASH_ANYONECANPAY` is used, to the input's annex if present, and to
  no other witness element.
- **Relay.** The reference implementation relays tapscript stack items of up to 5,778 bytes in 0xc2
  leaves and keeps 80 bytes in 0xc0 leaves (lines 476–481).
- **SHRINCSnet.** The running signet assigns leaf version 0xc2 of P2MR outputs to other rules and
  follows an earlier draft in 0xc0; implementations of this draft do not follow its chain
  (lines 465–468).

## The two requirements of §14

**A carrier leaf meets the first requirement, an unsigned place for the bundle.** A P2MR output with
the leaf

    OP_DROP <48-byte SHRINCS key> OP_CHECKSIG

of version 0xc2, spent with the witness `<sig> <bundle> <script> <control block>`, places the bundle
second, as ES8 §3 and §6 expect, and removes it before the signature check. No signature covers a
witness element other than the annex, so the bundle is unsigned. The annex cannot hold it, because the
carrier's own signature commits to its annex. The bundle raises the sigops budget by its own size and
incurs no charge.

**The signature message meets the second.** Under `SIGHASH_DEFAULT` (no hash-type byte) or
`SIGHASH_ALL` (0x01) the message commits to every input's outpoint, amount and scriptPubKey, as §8's
challenge check (`CHAL.CARRIER_SIGNATURE`) requires. Verifying it as data, outside script execution,
needs the carrier leaf's script (for `tapleaf_hash`), `key_version` 0x03 and `codesep_pos` 0xffffffff.
With a fixed carrier leaf template, a challenge can rebuild all three from the declared key, so no new
field is needed in the committed form. That is an inference from the draft; it has not been built.

**Deployment gate.** The gate asks that the carrier leaf can consume a 6,000-byte element of the
initial stack. Hashstone's vectors show it in a P2MR output: "p2mr/c2_drop: a 6000-byte element in
leaf version 0xc2" succeeds and the 6,001-byte case fails, as do the same cases in P2TR
(`bip-tapscript-c2/test-vectors.json`).

## Three points to settle before pinning (from review, 2 January 2027)

**The hash type must be enforced, not assumed.** Only `SIGHASH_DEFAULT` and `SIGHASH_ALL` commit to
every input's outpoint, amount and scriptPubKey. BIP341 also allows `SIGHASH_NONE`,
`SIGHASH_SINGLE` and the `SIGHASH_ANYONECANPAY` forms, which do not. Today the stand-in enforces the
rule by its shape: its signature is exactly 64 bytes with hash type 0x00 (`ES8.md` §1), so no other
hash type can be expressed. A SHRINCS signature of S or S + 1 bytes can carry any hash type, so that
protection goes away with the stand-in. Revision 8.8 would state as an invariant that a carrier
signature authorizes only with hash type 0x00 (no hash-type byte) or 0x01, both when the carrier is
spent and when a challenge verifies it as data, with its own reason (for instance
`CHAL.CARRIER_SIGHASH`, as `EV.U_SIGHASH` does for U) and negative vectors for each other hash type.
An empty signature is an unsatisfied check, never an authorization.

**One fixed carrier template.** ES8 today defines two different things on purpose: the authorizing
predicate that makes a P2TR script-path spend E0, which `OP_CHECKSHRINCSADD` never satisfies, and a
carrier's authorizing check, which may sit beside other checks. Rather than carry that distinction
over, revision 8.8 would fix the carrier leaf to exactly one script, `OP_DROP <48-byte SHRINCS key>
OP_CHECKSIG`, pushed as shown (`0x75 0x30 <48 bytes> 0xac`), in leaf version 0xc2. A challenge then
knows where the signature is, rebuilds `tapleaf_hash` from the declared key, and uses `key_version`
0x03 and `codesep_pos` 0xffffffff. Other leaves with a qualifying check could be allowed later if a
use appears. This closes the first open question below.

**Activation is a consensus condition, not an assumption.** Before Hashstone activates, every spend
of a P2MR output is valid without a signature, so a carrier could not have performed any verified
check. Revision 8.8 would state: ES8 consensus enforcement MUST NOT activate at any height at which
the `hashstone` deployment is not active; if it has not activated, ES8 remains inactive. If Hashstone
is active and ES8 is not, Hashstone's rules apply alone, and ES8 adds no classification, evidence,
escrow or settlement rule. In full:

| Hashstone | ES8 | Treatment |
| --- | --- | --- |
| inactive | inactive | Today's rules |
| active | inactive | Hashstone's rules; no ES8 classification, evidence, escrow or settlement |
| inactive | would be active | ES8 stays inactive at that height: its deployment counts as active only where `hashstone` is active |
| active | active | Both |

## Rebuilding a carrier's signature message in a challenge

A challenge verifies each committed carrier's signature as data (§8, `CHAL.CARRIER_SIGNATURE`).
Today that algorithm is written for the stand-in's BIP341 key-path message (`ES8.md` §1). Revision 8.8
would replace it with a byte-level algorithm for the fixed 0xc2 carrier, with its failure conditions
and its own vectors. Its steps:

1. From the carrier's declared prevout, take the 48-byte key from the fixed script and rebuild the
   script bytes `0x75 0x30 <key> 0xac`.
2. `tapleaf_hash` = *hash<sub>TapLeaf</sub>*(0xc2 || `compact_size`(51) || script).
3. Split the signature by its indicator byte (S or S + 1 bytes); fail unless the hash type is 0x00
   (no byte) or 0x01, or if the signature is empty.
4. Build the BIP342 message: BIP341's `SigMsg` for that hash type with extension flag 1, over the
   committed transaction and the declared prevouts of all its inputs, then `tapleaf_hash`,
   `key_version` 0x03 and `codesep_pos` 0xffffffff.
5. Verify with `shrincs_verify(msg, sig', "bitcoin/tapscript", key)`.

The inputs to step 4 are those ES8 already uses, not live UTXO data, and that choice is deliberate
(§8, "What the anchor proves"). The anchored leaf proves the declared prevouts and change list were
fixed at anchor time. Each carrier's signature proves its key signed over exactly those prevouts, so
none can be invented. U's amount is taken from E's descriptor. Carriers' declared values are used only
for the change cap, and whether the carriers still exist is not proven and not needed, so a historical
carrier spent since still verifies. The algorithm must not look up real prevouts.

Vectors would give, for each case, the script bytes, the key, `tapleaf_hash`, the hash type, the
message, the signature and the expected result. Whether the control block's Merkle path must also be
carried in the committed form, or whether the key alone is enough because the leaf is fixed, is for
8.8 to settle: the message commits to `tapleaf_hash`, not to the output's Merkle root.

## Limits, kept apart

| Limit | What it is |
| --- | --- |
| 6,000 bytes | ES8's maximum bundle, one witness element (§6, revision 8.7) |
| 6,000 bytes | Hashstone's consensus maximum for any element of a 0xc2 leaf |
| 5,778 bytes | The reference implementation's relay limit for tapscript items in 0xc2 leaves; a bundle above it is valid but does not relay there |
| 4,615 bytes | The longest stateful SHRINCS signature under BIP363 at `19e39029f7`; 5,777 stateless |

ES8's 6,000-byte allowance does not promise relay. The 6,000-byte element limit applies to every
element of a 0xc2 leaf, which is a cost Hashstone accounts for (its Implementation assumption), not
one ES8 adds.

## Tests a real P2MR carrier needs

- The P2MR output commits to the carrier leaf, and the control block verifies.
- The carrier signature commits to every input: changing any input's outpoint, amount or
  scriptPubKey makes it fail.
- Adding an input to the committed transaction after signing makes the carrier signature fail in a
  challenge.
- Changing only the bundle does not.
- The largest valid bundle (6,000 bytes) with the largest valid signature (a 5,777-byte stateless
  signature plus a hash-type byte) in one carrier input is valid: the element limit holds for each,
  and the budget, raised by the witness size, covers the 1,000 charge.
- Every hash type other than 0x00 and 0x01, and an empty signature, fail to authorize, at the
  carrier's spend and in a challenge.
- An oversized or malformed bundle is rejected by ES8 whatever the carrier signature.
- At a height where `hashstone` is inactive, no ES8 rule applies.

## What ES8 would have to change (revision 8.8)

1. **The authorizing SHRINCS predicate (§1).** It names `OP_CHECKSHRINCSVERIFY` and `OP_CHECKSHRINCS`
   in leaf version 0xc0. Under Hashstone the same two templates become a 48-byte push (opcode 0x30)
   followed by `OP_CHECKSIGVERIFY` anywhere in a 0xc2 leaf, or by `OP_CHECKSIG` as its last
   instruction. `OP_CHECKSIGADD` would still never qualify. Keys of 32 or 66 bytes in the same leaf
   would neither set nor clear the record, as other signature checks do today. Before activation a
   0xc2 leaf is an undefined leaf version and valid unconditionally, so the predicate still only ever
   refuses.
2. **The carrier's authorizing check (§1).** Under Hashstone it would be the fixed carrier leaf
   described above, in a P2MR output. A spend whose checks use only 32-byte or 66-byte keys
   (secp256k1, P-521) cannot carry a bundle.
3. **The SHRINCS version.** BIP363 at `19e39029f7`, in place of SHRINCS 0.2.0. The index width changes
   from ⌈min(D, 64)/8⌉ to ⌈min(D, 32)/8⌉ bytes, so the longest stateful signature is 4,615 bytes
   instead of 4,619. `vendor/shrincs_0_2_0.py` would be replaced with the pinned BIP363 reference, and
   every SHRINCS vector regenerated.
4. **Charges.** 250 (stateful) and 1,000 (stateless), in place of the pinned draft's 75 and 750.
5. **Element limit.** 6,000 bytes for every element of a 0xc2 leaf, in place of "in a script that
   contains one of the three opcodes".
6. **The carrier and its challenge check.** The stand-in carrier (a version-4 program checked with a
   BIP340 key-path signature) would give way to the P2MR carrier leaf above, and §8's challenge check
   would verify a SHRINCS signature over a 0xc2 script-path message. The prototype would need P2MR
   spending, which it does not implement today.
7. **Reason IDs (§17).** The `SIG.TAPSCRIPT_CHECKSHRINCS*` reasons would be removed or renamed, and
   reasons added for the 0xc2 signature check.
8. **External vectors.** `vectors/hashcover_pq_script_assets.json.gz` would be replaced by
   Hashstone's 200 vectors (134 `c2/`, 50 `p521/`, 16 `p2mr/`).
9. **Activation.** ES8 would be active only where the `hashstone` deployment is active, as in the
   table above.
10. **Hash type and template.** The hash-type invariant and the fixed carrier template above, each
    with its own reason ID and negative vectors.

Nothing in §2–§13 changes: the committed form, the bundle format, the 6,000-byte bundle limit,
escrow, challenges and settlement are independent of which output type carries the bundle. The
relay guidance of 5,778 bytes already matches Hashstone's reference policy.

## Compared with Waystone

The carrier leaf works the same way under both: drop the bundle, then check a SHRINCS signature
that commits to every prevout. The differences that matter to ES8 are how a SHRINCS key is
recognized (a 48-byte key under Hashstone; a key-type byte with bit `0x40` under Waystone), the
SHRINCS context (`bitcoin/tapscript` under Hashstone, `bitcoin0` under Waystone), and whether
`SIGHASH_DEFAULT` is allowed (yes under Hashstone, no under Waystone). A carrier section written
against one of them needs those three points adjusted for the other (`docs/WAYSCRIPT_CARRIER.md`).

## For a Core implementation

Hashstone's reference implementation is a branch of Bitcoin Core's development tree (version
32.99.0 in `CMakeLists.txt`), not a release. It already contains BIP360, leaf version 0xc2, SHRINCS
and P-521 verification, the shared-element optimization, the relay policy and the `hashstone`
deployment. An ES8 patch built on it would add ES8's rules only. The repository also has a branch
named `hashstone` (head `b0917c0`, committed later on 22 December 2026) that appears to restructure
the same work into separate commits; which of the two branches its authors maintain should be
confirmed before pinning one.

## Open

- Whether other carrier leaves should be allowed beside the fixed template. Not for now.
- Which of the two reference branches the authors maintain. Revision 8.8 would pin a commit and the
  hashes of the files it relies on, not a branch name.
- Whether a post-trigger spend of a P2MR output that relies only on secp256k1 or P-521 keys should
  be escrowed (`ES8.md` §15). Hashstone allows such leaves, so the question is live under it.
- BIP363 and Hashstone are drafts. This note holds only for the commits named above.
