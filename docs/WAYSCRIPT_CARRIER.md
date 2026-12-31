# Can a Waystone output carry an ES8 bundle? (draft note, 31 December 2026)

ES8 cannot deploy until the post-quantum output type gives the carrier an unsigned place for the
evidence bundle, and a signature mode that commits to every input's prevout (`ES8.md` §14). On 30
December 2026 the Waystone authors published draft BIPs for the whole of Waystone. This note checks
them against §14. It reads Wayscript at `411ae09` and Waystone at `e656aab` (`BitcoinWaystone/bips`,
pull requests 1 and 2). Both are drafts, and the answer below holds only for these commits. This note
adds no rule.

## Summary

The drafts appear to meet both requirements without any change to Waystone, through a carrier leaf
that removes the bundle with `OP_DROP`. The annex cannot hold the bundle, because Wayscript signatures
commit to it. That makes a workable carrier possible in principle; it does not resolve the carrier
interface. Using the leaf route changes what ES8 has to specify about carriers in five places, listed
at the end, and those changes would be a new revision of the rules, not made here.

## What the drafts say

- **Output type.** Waystone is a native segwit output of witness version 2 whose program is the root
  of a script tree, as in BIP-360's P2MR, with no key path. Its leaves use a new leaf version,
  Wayscript (`0xc2`); every other leaf version, including `0xc0`, is undefined and spendable by
  anyone who knows the script and its Merkle path (Waystone, Specification).
- **Key types.** A Wayscript public key starts with a key-type byte whose bits select secp256k1
  (`0x01`), secp521r1 (`0x02`) and SHRINCS (`0x40`); several bits make a hybrid that needs a valid
  signature from every component. `0x01` is secp256k1 alone. A type with any other bit is unknown,
  and any non-empty signature passes it (Wayscript, Key types).
- **Element size.** An element of the initial stack may be up to 6,000 bytes, in place of BIP342's
  520. Pushes in the script stay limited to 520 bytes. An element over 520 bytes may be moved,
  dropped, measured by `OP_SIZE` or consumed by a signature opcode; any other executed opcode that
  reads or copies it fails. `OP_DROP` is listed as allowed (Wayscript, Script execution, item 2).
- **Annex.** If a P2MR input's witness has at least two elements and the last starts with `0x50`, it
  is an annex. Unless a signature uses `SIGHASH_ANYONECANPAY`, its message commits to the annexes of
  every P2MR input in the transaction (`sha_annexes`), and with `SIGHASH_ANYONECANPAY` it still
  commits to its own input's annex (Wayscript, Signature message).
- **Signature message.** Unless `SIGHASH_ANYONECANPAY` is used, the message commits to
  `sha_prevouts`, `sha_amounts` and `sha_scriptpubkeys`, that is, to every input's outpoint, amount
  and scriptPubKey. Every signature ends in an explicit hash type; `0x00` (`SIGHASH_DEFAULT`) is not
  allowed, and `0x01` is `SIGHASH_ALL`. The message also commits to the leaf and its Merkle path
  (`leaf_path_hash`), to the whole public key and to the epoch byte `0x01`. It commits to no witness
  element other than an annex.
- **SHRINCS.** A SHRINCS component is verified with BIP 363's `shrincs_verify` and the context
  `bitcoin0`, not the `bitcoin/tapscript` of the `OP_CHECKSHRINCS` draft that ES8 currently pins.

## The two requirements of §14

**A carrier leaf meets the first requirement, an unsigned place for the bundle; the annex does not.** The annex is covered
by the carrier's own signature, so a bundle there would have to be signed by the carrier, while the
carrier's signature is part of the committed transaction whose anchor the bundle proves. That is the
circularity §14 exists to avoid. An ordinary witness element is covered by no signature. A carrier
leaf such as

    OP_DROP <SHRINCS key, type 0x40> OP_CHECKSIG

spent with the witness `<sig> <bundle> <script> <control block>` places the bundle second, as ES8
§3 and §6 already expect, removes it before the signature check, and stays within the large-element
rule because `OP_DROP` neither reads nor copies the element. Under the draft's stated budget rule,
the bundle increases the witness size from which the signature budget starts, and the bundle itself
incurs no signature-verification charge. This has not been confirmed against a Waystone
implementation, because none exists yet.

**`SIGHASH_ALL` (`0x01`) meets the second, a signature mode committing to every prevout.** Wayscript has no
`SIGHASH_DEFAULT`, so a carrier signs with an explicit `0x01`.

## What this changes in ES8

1. **The carrier is a leaf convention, not a slot of the output type.** §14 asked for an item "that
   the type's own rules ignore". Under Wayscript the rules do not ignore it; the leaf drops it. A
   carrier output must therefore contain such a leaf from the moment it is created, and an owner who
   wants an E1 rescue must hold a carrier output of that form when the rescue is signed. ES8 would
   need to fix the carrier leaf's form, so that wallets build the same leaf and validators can find
   the carrier's key.
2. **A carrier without a bundle.** ES8's committed form gives every carrier exactly one witness item,
   its signature (§8, `CHAL.HAS_BUNDLE`). Under Wayscript a carrier's witness always has at least the
   signature, the script and the control block, and a leaf that drops an element needs an element to
   drop. ES8 would need either a second carrier leaf without `OP_DROP`, for inputs that carry no
   bundle, or a rule that treats an empty second item as no bundle. The one-witness-item rule would
   become a rule about the carrier leaf's witness without its bundle.
3. **Verifying a carrier signature as data.** Since revision 8.5.2 a challenge verifies each committed
   carrier's signature against its declared prevout "with the BIP341 default hash" (§8, §14). Under
   Wayscript that is the Wayscript signature message, with hash type `0x01`, the carrier leaf's
   `leaf_path_hash`, the whole public key, `sha_annexes` and epoch `0x01`, and for a hybrid key every
   component's signature. The verifier needs the carrier's leaf and key, which the committed
   transaction's witness contains; a fixed carrier leaf form makes them easy to find. Unlike the
   stand-in, a committed Wayscript carrier is not an executable spend: with its bundle removed, the
   leaf's `OP_DROP` would consume the signature. A challenge would therefore authenticate the carrier's
   leaf and signature as data, by a procedure defined independently of script execution. It would check
   that the script and control block prove the leaf against the declared prevout's program, that the
   leaf is one of the permitted carrier templates, and that the signature verifies with `SIGHASH_ALL`
   and without `SIGHASH_ANYONECANPAY`.
4. **Size.** The 6,000-byte cap applies to the bundle as one element, as §14 already assumes for
   Hashcover, so its estimate of 5 to 10 E1 or E3 entries, or about 140 E5 entries, per bundle stands.
   Splitting a bundle across several dropped elements would need a leaf that drops a fixed number of
   them and a change to the bundle grammar. The maximum bundle size is still open (§15).
5. **Pinned texts.** ES8 pins the `OP_CHECKSHRINCS` draft for SHRINCS checks, with the context
   `bitcoin/tapscript`. A Waystone carrier would be verified with BIP 363 and the context `bitcoin0`,
   so the pinned texts and the definition of an authorizing check would change with the output type.

## The same question under BIP-360 with `OP_CHECKSHRINCS`

The other route ES8 already assumes is a BIP-360 P2MR output whose leaves use the `OP_CHECKSHRINCS`
draft that ES8 pins (`MINIMAL_CORE.md`). This section reads that pinned text; BIP-360 itself was not
reread for it, and the prototype does not implement P2MR, so nothing here has been tested.

- **The bundle fits as one element.** The pinned draft states that P2MR executes leaf version `0xc0`
  tapscript unchanged and adds no signature scheme of its own, and that the opcodes work in P2MR
  leaves. In any script that contains one of the opcodes, the 520-byte limit on initial stack elements
  and pushes is raised to 6,000 bytes, and all other opcodes operate on such elements normally. A
  carrier leaf of the form `OP_DROP <SHRINCS key> OP_CHECKSHRINCS`, spent with
  `<sig> <bundle> <script> <control block>`, therefore holds a bundle of up to 6,000 bytes and removes
  it before the signature check, as the Wayscript leaf above does.
- **The signature mode needs no change.** The signature message is BIP341's, so `SIGHASH_DEFAULT`
  and `SIGHASH_ALL` commit to every prevout, and the "BIP341 default hash" wording of §8 applies as
  written, with the carrier leaf's tapleaf hash. The annex is signed under BIP341 as well, so it is
  not a place for the bundle here either.
- **Most of the five changes above still apply.** The carrier is still a leaf convention (1), a
  carrier without a bundle still needs a second leaf or an empty-item rule (2), and a committed carrier
  still has to be authenticated as data rather than executed (3). The size estimate (4) stands. The
  pinned texts (5) do not change, because this is the route they already describe.
- **Relay is narrower than consensus.** The pinned draft notes that Bitcoin Core relays tapscript
  witness items of at most 80 bytes in P2TR and P2MR spends, and that its reference implementation
  raises this to 5,778 bytes, one signature with its hash type, for scripts containing the opcodes. A
  bundle between 5,779 and 6,000 bytes would be valid in a block but would not relay under that
  policy. Either the policy would allow a dropped carrier element up to the consensus limit, or ES8
  would cap the bundle at 5,778 bytes for this route.

## Still open

Relay policy for Waystone spends is not yet published, and Waystone's reference code and test vectors
"are to follow". Whether a relay policy would accept a 6,000-byte dropped element is therefore unknown.
The drafts are under review and may change; this note should be rechecked against each new commit, and
the normative changes above are best made once they settle.

Before the carrier interface can be treated as resolved, a revision of ES8 would need at least the following.

- a real serialized P2MR carrier transaction in the prototype, replacing the stand-in;
- both carrier templates, with and without a bundle, and the exact bundle position as a rule;
- a bundle of the maximum size;
- a challenge that verifies a committed carrier signature from the transaction without its bundle;
- a test that changing the bundle leaves the carrier's signature message unchanged, while changing any
  committed prevout changes it;
- acceptance by nodes without the fork, and rejection reasons for an invalid carrier leaf, control
  block or signature mode;
- differential vectors for both templates, checked by a second implementation.
