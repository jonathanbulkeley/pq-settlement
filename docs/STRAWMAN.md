# Bitcoin post-quantum migration: a strawman

Dec 8, 2026 · Jonathan Bulkeley, Mycelia Signal

## Summary

This strawman proposes a migration for Bitcoin that never freezes coins: prepare now without a fork, add a post-quantum spend path, and change the rules for exposed legacy keys only after a break of secp256k1 keys is demonstrated on-chain, by a quantum computer or by classical cryptanalysis. Even then, legacy spends still settle. Under evidence-graded settlement, spends backed by evidence timestamped before that demonstration settle at once, and other legacy spends wait out a public challenge window in which pre-trigger evidence, or a commitment with a lower declared bound, can reclaim them. Coins that nobody defends settle to whoever can sign for them; the section "Why this proposal does not freeze coins" sets out why.

Phase 4 is evidence-graded settlement. After the trigger, a legacy spend backed by evidence anchored before the trigger (a pre-signed rescue, or a PACT whose recovery key signs the spend) settles immediately. Any other legacy spend goes into an escrow output for a window W, during which pre-trigger evidence, or a post-trigger commitment with a lower declared bound, can reclaim it; otherwise it settles to the spender. Consensus keeps no claim state beyond the UTXO set and block headers. That protection for owners who commit only after the trigger assumes the attacker does not already have their key: an attacker who learned a public key off-chain, or breaks a key before its owner commits, wins.

It rests on one observation. Once anyone can derive a private key, with a quantum computer or by classical cryptanalysis, an attacker knows everything the owner knows about that key, and only evidence created before that moment (Q-day) can tell them apart. Consensus cannot see Q-day, only the on-chain trigger, so what the protocol can actually check is evidence timestamped before the trigger. The gap between the two is the main residual risk. So the most valuable step is the cheapest: have wallets create that evidence now, automatically, before the gap can grow. Nobody outside the agencies and AI companies involved can say whether it is still zero (see the December 2026 note below).

**Evidence, not ownership.** The settlement rules rank evidence of earlier control, not ownership. The first valid pre-trigger evidence to confirm wins, so a current controller who spends first keeps the coins, and a former controller who kept a PACT or a rescue wins only by spending first. A PACT proves who controlled a key when it was made, not who controls it now. Because consensus keeps no PACT or claim state, nothing has to expire, so there is no sunset.

**December 2026 context.** Four events in one week change the urgency, not the design.

- **2 December.** The NSA, CISA and the White House Office of the National Cyber Director said U.S. frontier AI companies had privately disclosed discoveries affecting some cryptography in current use, and that these do not present an immediate and widespread threat. The NSA's inventory guidance flags every elliptic curve except P-384 and P-521, which by exclusion includes secp256k1. It is publicly unknown whether secp256k1 is affected, and whether the threat is classical, quantum or both. The canary trigger works either way, because it detects the ability to derive a key, whatever the method.
- **3 December.** Nine Bitcoin developers, including Pieter Wuille and Matt Corallo, made post-quantum signatures their top priority, with draft proposals targeted for the end of January 2027: a signature scheme, rules for checking it in Script, and at least one new output type. That is this strawman's Phase 2. Phase 1 PACTs, the trigger and contestable settlement are the parts nobody else is yet building.
- **4 December.** Espresso Systems published PQSB, a way to spend under hash-based one-time signatures with no consensus change (see Phase 2).
- **8 December.** Ten Bitcoin developers proposed a new output type: a Merkle tree of Tapscript-like scripts (like P2MR) with SHRINCS leaves, an optional hybrid SHRINCS+P-521 signature, and P-521 leaves that a Tripwire can disable after a break. It responds to claimed classical advances against secp256k1, not only quantum ones, and takes no position on freezing or burning existing coins. Phase 4 is designed to sit beside it: its post-quantum leaves are the natural carrier.

One consequence for Phase 1. If anyone already holds a private break of secp256k1, PACTs made from now on are weaker for exposed keys, because that party can make equally old ones; for hidden keys they keep their full value, because the attacker lacks the public key. Either way, the case for wallets creating PACTs immediately is stronger, not weaker.

This is a discussion draft. It assembles existing proposals (SHRINCS, BIP-360, PACTs, commit/reveal, and BitMEX Research's canary and safety window) with one addition we have not seen proposed elsewhere. BitMEX Research has proposed holding legacy spends in a safety window and freezing them if the canary fires during it. This strawman instead lets evidence timestamped before the trigger contest a spend during that window, and otherwise lets it settle. Adam Back has described the same idea in an interview (December 2026): a small transaction that commits a hash about old coins and lets their owner take back a quantum thief's escrowed spend. This strawman specifies that idea. Earlier proposals that commit evidence in advance (Phlebas's "third option", December 2025; shinobimonkey's layered recovery, July 2026) freeze or restrict coins without it instead of escrowing their spends. That contestable settlement window is now specified byte for byte, with a prototype and an independent second implementation, but no person has reviewed it yet. An earlier design of Phase 4, and why it was replaced, is summarised in the appendix.

## Principles

**Governing principle.** Protect what can be protected with evidence that predates the attacker's knowledge and can be checked mechanically. Settle what cannot. Do not make Bitcoin's consensus layer an ownership court.

Every mechanism in this strawman is tested against that principle. A mechanism passes only if all three of the following hold: the attacker cannot forge its evidence; a node can check it from the transaction, the spent coin's entry in the UTXO set and block headers, with no judgement and no stored claim records; and it never stops a validly signed spend from settling in the end. Evidence that predates the attacker's knowledge means evidence made before the trigger, or, for a key whose public key was still hidden, a commitment made before that key became public.

Seven rules shape every phase below.

1. **No freeze.** No consensus rule disables a coin because its owner did not migrate. A freeze is any rule under which a validly signed spend never settles; a delay that always ends in settlement is not one. Temporary delays are allowed, including a delay on unbacked legacy spends after the trigger; indefinite locks are not. Getting coins back from a thief, however, depends on having valid evidence and presenting it in time.
2. **Evidence the attacker could not have made.** After Q-day an attacker and an owner hold the same key, so the protocol can only favour owners through evidence made earlier: before the trigger, or, for a key that was still hidden, before the key became public. Consensus can verify only that evidence predates the on-chain trigger, not that it predates Q-day; anyone able to break keys before the trigger can create evidence too.
3. **Trigger on capability, not a date.** Legacy-key rules change only when a break of secp256k1 keys is demonstrated on-chain, whether by a quantum computer or by classical cryptanalysis, never on a fixed schedule that could be years early or late.
4. **Optional before mandatory.** Post-quantum spending arrives as a hidden extra path in newly created outputs, so nobody has to change behaviour until there is a reason. Existing outputs do not gain this path; their owners must move coins to use it.
5. **Leave value judgements to the community.** Coins nobody can claim settle by default to whoever can spend them, for the reasons in "Why this proposal does not freeze coins". Anything added on top, such as a fee pool or a rate limit, is stated as a choice, not settled by the design.
6. **Network health, not price.** Decisions are judged by their effect on the network's healthy functioning: predictable validity rules that apply to everyone, no confiscation and no judgement of ownership, consensus code small and stateless enough to review and run cheaply, censorship resistance, fungibility, and avoiding a chain split. They are not judged by their expected effect on the price of bitcoin; price will land where it lands over a long period. Price and security are linked, because the security budget is paid in coins whose value the market sets, so a rule that predictably undermined confidence would fail this test, but as a health problem, not a price problem.
7. **Build for a century.** Bitcoin's issuance schedule runs to about 2140; its rules were written on a horizon longer than any of its participants' careers. Every rule in this proposal is judged by whether it still works, unattended, a hundred years from now: when today's developers, companies and exchanges are gone, the post-quantum scheme has itself been replaced, and nobody remembers why a rule was written. That favours rules that are mechanical and need no committee to apply; consensus state that does not grow forever (the UTXO set and headers, nothing else); processes that end, so that every escrow settles within W and leaves nothing behind; and evidence that anyone can still check with the chain alone. It rules out designs that must be administered indefinitely. Short-term effects, on this cycle's price, on this year's market structure, or on whoever holds coins today, are not the test.

*Roadmap: Phase 1 (now, no fork) → gate → Phase 2 (first soft fork: a post-quantum spend path) → gate → Phase 3 (the trigger) → gate → Phase 4 (evidence-graded settlement for legacy keys).*

Each phase opens only when the gate before it is passed. Owners who move to post-quantum outputs in Phase 2, and spend through a post-quantum check, are never touched by Phase 4. Owners who only make a pre-signed rescue or a PACT in Phase 1 can still spend their legacy coins after the trigger: their evidence-backed spends settle at once, and their evidence reclaims any unbacked spend of their coins within the window.

## Phase 1: now, no fork

Everything in this phase works on today's Bitcoin and helps under any later policy, so the work should start regardless of how the debate ends. Formal prerequisite: specification, review and wallet implementation can start now, but users should not be encouraged to make PACTs at scale until the PACT derivation and signing have had independent cryptographic review and at least two independent wallet implementations produce and verify the same PACTs and backed payments from published vectors (see "Gates before PACTs at scale").

- **Automatic proofs of control in wallets.** On an ordinary update, each wallet creates a private proof of control for every key it holds and timestamps a hash of it with OpenTimestamps. Paradigm's PACTs give the construction: a BIP-322 signature over a message naming the network, the scriptPubKey and a random 32-byte salt, committed as SHA256(tag ‖ salt ‖ SHA256(signature)). Nothing reaches the chain except a hash inside an OpenTimestamps tree. BitMEX Research described an on-chain predecessor, a pre-Q-day commitment in a setup transaction (optionally one Merkle root covering thousands of outputs), and judged it of limited use because owners able to act could simply move their coins. The case here is the owners who will not move coins: a PACT costs nothing on-chain and reveals nothing.
- **Proofs that survive a lost backup (proposed here).** PACTs store the salt, the signature and the timestamp file, so losing them loses the proof. If the salt is instead derived from the wallet seed and the signature is made deterministic, a wallet restored from its seed can rebuild the proof, and only the timestamp file must be kept. That file reveals nothing without the salt, so it can be stored anywhere, including by the public calendar servers. The owner then needs only the seed, which they need anyway. The salt and signature are different: under a PACT that commits to no recovery key, anyone holding them, or holding the salt and able to derive the key, could choose where the coins go, so they would need the same care as the key; with the recovery-key commitment described below, they are harmless without the seed. This variation needs review: a derived salt must not leak anything about the seed, and signing devices must support it. The earlier study (see the appendix) specifies a v2 PACT byte for byte, with test vectors, but its seed-derived cryptography is not validated for production wallets until independent review covers seed handling, signing-device interfaces, deterministic control proofs for every script type, and interoperability between independent wallets. Because wallet behaviour decides whether merchants are paid, interoperability testing is a deployment precondition, not a convenience. PACTs itself notes that multisig, custodial and hardware wallets need careful standardization, and that being able to sign a message from an address is not the same as being able to spend from it.
- **A standard proof format.** One specification for what a valid pre-trigger proof contains, so Phase 4 can accept it. PACTs today gives an illustrative design, not a formal spec, and each key type needs its own construction.
- **Wallet hygiene by default.** Stop reusing addresses, prefer outputs that hide public keys until spent, and surface exposed coins to users.
- **Post-quantum precommitment where useful.** Let users pre-position funds for a future post-quantum path before it is active.

The dependency is coordination, not technology: if major wallets do not ship automatic proofs, the evidence base stays thin and Phase 4 protects fewer people.

### What a proof establishes

A PACT is a proof of prior control, not a proof of ownership. It shows that whoever holds the salt and signature could satisfy a given script before the trigger. Consensus can check that and nothing more.

- **Custodians.** An exchange holding keys for customers produces proofs for those keys, and a challenge pays the exchange. Who the coins belong to beyond that is a legal question outside the protocol, as it is today.
- **Institutions need a framework around PACTs.** The rules rank evidence, not ownership, and that is a central design choice, not a side effect. Institutional use therefore needs a legal and custody framework for who makes a PACT, where its material is kept, and what happens when keys rotate, staff leave or co-signers change. The protocol does not create a custodian's position: a custodian controls the keys and the coins today, with or without PACTs. What it adds is a new way for the wrong party to win: anyone who held a key earlier and made a PACT for it, such as a former co-signer, employee or service provider, can win by spending first, because the first valid evidence-backed spend to confirm wins. Stolen PACT material alone does not do this, because a PACT-backed spend must be signed by the PACT's recovery key, which the thief lacks.
- **Key rotation and succession.** A PACT for a threshold script needs as many signers as a spend, so one former signer cannot make one alone, and a PACT covers one script, so moving coins to a new script and making a new PACT retires every older PACT for them. What the rules cannot safely do is let a later proof override an earlier one: anyone who can break keys before the trigger could then override the owner, and nobody knows when that capability arrived. Coins kept on the same script after authority changed, a lost signer and disputed succession are therefore left to governance and law, not to the rules. For example, if a company's directors made a PACT for its 2-of-3 treasury, the board then changed while the coins stayed on the same script, and the former directors kept the PACT material and its recovery key, they could spend the coins first, or reclaim a later theft's escrow. Owners should move coins to a new script when control changes, before the trigger.
- **Multisig.** A complete BIP-322 proof must satisfy the whole script, so a single participant cannot produce a valid proof for a multisig output alone. Proof creation needs the same quorum as spending.
- **Shared or leaked keys.** If two parties held a key before the trigger, both can hold valid proofs. The rule is deterministic: the first valid evidence-backed spend to confirm wins, and it will sometimes favour the wrong party.
- **Keys broken before the trigger.** An attacker who can break keys before the trigger can create proofs for other people's keys, and then competes with the owner on equal terms: the first valid spend to confirm wins.

The proof is bound to a scriptPubKey, not to a single coin, so one proof can back spends and reclaims of every output paying to that script, including coins received after the proof was made. It is not bound to a recovery destination, because the post-quantum wallet may not exist when the proof is made. It does commit to a post-quantum recovery key: the hash of a hash-based public key derived from the wallet seed, which wallets can compute today without any post-quantum output type. After the trigger that many-time recovery key signs each PACT-backed spend or reclaim directly and chooses its outputs, so stolen PACT material is useless without the seed. The byte-level encoding of this class (E2) is reserved until a recovery-key scheme is chosen and reviewed; pre-signed rescues (E1) need no new key and are fully specified.

## Phase 2: first soft fork, a post-quantum spend path

The first consensus change adds a quantum-safe way to spend, without taking anything away.

- **A hash-based signature opcode.** The leading candidates are SHRINCS and SHRIMPS, both built from SPHINCS+ and relying only on hash functions. Blockstream Research has sketched the opcode as `OP_CHECKSHRINCS` and says it could ship through Taproot, a second Taproot version, or BIP-360's P2MR. The SHRINCS BIP gives signatures of 548 to 4,619 bytes on its stateful path and 5,777 bytes on its stateless fallback, against 64 bytes for Schnorr. SHRIMPS lets several devices restored from one seed sign compactly, at about 2.5 KB a signature. One wallet constraint follows: hash-based keys cannot be rerandomized, so they conflict with the unhardened key derivation that watch-only wallets rely on today.
- **Outputs with two paths.** Wallets create new outputs with today's Schnorr path for normal use and a hidden post-quantum path for later. BIP-360's Pay-to-Merkle-Root (P2MR), a draft output type under SegWit version 2, removes the exposed key path; extending P2TR or a P2Q-style output are the alternatives. On 8 December ten developers proposed such a type concretely: a P2MR-like tree whose post-quantum leaves use SHRINCS or hybrid SHRINCS+P-521, alongside P-521 leaves that a Tripwire can disable. Tim Ruffing's 2025 analysis finds that Taproot's script tree stays a secure commitment against a quantum attacker once key-path spending is disabled, at about 2^81 security rather than the usual 2^128 target. Two caveats came up in the discussion of that paper: a secure output still needs a post-quantum signature to resist an attack in the minutes between broadcast and confirmation, and a script tree is not hidden from anyone who knows the wallet's descriptor.
- **Commit/reveal for keys that are still hidden.** In Tadge Dryja's 2025 proposal, once a proof of quantum computing appears on-chain, each spend must be preceded by a confirmed commitment that binds the public key to the spending transaction, and the first valid commitment wins. It protects outputs whose public key is still behind a hash: P2WPKH, P2SH, P2WSH, and Taproot outputs spent by script path. It does not protect keys already exposed on-chain, because an attacker who knows the key can commit first. For exposed keys, only evidence made before the attacker existed helps, which is the job of Phase 1's proofs and Phase 4.
- **Block space.** Larger signatures may bring a proposal to raise block capacity. Migration itself is not the constraint: the Presidio paper estimates about 90% of bitcoin's value could move in about 4.4 days using a quarter of block space.

Nothing in this phase restricts existing coins. It gives every owner with an upgraded wallet a safe destination. Large signatures and state management may slow that upgrade, so the destination exists before everyone can use it.

**A bridge that exists today.** Espresso Systems' PQSB (December 2026) lets an owner move coins into P2WSH outputs spent under hash-based one-time signatures, with no consensus change. The SegWit version relays as a standard transaction, its spends are about 1,060 vB, and its in-flight forgery security is set between 64 and 95 bits classically, while unspent coins rest at about 150 bits. Each payment needs fresh secrets, nothing has been audited, and its authors warn against securing large sums with it yet. It is a bridge until a native post-quantum output activates, not a replacement for one. PQSB scripts execute ECDSA checks for introspection, so under Phase 4 they count as elliptic-curve inputs and are delayed, but not lost, provided every spending path needs the hash-based signatures (see Phase 4). A freeze that invalidated elliptic-curve checks outright would make them unspendable.

## Phase 3: the trigger

Legacy-key rules change only when a break of secp256k1 keys is demonstrated on-chain, whether by a quantum computer or by classical cryptanalysis, measured by bounties rather than predicted by calendar.

- **A canary** (BitMEX's proposal): a bounty address spendable only by breaking a key with a quantum computer. Its spending is public proof of capability. Dryja's commit/reveal proposal uses a similar on-chain proof of quantum computing: a Taproot script that can be spent only by forging a secp256k1 signature.
- **A canary ladder** (proposed here): a series of bounties on keys of increasing size, on curves of Bitcoin's form y² = x³ + 7. A classical attack on an n-bit curve takes about 2^(n/2) steps, and the public classical records stand at 112 bits (a prime-field curve, 2009) and 113 bits (binary curves, 2014 and 2016). The rungs must therefore start well above that, for example at 160, 192 and 224 bits; a lower rung would only prove classical effort. Dallaire-Demers, Doyle and Foo (2025) publish a graded challenge suite of exactly this kind, calibrated against both classical and quantum cost, which could be adopted rather than invented. The rungs could be checked by Simplicity contracts on Liquid; whether that is practical for non-standard curves is unproven.
- **The activation rule.** Phase 4's rules are written into the Phase 4 soft fork but stay dormant until the top rung, or a proven break of a real-strength key, is claimed.

The known weakness is game theory: an attacker may prefer quiet theft to a public bounty. The ladder narrows that gap, because the lower rungs are claimed while full-strength theft is still impossible; it does not close it.

## Phase 4: evidence-graded settlement for legacy keys

From the trigger T, every spend that relies on an elliptic-curve signature is classed by the evidence it carries. Evidence anchored on-chain before the trigger (pre-trigger evidence) settles the spend at once. Anything else goes into escrow for a fixed window W, during which a holder of pre-trigger evidence (E1 or E2), or of a post-trigger commitment (E3) that meets the bound rules, can reclaim the coins. Priority among E3 commitments goes by declared bound, not by confirmation order or anchor height. Consensus checks when evidence was anchored, not when it was signed. Nothing is ever frozen. The full rules are in `SPEC_ES.md` and their byte-level encoding in `ES8.md`; this section summarises them.

It builds on BitMEX Research's safety window, in which spends from quantum-vulnerable keys are allowed but locked for a period, about 50,000 blocks in their example, and frozen if the canary fires within it. Here the lock always ends in settlement, and evidence anchored before the trigger decides who receives the coins.

**When it applies.** From the trigger T, a height every node computes from headers (a fixed height or a canary block). Before T, legacy spends are ordinary.

**How each legacy spend after T is treated.** The input spending a legacy coin keeps its witness or scriptSig exactly as today. The evidence for all of a transaction's legacy inputs travels in one bundle in the witness of a post-quantum input of the same transaction (a carrier), which nodes without the fork ignore. That placement is what keeps Phase 4 a soft fork; the prototype checks every transaction it accepts against the rules of nodes without the fork.

**Carrier input.** After the trigger, every transaction with an elliptic-curve input must also spend a post-quantum output, whose witness carries the evidence bundle. This holds even for a spend with no evidence, whose bundle carries an E5 entry naming the escrow output for each legacy input. A sponsor can supply the carrier, and its share of the fee, for an owner who has no post-quantum output. A pre-signed rescue must include its carrier when it is signed, so post-quantum outputs must exist before rescues can be made. A transaction signed with SIGHASH_ALL and no post-quantum input cannot gain a carrier later, so after the trigger it is invalid and has to be signed again. The design also depends on the post-quantum output type providing an unsigned witness slot for the bundle. In a Tapscript-like leaf, as in the 8 December design, a carrier leaf that drops the bundle before its signature check provides that slot; what must be agreed is a stack-item size limit large enough for the bundle, which SHRINCS signatures already need.

| Evidence | Outcome | Who can reclaim it |
| --- | --- | --- |
| Post-quantum input (E0) | Ordinary spend | Nobody |
| Pre-signed rescue anchored before T (E1) | Settles at once | Nobody |
| PACT anchored before T, signed by its many-time recovery key (E2; rule specified, encoding reserved) | Settles at once | Nobody |
| Commitment anchored at or after T, with a declared bound, at least k blocks old (E3) | Escrowed for W blocks | Pre-trigger evidence, or a commitment with a strictly lower declared bound |
| None (E5) | Escrowed for W blocks | Pre-trigger evidence, or a commitment whose bound is at least k blocks before the escrow |

E2 is a specified class, not yet a usable one: its encoding is reserved, and it cannot be relied on until the recovery-key scheme, its encoding, wallet implementations and cryptographic review are complete.

An escrow that nobody reclaims within W settles to the spender. Each escrow output commits to the coin it replaced, its class, the spender's destination and, for a post-trigger commitment, its declared bound; old nodes see it as an unknown witness version, as they saw SegWit and Taproot outputs before those upgrades. Nothing is ever frozen. The rules cannot tell a thief from a salvager of abandoned coins, and do not try: evidence decides, not intent.

**Which spends are covered.** Every secp256k1 spend from an existing output type after T is classed, not only spends from keys known to be exposed. Outputs of the new post-quantum type are outside these rules, including its P-521 leaves, which that type's own Tripwire governs. Detecting exposure would need an index of every public key ever revealed, which pruned nodes cannot build, and a key shown off-chain (an extended public key shared with a service, a Lightning channel, a signed message) looks hidden to every node. Classing every elliptic-curve spend needs no chain history. A spend that runs an authorizing post-quantum check is class E0 and is untouched; a hybrid spend counts only if its post-quantum check signs this transaction, under a key the script fixes, with a result the script depends on.

**Hidden keys.** An owner whose public key is still hidden can commit to her own spend after the trigger (E3) before broadcasting it, declaring a bound before she signs. An attacker who learns the key from her broadcast anchors his own commitment later, so he cannot hold the lower bound. If miners delay her spend and his confirms first, her commitment can reclaim his escrow within W, provided her declared bound is low enough (the specification gives the exact condition). Against someone who learned the key off-chain before she committed, only pre-trigger evidence protects her.

**What it protects, exactly.**

- Owners on a post-quantum spending path are protected by that path.
- Owners with pre-trigger evidence are protected against later evidence, subject to one rule: the first valid pre-trigger spend to confirm wins. A former controller who kept a PACT or a rescue can win by spending first; so can the current controller.
- Owners relying on a commitment anchored after the trigger are protected only if no attacker committed with a lower declared bound first. An attacker who learned their public key off-chain, or broke the key before they committed, wins.
- Miners who censor an owner's reclaim for the whole window W defeat it. W bounds the protection; it does not guarantee it.

**Worked example.** Alice owns a legacy coin U. Before the trigger her wallet signs a rescue that sends U to her post-quantum address and anchors a commitment to it in a block below T. After the trigger, Bob derives her key.

- **Bob's spend.** Bob signs a transaction spending U. With no evidence it is class E5; with a commitment of his own anchored after the trigger it is class E3. Either way, the rules accept it only if U's full value goes into an escrow output E, and escrowed value pays no fee.
- **Bob tries to move E early.** Before height e + W, where e is E's creation height, E can be spent only by a valid reclaim.
- **Alice reclaims.** Before e + W, Alice, or anyone holding her evidence, broadcasts a transaction spending E that carries her rescue and its anchor proof. Nodes check the anchor against block headers they already hold, her signature against U, and that the transaction pays exactly the outputs her rescue fixed; any difference is fee. A copy of her reclaim pays the same outputs, so copying it gains nothing.
- **No reclaim.** At e + W, E can be spent only to Bob's destination.
- **No rescue, hidden key.** If Alice had made no rescue but her key was hidden until she spent, her post-trigger commitment with the lower declared bound reclaims Bob's escrow in the same way.

The byte-level vectors walk through these cases transaction by transaction.

**Transactions with several inputs.** Each legacy input creates its own escrow output and is reclaimed by its own evidence, so a sweep of many victims leaves each owner's coins in a separate escrow, and nothing groups them. In a transaction mixing legacy and post-quantum inputs, only the legacy inputs' value is escrowed; every other output must be funded by inputs that are not escrowed. Because escrowed inputs pay no fee, a miner who has derived a key cannot take a victim's coins as fee in his own block. A pre-signed rescue commits to its whole transaction, so a rescue spending several coins settles all or nothing; wallets should make one rescue per coin.

**Payment finality for recipients.** A payment funded by a quantum-vulnerable key is final at once only if it carries pre-trigger evidence. Otherwise it is pending until its escrow settles. Escrow outputs use their own witness version, so wallets can recognise them and should show them as pending; exchanges and merchants should not credit them earlier. Most of that software credits on confirmation today, so it has to be updated before activation, and a recipient that has not updated carries the risk itself.

| Payment funded by | Final when | Who can still redirect it |
| --- | --- | --- |
| A post-quantum output | It confirms | Nobody |
| A legacy key, with a pre-signed rescue or a PACT signed by its recovery key | It confirms | Nobody |
| A legacy key, with a commitment anchored after the trigger | Its escrow settles, W blocks after it confirms | Pre-trigger evidence for the coin, or a commitment with a lower declared bound |
| A legacy key, with no evidence | Its escrow settles, W blocks after it confirms | Pre-trigger evidence, or a commitment whose bound is at least k blocks before the escrow |
| A settled escrow | It is already final | Nobody; settlement creates ordinary outputs |

**What wallets must do.**

- Make a pre-signed rescue, or a PACT once the recovery-key scheme is fixed, for every legacy coin before the trigger, and spend with that evidence after it.
- Keep the evidence (the committed transaction and its anchor proof), because it is what reclaims a theft within W. It can also be handed to a watchtower: a reclaim pays only the outputs the evidence fixes.
- After the trigger, commit to a spend before broadcasting it when the key is still hidden, with a tight declared bound.
- Treat unbacked legacy payments as pending until their escrow settles.
- Hold a post-quantum output to spend as the carrier of every legacy spend after the trigger, or arrange a sponsor who will supply one, and include the carrier in every pre-signed rescue when it is signed.

**Costs.** Every unbacked elliptic-curve spend after the trigger waits W, which falls only on coins not moved, or backed, before a demonstrated break. Owners who moved into PQSB-style outputs are delayed but not robbed: their scripts execute ECDSA checks, so their spends escrow for W, but a key-breaking attacker cannot produce a competing spend. That holds only where every spending path needs the hash-based signatures. The hard case is contracts with deadlines: Lightning penalty and timeout transactions rely on elliptic-curve signatures and deadlines of days, and an escrow of months breaks those deadlines unless the transaction was committed before the trigger or runs a post-quantum check. Because the trigger may come with little warning, migrating first is not a sufficient answer; contracts with deadlines need a workstream of their own (see Open questions).

**What consensus keeps.** Nothing beyond the UTXO set and block headers: no claim registrations, no group tables, no fee escrow, no sunset. Each escrow output commits to a descriptor of the coin it replaced, and every reclaim is an ordinary transaction spending that escrow, checked from the transaction, the escrow coin and headers.

## Coins nobody can claim

Some coins will have no pre-trigger proof because their keys are lost or their owners are gone. Under this strawman, those coins are never frozen. When a quantum attacker spends them after the trigger, the spend sits through the challenge window like any other legacy spend, and with no challenger it settles. The community can add any of the following, alone or together; each is a value judgement, so none is part of the base proposal.

- **Let them move.** This is the default. It accepts that some lost coins will return to circulation, and it keeps the rule that a valid signature under the consensus rules in force is final.
- **A long-term fee pool.** A consensus rule could require that a share of any unchallenged legacy spend goes to an output that miners can claim only gradually, over years. The attacker still gets most of the coins, but part of the value pays for security as the subsidy shrinks.
- **Proof of patience.** A legacy spend could be required to carry a verifiable delay function output tied to the spent outpoint. This makes each spend slow and costly to produce, so an attacker cannot sweep many outputs at once. It is not a freeze; it is a rate limit set in consensus.
- **Announce, then spend (relay policy only).** Nodes could refuse to relay a legacy spend that was not announced some blocks earlier. This costs nothing in consensus, but miners can include unannounced spends directly, so it is only a speed bump.

The base proposal takes no position on which, if any, of these to adopt.

## Why this proposal does not freeze coins

This strawman never makes a coin unspendable by rule. Its last resort is that coins nobody defends settle to whoever can sign for them, which in practice may mean a quantum attacker. That is a real cost, and this section argues that it is the right one for Bitcoin.

**What the market evidence below is for.** This decision rests on validity, neutrality and keeping consensus simple, under the principle "Network health, not price". The comparisons with gold, retail theft and crypto hacks, and the December 2026 sell-off, answer one objection: that letting undefended coins be taken would crash the price. They show that the objection does not hold. They are not the reason for the design, and the design would be the same if they pointed the other way.

**What counts as a freeze.** A freeze is any rule under which a spend that satisfies its script never settles. A challenge window is not a freeze: every legacy spend settles after a fixed delay, either to the spender or to someone holding older evidence. This strawman uses delays; it never uses freezes.

### The principle: validity, not ownership

Bitcoin's consensus rules decide whether a spend is valid. They have never decided who owns a coin, and a signature that satisfies the script has always been final, whoever produced it. A freeze changes that. It asks the protocol to judge that a class of coins no longer belongs to whoever can sign for them, and to enforce that judgement against coins whose owners may still be alive. Once a social decision can make coins unspendable, the same tool is available for the next decision.

A freeze also cannot tell owners from attackers. An owner of an exposed key who never prepared looks exactly like a quantum attacker spending the same coin: both present a valid signature and no other evidence. A freeze therefore guarantees the loss that theft only threatens. An owner who returns after the deadline loses the coins for certain, whereas under this strawman that owner can still spend them, and loses them only if an attacker gets there first.

BIP-361 takes the opposite view: it freezes exposed coins after a migration period, with a later zero-knowledge proof of the seed to recover some of them. This strawman shares its aim of protecting owners, but not its means, because the means puts the protocol in the business of deciding ownership.

### Neutrality: no presumption of bad faith, or good

The protocol cannot see who is spending, why, or what they will do with the coins. A freeze presumes that every post-trigger spender of an exposed coin is a thief and that every silent holder is gone. Neither is knowable. Whoever recovers dormant coins might return them to identifiable owners or heirs, hold them, or release them slowly; they might also sell them at once. This strawman presumes neither good faith nor bad. It judges signatures and evidence, and leaves the rest to the market and to the law, as for any other spend. The market decides the price; the protocol decides only what is valid.

### The ring-fence

Theft is acceptable here only because it is the last resort, and the protection it leaves in place has to be stated exactly. Owners who migrate to a genuinely post-quantum spending path are protected by that path. Owners with valid pre-trigger evidence, a PACT or a pre-signed rescue, are protected against later competing evidence, subject to the rule that the first valid pre-trigger spend to confirm wins. Owners relying on a commitment anchored after the trigger are protected only if the attacker does not hold a lower declared bound; an attacker who learned their public key off-chain, or broke the key before they committed, wins. The coins left fully exposed are those whose owners took no step during years of public warning: lost keys, departed owners, and holders who chose not to act. The argument below concerns that residue.

### Designing for the residue, not for every outcome

**No design protects every coin in every outcome, and trying to is neither practical nor efficient.** Every serious system sets a level of protection and accepts what lies beyond it, because the cost of each further step rises faster than the benefit.

**Bitcoin already makes this choice.** It offers no recovery for lost keys, for payments sent to a wrong address, or for coins handed over under coercion. Those outcomes are real, and the market prices them. Declining to rescue the coins of owners who take no step in years of warning is the same choice Bitcoin has always made.

**This strawman measured the cost of covering every case.** An earlier design of Phase 4 tried to settle every edge case, and building and benchmarking it in a patched Bitcoin Core showed that it needed consensus state beyond the UTXO set and headers, with its own database, crash recovery and snapshot format (see the appendix). Evidence-graded settlement accepts a bounded residue instead and needs no state beyond the UTXO set and block headers. The earlier measurements, in `docs/FEASIBILITY.md`, describe that design only and say nothing about the feasibility of this one.

**A freeze fails the century test.** It creates a permanent class of coins whose status someone must manage forever: requests to unfreeze, proofs of ownership, exceptions, and pressure on whoever decides. That is an ownership court with no end date. Settlement ends: within W blocks every coin is spent by its owner, recovered with evidence, or taken, and consensus carries nothing forward.

### Sunken treasure: how large the residue is

Gold has lived with an overhang of unrecovered supply for its whole history, and its market has remained large and liquid.

| Gold (World Gold Council, USGS, December 2026) | Figure |
| --- | --- |
| Above-ground stock, end of Q3 2026 | 224,200 t |
| Market value at $3,794/oz (5 December 2026) | about $27 trillion |
| Mine supply, 2025 | 3,672 t, 1.6% of the stock each year |
| Reserves: known, economic, not yet mined | 54,770 t (Metals Focus) to about 64,000 t (USGS), 24–29% of the stock |
| Resources, including currently uneconomic deposits | 132,110 t, 59% of the stock |
| Precious metals on the ocean floor (soft estimate) | up to about $60 billion, about 0.2% of gold's value |

For Bitcoin, the residue depends on how much exposed supply migrates. Residue = dormant exposed coins + (exposed − dormant) × (1 − migration). The exposed share is taken from Glassnode (6.04M, May 2026) and bitcoinyears (7.25M, December 2026); dormant exposed coins are about 2.3M.

| Migration of active exposed coins | Exposed 6.04M | Exposed 7.25M |
| --- | --- | --- |
| 50% | 4.17M (21%) | 4.78M (24%) |
| 80% | 3.05M (15%) | 3.29M (16%) |
| 95% | 2.49M (12%) | 2.55M (13%) |
| Floor: dormant coins only | 2.3M (11.5%) | 2.3M (11.5%) |

Two comparisons follow (INFERENCE, 95). First, gold's known but unmined reserves, 24–29% of its stock, are about the size of Bitcoin's worst case in the table, and gold is priced with that overhang in full view. Second, the dormant floor of about 11.5% equals roughly seven years of gold mine supply, and it would not arrive in a day.

**The cap.** Bitcoin has an advantage that gold lacks. Gold's hidden supply refills: the World Gold Council notes that estimates of below-ground reserves have stayed stable for decades even as gold is mined out, because a higher price and better technology unlock deposits that were uneconomic. Bitcoin's residue is fixed and countable. Every recovered coin is already inside the 21 million cap, and already inside the market capitalisation people quote: about $975 billion at roughly $48,500 on 4 December 2026, which is all of the roughly 20.1 million coins mined, lost ones included (INFERENCE, 95). Gold's lost supply can be added to; Bitcoin's can only be returned.

**The recoverer's incentive.** Whoever spends years and money recovering dormant coins gains nothing by selling them all at once, because a flood would destroy the value that paid for the work. A rational recoverer meters supply into the market. The cost of the first recoveries also favours a trickle: published estimates put a single key at weeks of machine time on early hardware, and only a few hundred keys hold 100 BTC or more. This strawman does not rely on the trickle, because the cost will fall; it relies on the ring-fence.

**Buying versus stealing.** For a long time it is likely to be cheaper to buy bitcoin than to steal it with a quantum computer. Today the comparison is trivial: no machine can break a key, so stealing is not possible at any price. Once machines exist, a rough break-even is: *cost to steal one key ≈ machine cost ÷ (keys broken per year × years of use) + operating cost per key*. Two illustrations, under assumptions stated here rather than measured (HYPOTHESIS: a $10 billion machine used for five years, bitcoin at $50,000):

| Attack speed | Keys a year | Cost per key | Coins worth stealing |
| --- | --- | --- | --- |
| About 26 days per key (IonQ's estimate for early hardware) | About 14 | About $140 million, roughly 2,800 BTC | Only a handful of exposed keys |
| About 10 minutes per key (Google's estimate for fast hardware) | Tens of thousands | Tens of thousands of dollars | Anything above roughly 1 BTC |

The first case has a notable consequence: the coins attributed to Satoshi sit in about 22,000 outputs of 50 BTC each, worth about $2.5 million per key at that price, far below the early cost of stealing one. Bernstein reaches the same conclusion under a stricter assumption: about $2.5 million per Satoshi key against at least $1 billion to break one (research note quoted by Matthew Sigel, December 2026). Spreading coins across many keys raises the cost of taking them.

The argument has limits, and this strawman does not depend on it. It weakens as machines become faster and cheaper, and the second row is where it ends. Buying and stealing are not symmetric for large amounts: a large buyer pushes the price up, while a thief adds supply when he sells. And an attacker who is not acting for profit, such as a state, is not bound by the comparison at all. A classical break of secp256k1, which several papers in late 2026 claim may be possible though none has shown an advantage at real key sizes, would remove the asymmetry altogether, because it would make every key cheap at once. What it supports is the trickle, not an absence of theft: early attacks, if any, go to the few largest exposed keys, which buys time for migration.

### Theft is already priced in every market

Theft is not new to Bitcoin, or to any market. Two measured cases show markets carrying a steady rate of loss and pricing it in.

**Crypto hacks happen about once a day.** DefiLlama lists 351 hacks in 2026 to 5 December, worth $8.86 billion, against $2.72 billion across 146 hacks in all of 2025 (FACT, 100, from its list). The largest, a $6.36 billion drain of Binance on 29 October, is about 72% of the year's total. Chainalysis put 2025 at $3.4 billion, with the $1.5 billion Bybit hack about 44% of it. Against a total crypto market of about $1.9 trillion in December 2026, this year's thefts are roughly 0.3–0.45% of its value; in 2025 the figure was about 0.1% (INFERENCE, 80, because the market's size moved widely during the year). The market has absorbed this without any change to the rules that decide which spends are valid.

**Retail loses 1.4–1.6% of sales a year.** The National Retail Federation's survey puts average shrink at 1.6% of sales in 2022 ($112.1 billion) and 1.4% in 2021, a level that has held roughly steady since at least 2015. About two-thirds of shrink is theft, so theft alone is about 1% of sales. Retailers price it into margins and carry on.

The quantum residue, spread over the years it would take to recover, falls in the same range:

| Residue | Over 5 years | Over 10 years |
| --- | --- | --- |
| 2.3M dormant floor (11.5%) | 2.3% of supply a year | 1.1% a year |
| 4.78M worst case (24%) | 4.8% a year | 2.4% a year |

On the dormant floor, the annual rate is about one to two times retail theft and three to ten times today's crypto hacks: losses of a kind that markets already live with (INFERENCE, 80). The comparison shows that markets price a steady rate of theft; it does not claim the rates are equivalent, for the reasons given in objections 6 and 7 below.

### What history shows

Two episodes bound the effect of a sudden release of monetary metal. In 1324 Mansa Musa spent so much gold in Cairo that, according to al-Umari, the mithqal fell from at least 25 dirhams to at most 22, a fall of about 12%, and stayed lower for about twelve years (the duration is disputed). Gold remained money. In the sixteenth century, American silver multiplied Europe's stock of monetised silver by three to three and a half times; inflation over the period was about 1.2% a year. Both shocks were larger relative to their markets than any residue in the table above, and both were absorbed.

### Other systems make the same trade

**Service levels.** Call centres do not try to answer every call at once. The common target is 80% of calls answered within 20 seconds, and the staffing tables show why: in one published example, 21 agents answer 32% of calls within 20 seconds, 23 agents answer 70%, and 33 are needed to meet 80% reliably. Each added agent buys less than the one before. The target is a deliberate trade between cost and service, not a failure. The comparison has a limit, stated here so that it is not used against the argument: a missed call is answered late, whereas an undefended coin may be lost. It supports the design principle, that the last few percent cost the most; the stakes are carried by the arguments above, not by this comparison.

### Objections

1. **Confidence, not supply, moves the price.** This is the strongest objection, and December 2026 supports it. On 3 and 4 December, after an NSA call to speed up post-quantum adoption, 61 early miner wallets moved 3,050 BTC after 16 to 17 years of dormancy, to formats that hide their public keys. That was 0.015% of supply, moved by its owners rather than stolen, yet bitcoin fell toward $50,000, a two-year low. Sunken gold does not threaten the gold in a vault; the capability that recovers dormant bitcoin does threaten live coins. The answer is the ring-fence: the market needs to know that every prepared owner is safe, and that only the undefended residue is at risk.
2. **Some exposed coins belong to living owners.** Only the dormant floor is "lost gold". Coins above it belong to people who have not yet moved, and losing them would be theft from people, not salvage. Phases 1 to 3 exist to shrink that tranche before the trigger, and the migration rows of the table show how much it matters.
3. **The thief's cost falls; salvage costs do not.** Several competing recoverers may each sell before the others do (HYPOTHESIS, below 50). That weakens the trickle argument over time, which is why the argument rests on the ring-fence and not on the trickle. Rate limits that are not freezes, such as the proof-of-patience option above or Hourglass's limit on legacy spends per block, remain available to the community.
4. **Not every actor is economic.** A state that wants to damage Bitcoin is not bound by payback. A freeze would not stop such an actor either: the damage it seeks is to confidence, and a demonstration of capability achieves that whether or not the stolen coins can move.
5. **Why not freeze only Satoshi's coins?** The same principle applies to the estimated 1.1 million BTC in roughly 22,000 pay-to-public-key outputs attributed to Satoshi (an estimate from mining patterns, not a known fact) as to any other coin. The protocol cannot know whether their owner is alive, and singling out one person's coins by name is the clearest possible case of the protocol deciding ownership. Those coins are also a risk now, not only after a quantum computer arrives. Whoever controls the keys, whether the original miner, an heir or someone who has obtained a backup, can spend them tomorrow, and the market has carried that possibility for about 17 years. Treating them as "friendly" coins that will never move is an assumption nobody can verify. A spend by their rightful holder would be a market event, not theft; a freeze after the trigger would not remove a risk that exists today, and would only add a rule that cannot tell the rightful holder from a thief.
6. **The bases differ.** Retail shrink is a share of one year's sales; Bitcoin theft is a share of the whole stock. And most crypto hacks are custody failures at exchanges and DeFi protocols, not failures of Bitcoin's signature scheme. A quantum theft would be the scheme itself failing, which weighs more on confidence. The retail and hack figures show that markets price a steady rate of loss; the ring-fence is what keeps the quantum loss confined to the undefended residue.
7. **Who bears the loss differs.** A retailer spreads shrink across all its customers through prices. A quantum theft falls entirely on the owners who did not prepare. That is the cost this strawman accepts in place of a freeze, which would impose a certain loss on the same owners.

### What this section does not claim

It does not predict a price, and its conclusion does not depend on any price outcome. It argues that the residue is bounded, countable and survivable, and that a market which has carried gold's larger and growing overhang can carry it. The market will decide what the coins are worth; the protocol decides only which spends are valid.

## How this compares with existing proposals

The table below sets this strawman against the proposals summarised in the Presidio paper. It compares the treatment of coins whose keys are exposed, not the signature schemes themselves.

| Proposal | Freezes coins? | Protects owners who never migrate? | Needs a date? | Main cost |
| --- | --- | --- | --- | --- |
| BIP-361 sunset | Yes, after a fixed schedule | Only through later recovery paths | Yes | Confiscates value from owners who miss the deadline |
| BitMEX canary, safety window and recovery methods | Yes, if the canary fires; recovery methods proposed alongside | Yes, if they hold the seed | Partly; the watch state starts on a schedule, the freeze on the canary | Freeze is a value judgement; each recovery method covers only some coins (ZK seed proofs cover seed-generated wallets only) |
| Canary trigger alone | No | No | No | Detects the attack but does not stop theft |
| Hourglass | No | Partly; V2 allows one P2PK input and at most 1 BTC per block | No | Rate limiting slows theft but does not prevent it |
| Paradigm PACTs | No | Yes, if they committed beforehand | No | Needs a later rule to make the commitments count |
| Commit/reveal spending | No | Only owners whose public key is still hidden | No | Does not protect keys already exposed on-chain |
| **This strawman** | **No** | **Yes, if their wallet made a proof before the trigger** | **No; a canary ladder triggers it** | **New consensus machinery and a delay for late legacy spends** |

This strawman borrows from most of these. PACT-style commitments provide the evidence, the canary provides the trigger, and Hourglass-style rate limiting appears as an option. BitMEX Research's safety window provides the delay. What this strawman adds is a challenge inside that window, which lets the evidence protect owners without freezing anyone's coins.

## Evidence so far

An executable model (82 tests) and a separate prototype on real serialized transactions (P2WPKH, P2WSH, Taproot key path and legacy P2PKH; 105 tests, all 51 rule mutations caught; official BIP143, BIP341 and Bitcoin Core legacy sighash vectors reproduced; every accepted transaction also checked against the rules of nodes without the fork, and blocks accepted by an unmodified Bitcoin Core v32.1 node, which shows consensus validity only, not relay or miner adoption). The byte-level rules are at revision 8.4.5 and frozen; one independent implementation has passed their acceptance list. A commitment proves that U's owner signed the committed transaction and declared its inputs and carrier change at anchor time; it does not prove that the fee inputs still exist, and the design does not need it to. A second implementation in Go, written from the byte-level specification alone by a separate AI model and not yet reviewed by a person, reproduces every vector (681 of 681 checks); a first differential test against it exposed one ambiguity, which revision 8.4 settles, and a second round of 33,453 mutated attempts found no disagreement in outcome or fee. No Core implementation, and no Taproot script-path or E2 coverage yet. The deployment gates, including independent review of the recovery-key scheme and an unsigned witness slot in the post-quantum output type, are in `SPEC_ES.md`.

What has to be shown, and where it stands:

1. **A legacy spend after the trigger can be forced into escrow whose only exits are a reclaim or delayed settlement.** Shown in the prototype and the second implementation.
2. **Pre-trigger evidence can redirect escrowed coins to the outputs it fixed, and nobody who sees it can redirect them anywhere else.** Shown, including two attacks found in review and closed: a forged carrier prevout that turned an owner's destination into fee, and an ambiguity over where escrow-shaped outputs may be created.
3. **The spender cannot move escrowed coins early, and cannot take them as fee.** Shown.
4. **Transactions mixing legacy and post-quantum inputs, and existing sighash modes.** Shown for SIGHASH_ALL on P2WPKH, P2WSH, Taproot key path and legacy P2PKH; other modes and the Taproot script path are not covered.
5. **Blocks that follow the new rules stay valid for nodes that have not upgraded.** Every vector is checked against the prototype's model of today's script rules, and the main transaction types were run on an unmodified Bitcoin Core v32.1 node on regtest.
6. **One deterministic outcome for competing evidence, missing evidence and expired windows.** Two independent implementations agree on every vector and on every outcome and fee across about 56,000 mutated transactions.
7. **Nodes can check an anchor proof against block headers cheaply and safely across reorgs.** Correct in the reorg vectors; its cost in Core has not been measured.

Not shown: an implementation in Bitcoin Core, relay and miner behaviour, the PACT class (E2), and review by people.

**Activation is a separate problem, and a harder one than for SegWit or Taproot.** After the trigger this soft fork makes transactions invalid that are standard today: an elliptic-curve spend that neither carries evidence nor pays into escrow. A miner on old software would therefore build blocks the upgraded network rejects, and a wallet that cannot build escrow outputs or evidence bundles could not spend its elliptic-curve coins at all. The rules would have to be deployed dormant and locked in by a high miner-signalling threshold well before any trigger, with miner, exchange and wallet readiness measured first. Miner signalling shows support, not readiness: evidence of readiness could be a rescue-backed spend, an escrowed spend and a reclaim made by each major custody, wallet, multisig and Lightning stack on a signet that runs the rules. Dormant does not mean harmless: after lock-in the rules activate automatically when the canary fires, so a flaw found during dormancy could be withdrawn only by moving every enforcing node off the rules before a deadline nobody controls, which needs the coordination of a hard fork. After activation there is no abort, because loosening the rules is a hard fork. Consensus can also verify only that the canary was spent, not that a quantum computer spent it, so treating the spend as proof of a break is a social decision made in advance, at lock-in. The trigger is therefore a governance convention agreed at deployment, not a proof of quantum capability, and after it a disputed spend has no consensus remedy short of moving off the rules. Four kinds of compatibility also need separate answers: consensus (shown on regtest for the main transaction types), relay (not tested), miners (not tested) and deployment (untested). These are the strongest reasons for independent review before lock-in. The mechanism, threshold, readiness criteria, timetable, and any procedure for a flaw found after lock-in or for a canary spend the community does not accept as a break, are open, and no test decides them.

Three decisions should be kept apart. Whether a canary spend is valid is checked by consensus. Whether such a spend is accepted as evidence of a break is a social decision, made in advance at lock-in. Whether the network is ready for the rules to apply is measured before lock-in. A valid canary spend says nothing about the other two.

## Open questions and risks

These are the points a reviewer should press on first. The settlement specification and its prototype have worked through the soft-fork construction, competing evidence, mixed inputs and sighash for the tested script types; the rest have not been worked through in detail.

1. **Can a contestable delay be a soft fork?** The evidence travels in a separate post-quantum input and escrow outputs use an unused witness version, so blocks that follow the new rules stay valid for old nodes. The prototype checks this for every vector, and an unmodified Bitcoin Core accepted the main transaction types on regtest. Nobody has implemented the rules in Core, and a test that demonstrates a capability is not a production implementation of it.
2. **How long should the window be?** A longer window protects owners who check rarely but delays honest late spenders. Six months is a placeholder, not a recommendation.
3. **Lightning and other contracts with deadlines.** Lightning commitment, HTLC success and timeout, and penalty transactions rely on elliptic-curve signatures and deadlines of days; some multisig and custody workflows do too. Every unbacked elliptic-curve spend after the trigger waits the full window, so these contracts break. "Migrate before the trigger" is not a complete answer, because the trigger may come with little warning. This is a deployment blocker with its own workstream, and the likeliest source of opposition from Lightning and other deadline-sensitive users. Candidates for Lightning developers to test: contract paths that run an authorizing post-quantum check, which wait no window but need a post-quantum opcode well before the trigger and every channel reopened; and exits committed before the trigger (E1), which settle at once but only for transactions known in advance. An exemption for contract paths would let anyone who has broken the key use the same paths. After the trigger each of these transactions also needs a post-quantum carrier input, and one signed earlier without a carrier cannot gain one, so channels must be closed or re-signed before the trigger. The acceptable window length depends on what Lightning developers conclude.
4. **What exactly counts as a valid proof?** For a pre-signed rescue, the evidence is the signed transaction itself, anchored before the trigger and checked by the script interpreter, and its format is fixed. For PACTs, the format must be fixed before wallets start producing them in Phase 1, or early proofs may not be usable later. The earlier study proposed a BIP-322 proof of control for every key type; still open are scripts with timelocks, a wider corpus of real wallet scripts, vectors from independent wallet implementations, and cryptographic review of the seed-derived construction.
5. **Competing evidence is decided; ownership is not.** If two people hold valid pre-trigger evidence for the same coins, as with a shared or leaked key, the first valid spend to confirm wins; among post-trigger commitments, the lowest declared bound wins. What stays open is that evidence is not ownership: a former employee, custodian, co-signer or heir holding valid evidence can beat the current controller by spending first. Holders with shared or rotated keys need to know that before Phase 1.
6. **Sighash and transaction structure.** A commitment covers the whole committed transaction, so after the trigger an elliptic-curve input backed by a commitment is as fixed as one signed with SIGHASH_ALL; protocols that rely on others adding inputs or outputs after signing lose that ability for legacy inputs. The prototype covers SIGHASH_ALL for segwit v0 inputs only.
7. **Will wallets produce proofs?** The design only protects owners whose wallets made a proof before the trigger. If adoption is low, the outcome is close to doing nothing.
8. **Relay policy versus consensus.** Any measure enforced only by relay policy, such as announce-then-spend, can be bypassed by miners who include transactions directly. Only the soft-fork parts bind miners.
9. **Canary game theory.** An attacker able to break keys may choose not to touch the canary, to avoid triggering the rule. The ladder makes that harder, but the link between a claimed rung and real-key capability depends on quantum hardware, error correction and algorithms, and needs modelling. The ladder should inform the trigger, not set it automatically.
10. **Checking anchor proofs inside consensus.** Script validation today avoids depending on chain history, apart from timelocks. A reclaim needs nodes to check a merkle path against a block header on the active chain, which is new and must stay safe across reorgs; the reorg vectors cover the cases specified so far.
11. **Quiet theft before the trigger.** Someone able to break keys before the trigger can also timestamp proofs for keys that are not theirs. Pre-trigger evidence then protects only owners who spend or reclaim first, which is the strongest reason for wallets to make proofs and rescues now.

Further questions come from the sources and reviews of this revision.

- **Recipients who have not upgraded.** BitMEX Research notes that wallets that have not upgraded could be tricked into accepting coins that are effectively frozen. The same applies here: a recipient who does not enforce the new rules could accept escrowed coins that a challenge later redirects.
- **Cost of zero-knowledge challenges.** Binding a challenge with a zero-knowledge proof needs a post-quantum proof system cheap enough to verify in consensus. A 2026 demonstration proved knowledge of the BIP-32 seed behind a Taproot key with a zk-STARK in about 55 seconds on a laptop. That shows proving is possible; proof size and verification cost on-chain are not yet established.
- **Censorship of reclaims.** Miners colluding with a thief could refuse to confirm a reclaim until the window ends; the window length is the main defence. A reclaim is one transaction, and under a simple model it is censored with probability \[f + (1 − f)(1 − q)\]ᴰ, where f is the coalition's hash share, q the chance that an honest block includes the reclaim, and D the number of blocks left. With a day left, q at one half and a 99% coalition, that is 49%; with four weeks left under the same assumptions, about 2 × 10⁻⁹. These are probabilities under the model, not measurements, because q is assumed. Which probability is acceptable is a decision for the proposal's reviewers, and it sets W. An owner who may be offline when a theft happens can give her evidence to watchtowers in advance, because a reclaim pays only the outputs her evidence fixes.
- **Gates before PACTs at scale.** Users should not be encouraged to make PACTs at scale until the PACT derivation and signing have had independent cryptographic review (seed leakage across scripts and networks, domain separation, hardware signers producing deterministic BIP-322 proofs without becoming an oracle, and the many-time recovery key across restores, concurrent devices and crashes), and until at least two independent wallet implementations produce and verify the same PACTs from published vectors. Passing test vectors is not a cryptographic security argument.

  A separate gate applies to PACT-backed spends with real keys: the candidate post-quantum scheme's handling of the recovery key's signing state, or its stateless fallback, has to be demonstrated across restores from backup, concurrent devices and crashes between signing and saving state. A seed-derived recovery key does not solve this, and the stand-in used in the tests does not show it. A stateless fallback is not safe merely because it has no counter: it needs its own evaluation of signature size (5,777 bytes for SHRINCS), verification cost, key derivation, backup recovery and behaviour across devices.
- **Which inputs count as exposed?** P2PK outputs are easy to identify. Detecting reused P2PKH or P2WPKH addresses needs full chain history, which BitMEX Research notes pruned nodes cannot search. Keys exposed off-chain are invisible to nodes either way. Phase 4 therefore classes every elliptic-curve spend after the trigger ("Which spends are covered").
- **Deterministic proofs need their own review.** The seed-derived salt must be domain-separated by network and script, must not turn signing devices into an oracle that leaks seed information, and must give the same proof across wallet implementations and hardware signers.

## Appendix: the earlier design, and why it was replaced

The first design of Phase 4 ranked evidence by age. After the trigger, every elliptic-curve spend needed a prior spend commitment and paid into an escrow group; owners registered standing claims against a script, carrying a PACT and a destination statement signed by its recovery key; and when a group's window closed, the claim backed by the oldest PACT won. Nodes kept claim and commitment state until five years after the trigger, then deleted it.

It was built and tested at length: an executable model, a byte-level validator and a patched Bitcoin Core v32.1 with 251 tests across suites, crash recovery, reorgs of 450 blocks, snapshot bootstrap and benchmarks of up to 10 million escrow groups. Review over twenty-seven rounds found and closed real attacks, but showed three costs that evidence-graded settlement removes. It needed consensus state beyond the UTXO set and headers, with its own database, crash recovery and snapshot format. Its oldest-PACT priority let a former controller with an early PACT outrank the current one every time. And its five-year sunset was a process that someone had to define and that ended in deleting evidence, which fails the century test.

None of that work is evidence about the evidence-graded design; it is evidence about the earlier one. The study in `docs/FEASIBILITY.md` describes it in full and is kept, marked as superseded; its Core patches are in `baseline_core/`, and the first draft of the replacement is in `docs/history/SETTLEMENT_DRAFT.md`.

## Sources

- Presidio Bitcoin, *Bitcoin and quantum computing*: https://presidiobtc.github.io/bitcoin-quantum/ (read at commit 347147c). It is the source for the P2PK exposure figure and the 4.4-day migration estimate.
- SHRINCS BIP draft: https://github.com/SHRINCS/shrincs-bip (read at commit ab78e53). It is the source for the SHRINCS signature sizes and the state-handling rules.
- Jonas Nick, *OP\_CHECKSHRINCS: a hash-based signature opcode for post-quantum Bitcoin*, Blockstream Research, May 2026: https://blog.blockstream.com/op\_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin/
- Jonas Nick, *SHRIMPS: 2.5 KB post-quantum signatures across multiple stateful devices*, Delving Bitcoin, March 2026: https://delvingbitcoin.org/t/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices/2355
- BIP-360, *Pay-to-Merkle-Root (P2MR)*, draft: https://bips.dev/360/
- BIP-361, *Post Quantum Migration and Legacy Signature Sunset*, draft: https://bips.dev/361/
- BitMEX Research, *Avoiding an unnecessary quantum freeze* (canary and safety window): https://www.bitmex.com/blog/Avoiding-An-Unnecessary-Quantum-Freeze
- BitMEX Research, *Mitigating the impact of the quantum freeze* (commitment, seed-phrase, pre-Q-day and ZK recovery methods): https://www.bitmex.com/blog/Mitigating-The-Impact-Of-The-Quantum-Freeze
- Dan Robinson (Paradigm), *PACTs: Protecting your Bitcoin from a quantum sunset*, May 2026: https://www.paradigm.xyz/2026/05/pacts-protecting-your-bitcoin-from-a-quantum-sunset
- Tadge Dryja, *Post-quantum commit/reveal Fawkescoin variant as a soft fork*, bitcoindev, May 2025: https://groups.google.com/g/bitcoindev/c/LpWOcXMcvk8
- Tim Ruffing, *The post-quantum security of Bitcoin's Taproot as a commitment scheme*, ePrint 2025/1307: https://eprint.iacr.org/2025/1307, and its discussion: https://groups.google.com/g/bitcoindev/c/ydE5u5C0xVc
- Olaoluwa Osuntokun, *Post-quantum BIP-86 recovery via zk-STARK proof of BIP-32 seed knowledge*, bitcoindev, April 2026: https://groups.google.com/g/bitcoindev/c/Q06piCEJhkI
- Hourglass V2 thread, bitcoindev, February 2026: https://groups.google.com/g/bitcoindev/c/0E1UyyQIUA0
- Dallaire-Demers, Doyle and Foo, *Brace for impact: ECDLP challenges for quantum cryptanalysis*, 2025: https://arxiv.org/abs/2508.14011
- Bos, Kaihara, Kleinjung and Lenstra, 112-bit prime-field ECDLP record: https://infoscience.epfl.ch/record/164550/files/164550.pdf; Wenger and Wolfger, 113-bit Koblitz curve: https://eprint.iacr.org/2014/368
- World Gold Council, above-ground stocks (end-Q3 2026): https://www.gold.org/goldhub/data/above-ground-stocks; supply 2025: https://www.gold.org/goldhub/research/gold-demand-trends/gold-demand-trends-full-year-2025/supply; reserves and resources: https://www.gold.org/goldhub/gold-focus/2026/03/you-asked-we-answered-are-we-running-out-gold
- USGS, Mineral Commodity Summaries 2026, gold: https://pubs.usgs.gov/periodicals/mcs2026/mcs2026-gold.pdf
- Kitco gold spot price, 5 December 2026: https://www.kitco.com/charts/gold
- National Geographic, sunken precious metals estimate: https://www.nationalgeographic.com/history/article/how-do-we-find-shipwrecks-and-who-owns-them
- Al-Umari on Mansa Musa in Cairo (Levtzion and Hopkins, Corpus of Early Arabic Sources, pp. 269–273): https://www.bu.edu/africa/outreach/k\_o\_mali/
- Price revolution: https://en.wikipedia.org/wiki/Price\_revolution and Britannica, prices and inflation: https://www.britannica.com/topic/history-of-Europe/Prices-and-inflation
- Bitcoin market capitalisation, 4 December 2026: https://cryptobriefing.com/ (via https://alpha-maven.com/news/crypto/bitcoin-market-cap-drops-below-1-trillion-to-roughly-975-billion-crypto-briefing)
- Dormant coins moved, 3–4 December 2026: https://www.cryptotimes.io/2026/12/04/17-year-old-bitcoin-moves-amid-nsa-quantum-warning-and-price-drop/ and CoinDesk: https://www.coindesk.com/business/2026/12/03/bitcoin-slid-on-a-cryptography-warning-that-never-said-which-systems-were-at-risk
- DefiLlama hack list, 2025 and 2026 totals (as compiled to 5 December 2026): https://castlelabs.io/research/crypto-hacks
- Chainalysis, 2025 crypto theft (via The Block): https://www.theblock.co/post/382477/crypto-hack-2025-chainalysis
- Total crypto market value, December 2026 (Bloomberg): https://news.bgov.com/crypto/bitcoin-rout-deepens-as-ai-quantum-fears-shake-crypto
- National Retail Federation, 2023 National Retail Security Survey (shrink 2021–2022): https://cdn.nrf.com/research-insights/national-retail-security-survey; share of shrink from theft and stability since 2015: https://www.retaildive.com/news/retail-shrink-theft-changed-little-in-2022-nrf/694844/ and https://www.retaildive.com/news/retailers-crime-problem-numbers/699107
- Call-centre service levels: Verint, 80/20 definition: https://www.verint.com/blog/managers-guide-to-call-center-service-levels/; staffing table and diminishing returns: https://multichannelmerchant.com/operations/hire-math
- Adam Back, interview clip on protecting old coins without moving them, December 2026 (posted by @cakemeta, reposted by Adam Back): https://x.com/cakemeta/status/2129806932466667891
- Phlebas, *A Third Option for Legacy Coins in a Post-Quantum Bitcoin*, bitcoin-dev-moderation, December 2025: https://groups.google.com/g/bitcoin-dev-moderation/c/nedIwLRiFgI
- shinobimonkey, *Quantum Recovery Of Hashed Address Secured Coins With No Confiscatory Risk*, bitcoindev, July 2026, including conduition's replies on knowledge asymmetries and recoverable and unrecoverable coins: https://groups.google.com/g/bitcoindev/c/gtxpSxgG7E4
- Bernstein, research note on quantum risk and Satoshi's coins, as quoted by Matthew Sigel, December 2026: https://x.com/matthew_sigel/status/2129962852102320427
- Ten Bitcoin developers (co-signed by Antoine, Andrew, Cory, Greg, Jonas, Matt, Murch, Pieter and Tim), *A Design for a Bitcoin Cryptography Upgrade*, Delving Bitcoin, December 2026
