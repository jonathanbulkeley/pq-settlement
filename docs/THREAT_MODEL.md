# ES8 threat model (draft)

This page gathers the threats ES8 is designed to handle, the consensus rules intended to address
them, and the risks that remain. It adds no consensus rules. It is not a claim that every
quantum-attack scenario is prevented. Its statements are conditional on the specification as
adopted and on implementations that follow it, which matters most for the revision 8.6 Taproot and
SHRINCS extension. Where this page and `ES8.md` differ, `ES8.md` governs.

## Boundaries

| Area | Treatment |
| --- | --- |
| Key recovery | The attacker can derive the private key behind an exposed elliptic-curve public key. The security of SHRINCS is outside this page. |
| Attack scale | The first breaks are assumed small, slow and expensive (README, "The assumptions it is built for"). How many keys an attacker can work on in parallel is not quantified. |
| Signing after a break | No delay is assumed between deriving a key and producing a valid signature with it. |
| Secrecy | No assumption is made that a break is detected. An attacker may keep a break secret for as long as it chooses. |
| Mempool | The attacker can observe it. Propagation and reaction times are not modelled (`docs/MINIMAL_CORE.md`, "Why the current model cannot compare the two"). |
| Mining | The attacker may mine or pay miners. How much hash power it controls, and what sustained censorship would cost, are not established. |
| Trigger | A covert break before T is not prevented (below). Which on-chain event sets T is open (`ES8.md` §15). The strawman's canary ladder would warn early through bounties at smaller key sizes. Script cannot check a break of a smaller curve, but a QCAP-style rung, a secp256k1 output whose secret is shared with a key on the smaller curve, needs no new rule; it fires on a break of either curve at that size and depends on a multi-party setup ceremony. |
| Output type | Protection depends on the adopted post-quantum output type and its signature rules (`ES8.md` §1, §14). |

## When a key is exposed

For P2PKH, P2WPKH and P2WSH outputs whose key has never appeared in a spend, the key becomes public
only when the coin is spent. For P2TR and bare P2PK outputs, the key is in the output from the moment
it is created (`docs/MINIMAL_CORE.md`, E3 section, item 1).

## Two limitations that the escrow rules do not repair

**A covert break before the trigger.** ES8 cannot distinguish an owner's pre-trigger E1 evidence from
evidence created by an attacker who secretly obtained the key before T. Such an attacker is treated
as having prepared evidence, and the first valid E1 spend to confirm wins. The escrow rules do not
repair this. It is also why the trigger should not be described as necessarily coming before
meaningful attacks. A canary can detect a public event, but a covert break is outside what it can
detect (`docs/UNPROTECTED_COINS.md` §5).

**Elliptic-curve-only paths in the new output type.** ES8 does not protect a spend of the new
post-quantum output type that is authorized by elliptic-curve keys alone. Under §1 such spends are
outside these rules, so after a break an attacker who derives the relevant key can spend through that
path without entering escrow. Whether these spends should be escrowed (decision A) and how the holder
of a SHRINCS path in the same output could reclaim one (decision B) are open (`ES8.md` §1, §15).
They are ES8's decisions as well as a question for the output type's authors. Waystone's draft BIPs of 30 December 2026 allow secp256k1 alone as a key type, so outputs relying only on secp256k1 can be created in the new type. Neither can be made
later by extending ES8's existing bundle and escrow, because that would make valid transactions the
first soft fork rejects. A separate mechanism in a later soft fork may be possible, but it has not
been designed, and until it activated these spends would stay unprotected after the trigger
(`docs/MINIMAL_CORE.md` §9, question 5).

## The windows the rules rely on

- **T** is the trigger height. It is a fixed height, or the height of the first header carrying the
  canary plus an offset d (`ES8.md` §7).
- **k** is the depth an E3 anchor must reach. An owner's E3 spend needs its anchor k blocks deep, and
  an E3 challenge to an E5 escrow needs a declared bound at least k blocks below the escrow's
  creation height (`ES8.md` §7, §8).
- **W** is the escrow delay. An escrow created at height e settles at s = e + W, and every challenge
  must come before s. A 0x13 re-escrow inherits s, so s never moves (`ES8.md` §7, §8).
- The values of k, W and d are open decisions (`SPEC_ES.md`, Open decisions 1 and 2).

## Threats and what the rules do

Each threat has a category. **Consensus** means a rule could be defeated, **operational** that an
owner, wallet or institution fails to act, **economic** that it depends on costs and incentives,
**liveness** that a valid transaction is kept from confirming, and **dependency** that it depends on
another proposal or an open decision.

| Threat | Category | What the rules do | What remains | Analysed in |
| --- | --- | --- | --- | --- |
| A thief spends an exposed key after T without evidence | Consensus, operational | The spend goes into an E5 escrow. The owner can challenge with E1 evidence, or with E3 evidence whose declared bound is at least k blocks below the escrow's creation height. | An owner with no eligible evidence before s loses the coin when the escrow settles. | `SPEC_ES.md`, Rules; `ES8.md` §7, §8 |
| A thief races an owner's spend | Consensus | For a still-hidden key, an E3 commitment reveals nothing to break. For a public key, an E3 commitment can defeat a later escrow only if its declared bound is at least k blocks below the escrow's creation height and the challenge meets the other E3 rules. | There is a timing window in which the owner's commitment cannot yet meet the depth condition. A thief who already holds the key and whose escrow is created within k blocks of the owner's bound wins in that window. This is a window, not a general priority for the thief. | `docs/MINIMAL_CORE.md`, E3 section, items 1 and 2 |
| A thief challenges his own escrow to make it final | Consensus | The identified self-challenge path no longer settles the escrow at once. The E3 challenge re-escrows (0x13) and inherits the original settlement height, so an owner with a lower bound can still reclaim. | Other challenge and re-escrow interactions remain subject to implementation and adversarial review. | `SPEC_ES.md`, "Post-trigger commitments: why the older one wins"; `ES8.md` §8 |
| Miners censor an owner's challenge | Economic, liveness | Priority is set by the declared bound, not by confirmation order. For censorship to succeed, a miner or a coordinated set of miners must prevent the owner's valid challenge from confirming at any height before s. | Censorship for the whole remaining window succeeds. Neither its cost nor whether miners could profit from it has been established. | `SPEC_ES.md`, Censorship |
| A quantum miner takes a victim's coin as fee | Consensus | An escrowed input pays no fee. In the first soft fork the fee comes from E0 or E1 inputs, which may belong to a sponsor (ES4; `ES8.md` §7). E2 is reserved and invalid (`docs/MINIMAL_CORE.md`), so it is not a fee source. | Owners with no post-quantum input need a sponsor. Package relay is open. | `SPEC_ES.md`, ES4 and Relay policy |
| A challenger forges the prevouts of the owner's carrier | Consensus | The commitment leaf binds every input's prevout and the change list, and a challenge verifies each carrier's signature against its declared prevout. | The identified attack on revision 7 is closed. Other ways of presenting evidence remain subject to review. | `SPEC_ES.md`, Serialized prototype; `ES8.md` §3, §8 |
| A former controller of a key, such as a past custodian, uses old evidence | Operational | Pre-trigger E1 evidence is not ranked by age or declared bound, and the first valid E1 spend to confirm wins. | A current controller can preserve control by confirming a valid E1 spend first. A former controller with valid pre-trigger evidence can still race it; the protocol does not determine which party has the stronger off-chain ownership claim. Institutions must therefore move coins when control changes, not only record that it changed. | `SPEC_ES.md`, "Prior control is not current authorization" |
| A patient attacker collects coins nobody claims | Economic | Every winning claim is paid in full. The settlement cap spreads settlements over time. | The attacker collects unclaimed coins, the Patoshi coins included, at full value. No protocol-level mitigation is adopted. | `docs/UNPROTECTED_COINS.md` §4, §5 |
| Keys with the largest balances are attacked first | Operational | No additional protocol-level mitigation is specified after the trigger. Their owners must migrate or prepare E1 evidence before it. | In the scenario model these keys are reached on the first day after the trigger. That ordering is a modelling assumption, not a prediction. | `docs/UNPROTECTED_COINS.md` §1, §4 |
| A reorg moves T near a canary trigger | Operational | T follows the first canary header on the active chain. Wallets keep every signed commitment, with its prevouts, change list and anchor proof, until the coin is settled. | A spend formed for one T can be invalid on the new chain, so the wallet must rebuild and rebroadcast it against the new chain state. | `ES8.md` §7, §12 |
| A reorg removes an E3 anchor | Operational | A commitment stays valid, but a spend or challenge relying on it needs its anchor on the active chain, at or below the declared bound and at least k blocks deep. | If the wallet cannot establish a replacement anchor that meets the declared bound and the depth requirement, the affected spend or challenge cannot use that E3 evidence. The commitment itself still exists, but its protection is unavailable for that transaction. This failure mode and the one above need separate recovery tests. | `ES8.md` §7, §12 |
| An elliptic-curve-only spend of the new output type after T | Dependency | No additional protocol-level mitigation is specified. Under §1 such spends are outside these rules and settle directly. | The existing escrow mechanism cannot be extended to these inputs by adding bundle entries. A separate escrow mechanism may be possible under a later soft fork, but has not been designed. See "Two limitations" above. | `ES8.md` §1, §15 |
| Blocks full of costly evidence | Consensus | SHRINCS checks are charged against the tapscript signature budget, and element and push limits apply. | ES8 defines no per-block budget for verification done outside script execution. A challenge verifies U's signatures in the committed transaction, each carrier's signature and two Merkle paths per anchor proof as data, and none of these is charged to the tapscript budget, whose only reason is `SIG.TAPSCRIPT_BUDGET`. They are bounded by transaction and block weight, the carrier's element limit and ES8's parsing rules, but there is no aggregate per-block budget for this work; revision 8.7 caps the bundle at 6,000 bytes, but escrow evidence has no limit of its own beyond weight. A finite weight bound does not establish an acceptable worst-case CPU cost, so the maximum validation cost the consensus rules permit per block is not established, and nothing has been benchmarked. | `ES8.md` §15; `docs/MINIMAL_CORE.md` §7 |

## Outside this page

Miners' incentives in general, the design of the post-quantum output type, and anything the scenario
model does not represent are outside this page.
