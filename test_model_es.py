"""Adversarial tests for the evidence-graded settlement model (model_es.py)."""
import dataclasses

import pytest

from model_es import (H, AnchorProof, Block, ChallengeCommit, ChallengePact, Chain, CommitEv,
                      EscrowMeta, Input, Invalid, Key, Mempool, Node, Out, Pact, PactEv, Params,
                      Tx, World)

P = Params(T=100, W=20, k=20)
A = Key("alice_p2pkh")                      # hidden public key until spent
AE = Key("alice_p2pk", exposed_type=True)   # public key on-chain from creation
ALICE_PQ, ALICE_PQ2 = Key("alice_pq", "PQ"), Key("alice_pq2", "PQ")
RK = Key("alice_rk", "PQ")
BOB_PQ, CAROL_PQ, DAVE_PQ = Key("bob_pq", "PQ"), Key("carol_pq", "PQ"), Key("dave_pq", "PQ")
SPONSOR = Key("sponsor_pq", "PQ")


def fresh_world(coins=((A, 100), (AE, 100))):
    w = World()
    for k in (A, AE, ALICE_PQ, ALICE_PQ2, RK, SPONSOR):
        w.give("alice", k)
    w.give("bob", BOB_PQ)
    w.give("carol", CAROL_PQ)
    w.give("dave", DAVE_PQ)
    w.quantum["bob"] = P.T                   # capability dated at the trigger
    c = Chain(P, w)
    global _C
    _C = c                                   # used by the revision 8.5 challenge helpers
    fund = Tx([], [Out(v, k) for k, v in coins] + [Out(1000, SPONSOR)], coinbase=True)
    c.mine([fund])
    ops = [(fund.txid, i) for i in range(len(coins))]
    return c, ops, (fund.txid, len(coins))


def make_pact(c, key, signer="alice", rk=RK, salt="s"):
    """v3 PACT: the many-time recovery key rk signs spends directly; no destination statement."""
    pact = Pact(key, salt, signer, rk)
    return pact, c.anchor(pact.commitment)


def theft(op, value, key, thief="bob", dest=BOB_PQ, tag=""):
    return Tx([Input(op, thief)], [Out(value, None, EscrowMeta(op, value, key, "E5", dest))],
              tag=tag)


def esc(tx, i=0):
    return (tx.txid, i)


# ============================================================ stateless claim

def test_node_holds_only_utxos_and_headers():
    assert set(Node.__slots__) == {"utxos", "headers", "p", "w", "height", "last_reads"}
    # p and w are parameters and physics; last_reads is instrumentation. No claim state.


def test_fresh_node_from_snapshot_reaches_identical_outcomes():
    """A node started from nothing but the UTXO set and headers validates the rest identically."""
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    utxos, headers, height = c.node.snapshot()
    rest = [Block([Tx([Input(esc(t), None, ChallengePact(pact, anc, "alice"))],
                      [Out(100, ALICE_PQ)])])]
    fresh = Node(P, c.w, utxos, headers, height)
    for b in rest:
        c.mine(b.txs, b.commitments)
        fresh.apply(b)
    assert fresh.utxos == c.node.utxos and fresh.balance(ALICE_PQ) == 100


def test_validation_reads_only_utxos_and_headers():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    c.mine([Tx([Input(esc(t), None, ChallengePact(pact, anc, "alice"))],
               [Out(100, ALICE_PQ)])])
    assert c.node.last_reads["utxo"] == 1 and c.node.last_reads["header"] == 1


# ============================================================ basics

def test_pre_trigger_ec_spend_is_ordinary():
    c, (a, ae), _ = fresh_world()
    c.mine([Tx([Input(a, "alice")], [Out(100, ALICE_PQ)])])
    assert c.node.balance(ALICE_PQ) == 100


def test_classical_attacker_cannot_sign_before_capability():
    c, (a, ae), _ = fresh_world()
    with pytest.raises(Invalid, match="cannot sign"):
        c.mine([Tx([Input(ae, "bob")], [Out(100, BOB_PQ)])])


def test_unbacked_post_trigger_spend_must_escrow():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    with pytest.raises(Invalid, match="ES3"):
        c.mine([Tx([Input(ae, "bob")], [Out(100, BOB_PQ)])])


def test_unchallenged_theft_settles_to_thief_no_freeze():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    e = c.h
    c.mine_to(e + P.W - 1)
    with pytest.raises(Invalid, match="before W"):       # block e + W - 1
        c.mine([Tx([Input(esc(t))], [Out(100, BOB_PQ)])])
    c.mine()
    c.mine([Tx([Input(esc(t))], [Out(100, BOB_PQ)])])   # block e + W
    assert c.node.balance(BOB_PQ) == 100


def test_settlement_must_pay_the_committed_destination():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    c.mine_to(c.h + P.W + 1)
    with pytest.raises(Invalid, match="fixed by evidence"):
        c.mine([Tx([Input(esc(t))], [Out(100, CAROL_PQ)])])


def test_challenge_after_window_is_rejected():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    c.mine_to(c.h + P.W + 1)
    with pytest.raises(Invalid, match="after the window"):
        c.mine([Tx([Input(esc(t), None, ChallengePact(pact, anc, "alice"))],
                   [Out(100, ALICE_PQ)])])


# ============================================================ escrow integrity (ES3, ES4)

@pytest.mark.parametrize("bad", [
    dict(value=90), dict(prev_value=90), dict(prev_script=A), dict(cls="E3")])
def test_escrow_output_must_match_its_input(bad):
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    m = dict(outpoint=ae, prev_value=100, prev_script=AE, cls="E5", dest=BOB_PQ)
    v = bad.pop("value", 100)
    m.update(bad)
    with pytest.raises(Invalid, match="ES3"):
        c.mine([Tx([Input(ae, "bob")], [Out(v, None, EscrowMeta(**m))])])


def test_escrow_output_without_escrowed_input_is_rejected():
    c, (a, ae), sp = fresh_world()
    c.mine_to(P.T)
    fake = EscrowMeta(ae, 100, AE, "E5", BOB_PQ)
    with pytest.raises(Invalid, match="ES3"):
        c.mine([Tx([Input(sp, "alice")], [Out(100, None, fake)])])


def test_fee_cannot_come_from_escrowed_input():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    # all value as fee: no escrow output at all
    with pytest.raises(Invalid, match="ES3"):
        c.mine([Tx([Input(ae, "bob")], [])])


def test_fee_paid_from_post_quantum_sponsor_input():
    c, (a, ae), sp = fresh_world()
    c.mine_to(P.T)
    tx = Tx([Input(a, "alice"), Input(sp, "alice")],
            [Out(100, None, EscrowMeta(a, 100, A, "E5", ALICE_PQ)), Out(990, SPONSOR)])
    c.mine([tx])                                  # fee of 10 from the sponsor
    assert len(c.node.escrows()) == 1


# ============================================================ E2: PACT

def test_pact_challenge_reclaims_unbacked_theft():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    c.mine([Tx([Input(esc(t), None, ChallengePact(pact, anc, "alice"))],
               [Out(100, ALICE_PQ)])])
    assert c.node.balance(ALICE_PQ) == 100 and c.node.balance(BOB_PQ) == 0


def test_pact_anchored_after_trigger_is_rejected():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    pact, anc = make_pact(c, AE)
    with pytest.raises(Invalid, match="before the trigger"):
        c.mine([Tx([Input(ae, "alice", PactEv(pact, anc, "alice"))], [Out(100, ALICE_PQ)])])


def test_pact_backed_payment_to_merchant_is_immediate_and_final():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    c.mine([Tx([Input(ae, "alice", PactEv(pact, anc, "alice"))], [Out(100, CAROL_PQ)])])
    assert c.node.balance(CAROL_PQ) == 100 and not c.node.escrows()


def test_thief_attaching_disclosed_pact_gains_nothing():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    with pytest.raises(Invalid, match="recovery key"):
        c.mine([Tx([Input(ae, "bob", PactEv(pact, anc, "bob"))], [Out(100, BOB_PQ)])])


def test_thief_cannot_challenge_with_a_copied_pact():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t = theft(ae, 100, AE, thief="bob", dest=BOB_PQ)
    c.mine([t])
    with pytest.raises(Invalid, match="recovery key"):
        c.mine([Tx([Input(esc(t), None, ChallengePact(pact, anc, "bob"))],
                   [Out(100, BOB_PQ)])])


def test_copied_challenge_still_pays_the_owner():
    """Anyone may broadcast Alice's challenge; it still needs her destination's signature."""
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    c.mine([Tx([Input(esc(t), None, ChallengePact(pact, anc, "alice"))],
               [Out(100, ALICE_PQ)])])
    assert c.node.balance(ALICE_PQ) == 100


def test_recovery_key_signs_many_backed_spends():
    """v3: one PACT, several coins at the same script, each spent separately with the many-time
    recovery key. No destination statement, so nothing for a stateless node to police."""
    c, ops, _ = fresh_world(coins=((AE, 100), (AE, 100), (AE, 100)))
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    for i, (op, dest) in enumerate(zip(ops, (ALICE_PQ, CAROL_PQ, ALICE_PQ2))):
        c.mine([Tx([Input(op, "alice", PactEv(pact, anc, "alice"))], [Out(100, dest)], tag=str(i))])
    assert (c.node.balance(ALICE_PQ), c.node.balance(CAROL_PQ), c.node.balance(ALICE_PQ2)) == \
        (100, 100, 100)


# ============================================================ E1: pre-signed rescue

def rescue(c, op, signer="alice", dest=ALICE_PQ, value=100):
    tx = Tx([Input(op, signer)], [Out(value, dest)])
    anc = c.anchor(H("commit", tx.committed(signer).hash))
    return tx, anc


def test_pre_signed_rescue_settles_immediately():
    c, (a, ae), _ = fresh_world()
    tx, anc = rescue(c, ae)
    c.mine_to(P.T)
    c.mine([Tx([Input(ae, "alice", CommitEv(anc))], tx.outputs)])
    assert c.node.balance(ALICE_PQ) == 100


def test_pre_signed_rescue_challenges_a_theft():
    c, (a, ae), _ = fresh_world()
    tx, anc = rescue(c, ae)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    c.mine([Tx([Input(esc(t), None, ChallengeCommit(tx.committed("alice"), anc))],
               list(tx.outputs))])
    assert c.node.balance(ALICE_PQ) == 100


def test_rescue_commitment_binds_the_whole_transaction():
    c, (a, ae), _ = fresh_world()
    tx, anc = rescue(c, ae)
    c.mine_to(P.T)
    with pytest.raises(Invalid, match="anchor proof"):
        c.mine([Tx([Input(ae, "alice", CommitEv(anc))], [Out(100, BOB_PQ)])])


def test_challenge_must_pay_the_committed_outputs():
    c, (a, ae), _ = fresh_world()
    tx, anc = rescue(c, ae)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    with pytest.raises(Invalid, match="fixed by evidence"):
        c.mine([Tx([Input(esc(t), None, ChallengeCommit(tx.committed("alice"), anc))],
                   [Out(100, CAROL_PQ)])])


# ============================================================ E3: hidden-key commitment

def commit_spend(c, op, key, signer="alice", dest=ALICE_PQ, value=100, margin=0, bound=None):
    """Commit (after T) to an escrowing spend of `op`. The signer declares the bound before
    signing: the next block's height plus `margin`. Returns the tx and its anchor."""
    if bound is None:
        bound = c.h + 1 + margin
    tx = Tx([Input(op, signer)], [Out(value, None, EscrowMeta(op, value, key, "E3", dest, bound))])
    anc = c.anchor(H("commit", tx.committed(signer).hash))
    return tx, anc


def e3_spend(tx, anc):
    """Broadcast the committed spend exactly as signed, with its evidence attached."""
    i = tx.inputs[0]
    return Tx([Input(i.outpoint, i.signer, CommitEv(anc), i.sig)], list(tx.outputs))


def paid(tx):
    """Outputs a challenge with E1 evidence must pay (an E1 committed tx has no escrow output)."""
    assert not any(o.escrow for o in tx.outputs), "use reescrowed() for E3 evidence"
    return list(tx.outputs)


def settle_h(c, op):
    coin = c.node.utxos[op]
    m = coin.out.escrow
    return m.settle_h if m.cls == "R" else coin.height + P.W


def reescrowed(committed_tx, escrow_op, c=None):
    """Revision 8.5: outputs an E3 challenge of `escrow_op` must pay. The committed escrow output
    becomes a re-escrow with the challenger's bound and destination and the same settlement height."""
    c = c or _C
    m = c.node.utxos[escrow_op].out.escrow
    s = settle_h(c, escrow_op)
    return [Out(m.prev_value, None, EscrowMeta(m.outpoint, m.prev_value, m.prev_script, "R",
                                               o.escrow.dest, o.escrow.commit_h, s))
            if o.escrow else o for o in committed_tx.outputs]


def settle_coin(c, u_op):
    """Find the active escrow of coin U and settle it (revision 8.5)."""
    [op] = [op for op, cn in c.node.utxos.items() if cn.out.escrow and cn.out.escrow.outpoint == u_op]
    return settle_op(c, op)


def settle(c, tx, i=0):
    return settle_op(c, (tx.txid, i))


def settle_op(c, op):
    """Mine to the escrow's settlement height and settle it to its destination."""
    m = c.node.utxos[op].out.escrow
    c.mine_to(settle_h(c, op))
    st = Tx([Input(op)], [Out(m.prev_value, m.dest)])
    c.mine([st])
    return st


def test_hidden_key_thief_cannot_precommit_without_pubkey():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx, anc = commit_spend(c, a, A, signer="bob", dest=BOB_PQ)   # before the key is known
    c.mine_to(c.h + P.k)
    c.w.expose(A, c.h + 1)                  # owner's broadcast reveals it; bob can sign now
    with pytest.raises(Invalid, match="could not sign"):
        c.mine([e3_spend(tx, anc)])


def test_e3_commitment_must_be_k_blocks_old():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx, anc = commit_spend(c, a, A)
    with pytest.raises(Invalid, match="younger than k"):
        c.mine([e3_spend(tx, anc)])


def test_hidden_key_race_owner_wins_with_her_commitment():
    """Owner broadcasts her E3 spend; the key is exposed; the thief's E5 escrow confirms first."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx, anc = commit_spend(c, a, A)
    c.mine_to(c.h + P.k)
    c.w.expose(A, c.h + 1)                       # owner's broadcast reveals the key
    t = theft(a, 100, A)
    c.mine([t])
    c.mine([Tx([Input(esc(t), None, ChallengeCommit(tx.committed("alice"), anc))], reescrowed(tx, esc(t)))])
    settle_coin(c, a)
    assert c.node.balance(ALICE_PQ) == 100


# ---- E3 against E3: the older commitment wins (reviewer's blocking cases)

def e3_challenge(owner_tx, owner_anc, escrow_tx, signer="alice"):
    return Tx([Input(esc(escrow_tx), None, ChallengeCommit(owner_tx.committed(signer), owner_anc))],
              reescrowed(owner_tx, esc(escrow_tx)))


def test_owner_e3_vs_attacker_e3_after_key_revelation():
    """Owner commits while hidden, broadcasts (key revealed), miners censor her for k blocks,
    attacker commits after the reveal and his E3 spend confirms. Her older commitment wins."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_a, anc_a = commit_spend(c, a, A)
    c.mine_to(c.h + P.k)
    c.w.expose(A, c.h + 1)                         # her broadcast; censored from here on
    tx_b, anc_b = commit_spend(c, a, A, signer="bob", dest=BOB_PQ)
    c.mine_to(c.h + P.k)
    sb = e3_spend(tx_b, anc_b)
    c.mine([sb])
    c.mine([e3_challenge(tx_a, anc_a, sb)])
    settle_coin(c, a)                  # revision 8.5: the challenge re-escrows; settle it
    assert c.node.balance(ALICE_PQ) == 100 and c.node.balance(BOB_PQ) == 0


def test_attacker_e3_confirms_before_owner_has_broadcast():
    """Owner committed but had not broadcast; a thief who got the key another way commits
    later and spends first. The owner's older commitment still wins."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_a, anc_a = commit_spend(c, a, A)
    c.w.give("mallory", A)                         # key stolen after her commitment
    M_PQ = Key("mallory_pq", "PQ")
    c.w.give("mallory", M_PQ)
    tx_m, anc_m = commit_spend(c, a, A, signer="mallory", dest=M_PQ)
    c.mine_to(c.h + P.k)
    sm = e3_spend(tx_m, anc_m)
    c.mine([sm])
    c.mine([e3_challenge(tx_a, anc_a, sm)])
    settle_coin(c, a)                  # revision 8.5: the challenge re-escrows; settle it
    assert c.node.balance(ALICE_PQ) == 100


def test_owner_e3_confirms_first_newer_commitment_cannot_challenge():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_a, anc_a = commit_spend(c, ae, AE)
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)
    c.mine_to(c.h + P.k)
    sa = e3_spend(tx_a, anc_a)
    c.mine([sa])
    with pytest.raises(Invalid, match="strictly older"):
        c.mine([e3_challenge(tx_b, anc_b, sa, signer="bob")])
    c.mine_to(c.h + P.W)
    c.mine([Tx([Input(esc(sa))], [Out(100, ALICE_PQ)])])
    assert c.node.balance(ALICE_PQ) == 100


def test_older_attacker_commitment_wins_whatever_the_confirmation_order():
    """Exposed key, attacker able to sign at T and committing before the owner: theft accepted.
    Order of confirmation does not matter; commitment age does."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)   # bob first
    tx_a, anc_a = commit_spend(c, ae, AE)                               # alice one block later
    c.mine_to(c.h + P.k)
    sa = e3_spend(tx_a, anc_a)
    c.mine([sa])                                                        # alice confirms first
    c.mine([e3_challenge(tx_b, anc_b, sa, signer="bob")])
    settle_coin(c, ae)                  # revision 8.5: the challenge re-escrows; settle it
    assert c.node.balance(BOB_PQ) == 100 and c.node.balance(ALICE_PQ) == 0


def test_equal_age_commitments_cannot_challenge_each_other():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    bound = c.h + 1
    tx_a = Tx([Input(ae, "alice")], [Out(100, None, EscrowMeta(ae, 100, AE, "E3", ALICE_PQ, bound))])
    tx_b = Tx([Input(ae, "bob")], [Out(100, None, EscrowMeta(ae, 100, AE, "E3", BOB_PQ, bound))])
    la, lb = H("commit", tx_a.committed("alice").hash), H("commit", tx_b.committed("bob").hash)
    b = c.mine(commitments=[la, lb])                       # same block, same bound
    anc_a = AnchorProof(c.h, tuple(b.commitments), la)
    anc_b = AnchorProof(c.h, tuple(b.commitments), lb)
    c.mine_to(c.h + P.k)
    sb = e3_spend(tx_b, anc_b)
    c.mine([sb])                                           # first confirmed
    with pytest.raises(Invalid, match="strictly older"):
        c.mine([e3_challenge(tx_a, anc_a, sb)])


def test_owner_censored_through_the_window_loses_LIMITATION():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_a, anc_a = commit_spend(c, a, A)
    c.mine_to(c.h + P.k)
    c.w.expose(A, c.h + 1)
    tx_b, anc_b = commit_spend(c, a, A, signer="bob", dest=BOB_PQ)
    c.mine_to(c.h + P.k)
    sb = e3_spend(tx_b, anc_b)
    c.mine([sb])
    c.mine_to(c.h + P.W)                                   # her challenge censored throughout
    c.mine([Tx([Input(esc(sb))], [Out(100, BOB_PQ)])])
    assert c.node.balance(BOB_PQ) == 100


def test_escrow_cannot_understate_its_commitment_height():
    """A bound below the commitment's actual anchor is rejected; editing the bound after
    committing changes the digest, so the commitment no longer matches."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ, bound=P.T - 1)
    c.mine_to(c.h + P.k)
    with pytest.raises(Invalid, match="above the declared bound"):
        c.mine([e3_spend(tx_b, anc_b)])
    tx_h, anc_h = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)
    c.mine_to(c.h + P.k)
    honest = e3_spend(tx_h, anc_h)
    lie = Tx(honest.inputs, [dataclasses.replace(
        honest.outputs[0], escrow=dataclasses.replace(honest.outputs[0].escrow, commit_h=P.T))])
    with pytest.raises(Invalid, match="anchor proof"):
        c.mine([lie])


def test_pre_trigger_evidence_beats_any_e3_escrow():
    c, (a, ae), _ = fresh_world()
    tx_r, anc_r = rescue(c, ae)
    c.mine_to(P.T)
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)
    c.mine_to(c.h + P.k)
    sb = e3_spend(tx_b, anc_b)
    c.mine([sb])
    c.mine([Tx([Input(esc(sb), None, ChallengeCommit(tx_r.committed("alice"), anc_r))],
               list(tx_r.outputs))])
    assert c.node.balance(ALICE_PQ) == 100


def test_quantum_precommit_beats_unbacked_exposed_owner_LIMITATION():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)
    c.mine_to(c.h + P.k)
    sb = e3_spend(tx_b, anc_b)
    c.mine([sb])
    c.mine_to(c.h + P.W)
    c.mine([Tx([Input(esc(sb))], [Out(100, BOB_PQ)])])
    assert c.node.balance(BOB_PQ) == 100


def test_pact_beats_a_thiefs_e3_escrow():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)
    c.mine_to(c.h + P.k)
    sb = e3_spend(tx_b, anc_b)
    c.mine([sb])
    c.mine([Tx([Input(esc(sb), None, ChallengePact(pact, anc, "alice"))],
               [Out(100, ALICE_PQ)])])
    assert c.node.balance(ALICE_PQ) == 100


def test_non_quantum_squatter_cannot_use_commitments():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx, anc = commit_spend(c, ae, AE, signer="carol", dest=CAROL_PQ)
    c.mine_to(c.h + P.k)
    with pytest.raises(Invalid, match="cannot sign"):
        c.mine([e3_spend(tx, anc)])


# ============================================================ reviewer's ten cases

def test_R1_former_controller_vs_current_controller_first_confirmed_wins():
    for first in ("carol", "dave"):
        c, (a, ae), _ = fresh_world()
        c.w.give("dave", AE)                           # dave controlled the key earlier
        dave_rk, carol_rk = Key("dave_rk", "PQ"), Key("carol_rk", "PQ")
        c.w.give("dave", dave_rk)
        c.w.give("carol", carol_rk)
        p_old = make_pact(c, AE, signer="dave", rk=dave_rk)
        c.w.give("carol", AE)                          # control passes to carol
        p_new = make_pact(c, AE, signer="carol", rk=carol_rk, salt="t")
        c.mine_to(P.T)
        spends = {
            "dave": Tx([Input(ae, "dave", PactEv(*p_old, "dave"))], [Out(100, DAVE_PQ)]),
            "carol": Tx([Input(ae, "carol", PactEv(*p_new, "carol"))], [Out(100, CAROL_PQ)]),
        }
        second = "dave" if first == "carol" else "carol"
        c.mine([spends[first]])
        with pytest.raises(Invalid, match="missing or spent"):
            c.mine([spends[second]])
        winner = {"dave": DAVE_PQ, "carol": CAROL_PQ}[first]
        assert c.node.balance(winner) == 100 and not c.node.escrows()


def test_R2_offchain_key_learned_before_owners_commitment_LIMITATION():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    c.w.offchain[("bob", A.id)] = c.h + 1               # e.g. a leaked xpub
    tx_b, anc_b = commit_spend(c, a, A, signer="bob", dest=BOB_PQ)
    c.mine_to(c.h + P.k)
    sb = e3_spend(tx_b, anc_b)
    c.mine([sb])
    c.mine_to(c.h + P.W)
    c.mine([Tx([Input(esc(sb))], [Out(100, BOB_PQ)])])
    assert c.node.balance(BOB_PQ) == 100


def test_R3_key_stolen_after_owners_commitment_owner_wins():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx, anc = commit_spend(c, a, A)
    c.mine_to(c.h + P.k)
    c.w.give("mallory", A)                              # classical key theft, after the commit
    c.w.give("mallory", Key("mallory_pq", "PQ"))
    t = theft(a, 100, A, thief="mallory", dest=Key("mallory_pq", "PQ"))
    c.mine([t])
    c.mine([Tx([Input(esc(t), None, ChallengeCommit(tx.committed("alice"), anc))], reescrowed(tx, esc(t)))])
    settle_coin(c, a)
    assert c.node.balance(ALICE_PQ) == 100


def test_R4_two_pre_signed_rescues_first_confirmed_wins():
    c, (a, ae), _ = fresh_world()
    c.w.give("erin", AE)                                # a second pre-trigger key holder
    ERIN_PQ = Key("erin_pq", "PQ")
    c.w.give("erin", ERIN_PQ)
    tx_a, anc_a = rescue(c, ae)
    tx_e, anc_e = rescue(c, ae, signer="erin", dest=ERIN_PQ)
    c.mine_to(P.T)
    c.mine([Tx([Input(ae, "erin", CommitEv(anc_e))], tx_e.outputs)])
    with pytest.raises(Invalid, match="missing or spent"):
        c.mine([Tx([Input(ae, "alice", CommitEv(anc_a))], tx_a.outputs)])
    assert c.node.balance(ERIN_PQ) == 100


def test_R5_several_challenges_one_escrow_first_mined_wins():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    tx_r, anc_r = rescue(c, ae, dest=ALICE_PQ2)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    ch1 = Tx([Input(esc(t), None, ChallengePact(pact, anc, "alice"))], [Out(100, ALICE_PQ)])
    ch2 = Tx([Input(esc(t), None, ChallengeCommit(tx_r.committed("alice"), anc_r))],
             list(tx_r.outputs))
    with pytest.raises(Invalid, match="missing or spent"):
        c.mine([ch2, ch1])                              # both in one block: double spend
    c.mine([ch2])
    with pytest.raises(Invalid, match="missing or spent"):
        c.mine([ch1])
    assert c.node.balance(ALICE_PQ2) == 100


def test_R6_mixed_transaction_classes_each_input_separately():
    K2 = Key("alice_k2", exposed_type=True)
    c, (a, ae, k2), sp = fresh_world(coins=((A, 100), (AE, 100), (K2, 50)))
    c.w.give("alice", K2)
    pact, anc = make_pact(c, K2)
    c.mine_to(P.T)
    outs = [Out(100, None, EscrowMeta(ae, 100, AE, "E5", ALICE_PQ)),   # E5 input escrowed
            Out(1040, ALICE_PQ)]                                       # E0 + E2 value, fee 10
    ins = [Input(sp, "alice"), Input(k2, "alice", PactEv(pact, anc, "alice")),
           Input(ae, "alice")]
    c.mine([Tx(ins, outs)])
    assert c.node.balance(ALICE_PQ) == 1040 and len(c.node.escrows()) == 1


def test_R6b_mixed_transaction_cannot_take_fee_from_escrowed_input():
    K2 = Key("alice_k2", exposed_type=True)
    c, (a, ae, k2), sp = fresh_world(coins=((A, 100), (AE, 100), (K2, 50)))
    c.mine_to(P.T)
    outs = [Out(100, None, EscrowMeta(ae, 100, AE, "E5", ALICE_PQ)), Out(1001, ALICE_PQ)]
    with pytest.raises(Invalid, match="ES4"):
        c.mine([Tx([Input(sp, "alice"), Input(ae, "alice")], outs)])


def test_R7_reorg_removing_the_commitment_invalidates_the_e3_spend():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx, anc = commit_spend(c, a, A)
    depth = c.h - anc.height + 1
    c.mine_to(c.h + P.k)
    spend = e3_spend(tx, anc)
    # the commitment's block is replaced by an empty one
    c.reorg(depth + P.k - 1, [Block() for _ in range(depth + P.k - 1)])
    with pytest.raises(Invalid, match="anchor proof"):
        c.mine([spend])


def test_R7b_reorg_removing_the_challenge_lets_the_escrow_settle():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    c.mine([Tx([Input(esc(t), None, ChallengePact(pact, anc, "alice"))],
               [Out(100, ALICE_PQ)])])
    c.reorg(1, [Block()])                               # challenge reorged out, not re-mined
    c.mine_to(c.h + P.W)
    c.mine([Tx([Input(esc(t))], [Out(100, BOB_PQ)])])
    assert c.node.balance(BOB_PQ) == 100 and c.node.balance(ALICE_PQ) == 0


def test_R8_censorship_through_the_window_settles_to_spender_LIMITATION():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    c.mine_to(c.h + P.W)                                # miners exclude every challenge
    c.mine([Tx([Input(esc(t))], [Out(100, BOB_PQ)])])
    assert c.node.balance(BOB_PQ) == 100


def test_R9_valid_spend_never_challenged_settles():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    own = theft(a, 100, A, thief="alice", dest=ALICE_PQ)   # owner, no evidence
    c.mine([own])
    c.mine_to(c.h + P.W)
    c.mine([Tx([Input(esc(own))], [Out(100, ALICE_PQ)])])
    assert c.node.balance(ALICE_PQ) == 100


def test_R10_evidence_whose_recovery_key_is_lost():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.w.owners[RK.id].discard("alice")                 # recovery key lost
    c.mine_to(P.T)
    with pytest.raises(Invalid, match="recovery key"):
        c.mine([Tx([Input(ae, "alice", PactEv(pact, anc, "alice"))], [Out(100, ALICE_PQ2)])])
    t = theft(ae, 100, AE)
    c.mine([t])
    with pytest.raises(Invalid, match="recovery key"):
        c.mine([Tx([Input(esc(t), None, ChallengePact(pact, anc, "alice"))],
                   [Out(100, ALICE_PQ)])])
    c.mine_to(c.h + P.W)
    c.mine([Tx([Input(esc(t))], [Out(100, BOB_PQ)])])
    assert c.node.balance(BOB_PQ) == 100


# ============================================================ scale of challenges (F5)

def test_mass_theft_one_transaction_challenges_every_escrow():
    coins = tuple((AE, 100) for _ in range(5))
    c, ops, _ = fresh_world(coins=coins)
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    thefts = [theft(op, 100, AE, tag=str(i)) for i, op in enumerate(ops)]
    c.mine(thefts)
    c.mine([Tx([Input(esc(t), None, ChallengePact(pact, anc, "alice")) for t in thefts],
               [Out(500, ALICE_PQ)])])
    assert c.node.balance(ALICE_PQ) == 500


# ============================================================ rules found unguarded by mutation

def test_commitment_made_after_the_theft_cannot_challenge_it():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    tx, anc = commit_spend(c, ae, AE)               # alice commits only after the theft
    with pytest.raises(Invalid, match="k blocks older"):
        c.mine([Tx([Input(esc(t), None, ChallengeCommit(tx.committed("alice"), anc))], reescrowed(tx, esc(t)))])


def test_squatters_commitment_cannot_challenge():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx, anc = commit_spend(c, ae, AE, signer="carol", dest=CAROL_PQ)   # carol cannot sign AE
    c.mine_to(c.h + P.k)
    t = theft(ae, 100, AE)
    c.mine([t])
    with pytest.raises(Invalid, match="could not have been signed"):
        c.mine([Tx([Input(esc(t), None, ChallengeCommit(tx.committed("carol"), anc))], reescrowed(tx, esc(t)))])


def test_pact_made_by_someone_without_the_key_is_rejected():
    c, (a, ae), _ = fresh_world()
    c.w.give("carol", Key("carol_rk", "PQ"))
    pact, anc = make_pact(c, AE, signer="carol", rk=Key("carol_rk", "PQ"))
    c.mine_to(P.T)
    with pytest.raises(Invalid, match="control proof"):
        c.mine([Tx([Input(ae, "alice", PactEv(pact, anc, "carol"))],
                   [Out(100, CAROL_PQ)])])


def test_recovery_key_signature_cannot_be_forged_on_a_challenge():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    with pytest.raises(Invalid, match="recovery key"):
        c.mine([Tx([Input(esc(t), None, ChallengePact(pact, anc, "bob"))], [Out(100, BOB_PQ)])])


def test_multi_input_rescue_cannot_challenge_LIMITATION_O4():
    """O4 default: a rescue covering several coins cannot be used to challenge the theft of
    one of its coins. Owners should make one rescue per coin."""
    c, (a, ae), _ = fresh_world()
    both = Tx([Input(a, "alice"), Input(ae, "alice")], [Out(200, ALICE_PQ)])
    anc = c.anchor(H("commit", both.committed("alice").hash))
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    with pytest.raises(Invalid, match="O4"):
        c.mine([Tx([Input(esc(t), None, ChallengeCommit(both.committed("alice"), anc))],
                   [Out(200, ALICE_PQ)])])


# ============================================================ multi-input rescues (spec C)

def test_multi_input_rescue_settles_whole_when_every_input_carries_it():
    c, (a, ae), _ = fresh_world()
    both = Tx([Input(a, "alice"), Input(ae, "alice")], [Out(200, ALICE_PQ)])
    anc = c.anchor(H("commit", both.committed("alice").hash))
    c.mine_to(P.T)
    c.mine([Tx([Input(a, "alice", CommitEv(anc)), Input(ae, "alice", CommitEv(anc))],
               [Out(200, ALICE_PQ)])])
    assert c.node.balance(ALICE_PQ) == 200


def test_multi_input_rescue_is_all_or_nothing():
    """One input without the evidence must be escrowed, which changes the outputs, so the
    commitment no longer matches and the whole transaction is invalid."""
    c, (a, ae), _ = fresh_world()
    both = Tx([Input(a, "alice"), Input(ae, "alice")], [Out(200, ALICE_PQ)])
    anc = c.anchor(H("commit", both.committed("alice").hash))
    c.mine_to(P.T)
    with pytest.raises(Invalid):
        c.mine([Tx([Input(a, "alice", CommitEv(anc)), Input(ae, "alice")],
                   [Out(100, ALICE_PQ), Out(100, None, EscrowMeta(ae, 100, AE, "E5", ALICE_PQ))])])


def test_multi_input_rescue_fails_if_one_coin_was_already_taken_LIMITATION():
    c, (a, ae), _ = fresh_world()
    both = Tx([Input(a, "alice"), Input(ae, "alice")], [Out(200, ALICE_PQ)])
    anc = c.anchor(H("commit", both.committed("alice").hash))
    c.mine_to(P.T)
    c.mine([theft(ae, 100, AE)])
    with pytest.raises(Invalid, match="missing or spent"):
        c.mine([Tx([Input(a, "alice", CommitEv(anc)), Input(ae, "alice", CommitEv(anc))],
                   [Out(200, ALICE_PQ)])])


# ============================================================ trigger from a canary (spec F)

PC = Params(T=None, W=20, k=20, d=0)


def canary_setup():
    w = World()
    for k in (A, AE, ALICE_PQ, RK):
        w.give("alice", k)
    w.give("bob", BOB_PQ)
    w.quantum["bob"] = 0
    c = Chain(PC, w)
    fund = Tx([], [Out(100, A), Out(100, AE)], coinbase=True)
    c.mine([fund])
    return c, (fund.txid, 0), (fund.txid, 1)


def test_no_canary_means_no_rules_change():
    c, a, ae = canary_setup()
    c.mine_to(150)
    c.mine([Tx([Input(ae, "bob")], [Out(100, BOB_PQ)])])   # ordinary spend: no trigger yet
    assert c.node.balance(BOB_PQ) == 100


def test_trigger_reorg_changes_which_evidence_is_pre_trigger():
    """PACT anchored at 105. Canary at 100 makes it post-trigger (invalid); a reorg that moves
    the canary to 110 makes the same PACT pre-trigger (valid). Outcome follows the active chain."""
    c, a, ae = canary_setup()
    c.mine_to(100)
    c.mine(canary=True)                                     # canary at height 100
    c.mine_to(105)
    pact, anc = make_pact(c, AE)                            # anchored at 105
    c.mine_to(120)
    spend = Tx([Input(ae, "alice", PactEv(pact, anc, "alice"))], [Out(100, ALICE_PQ)])
    with pytest.raises(Invalid, match="before the trigger"):
        c.mine([spend])
    # reorg: replace blocks 100..119 with a chain whose canary is at 110 and keeps the anchor
    keep = c.blocks[:100]
    new = [Block() for _ in range(5)] + [c.blocks[105]] + [Block() for _ in range(4)] \
        + [Block(canary=True)] + [Block() for _ in range(9)]
    c.reorg(len(c.blocks) - 100, new)
    assert c.h == 119
    c.mine([spend])
    assert c.node.balance(ALICE_PQ) == 100


def test_trigger_reorg_can_turn_an_ordinary_spend_into_an_escrowed_one():
    c, a, ae = canary_setup()
    c.mine_to(110)
    c.mine([Tx([Input(ae, "bob")], [Out(100, BOB_PQ)])])   # height 110, no canary: ordinary
    assert c.node.balance(BOB_PQ) == 100
    with pytest.raises(Invalid, match="ES3"):               # a chain with the canary at 105
        c.reorg(1 + 10, [Block() for _ in range(5)] + [Block(canary=True)]
                + [Block() for _ in range(4)] + [c.blocks[-1]])


# ============================================================ commitment age is a chain fact (rev 3)

def test_same_commitment_in_two_blocks_priority_is_the_declared_bound():
    """Alice's commitment appears at two heights. Her priority is her declared bound, so the
    anchor she presents does not change it; an anchor above the bound is rejected."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_a = Tx([Input(ae, "alice")],
              [Out(100, None, EscrowMeta(ae, 100, AE, "E3", ALICE_PQ, c.h + 1))])
    leaf = H("commit", tx_a.committed("alice").hash)
    early = c.anchor(leaf)
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)
    late = c.anchor(leaf)
    c.mine_to(c.h + P.k)
    sb = e3_spend(tx_b, anc_b)
    c.mine([sb])
    with pytest.raises(Invalid, match="above its declared bound"):
        c.mine([e3_challenge(tx_a, late, sb)])
    c.mine([e3_challenge(tx_a, early, sb)])
    settle_coin(c, ae)                  # revision 8.5: the challenge re-escrows; settle it
    assert c.node.balance(ALICE_PQ) == 100


def test_changed_signature_breaks_the_commitment():
    """Malleating the witness (for example an ECDSA signature) changes the committed digest."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx, anc = commit_spend(c, ae, AE)
    c.mine_to(c.h + P.k)
    good = e3_spend(tx, anc)
    bad = Tx([dataclasses.replace(good.inputs[0], sig="malleated")], good.outputs)
    with pytest.raises(Invalid, match="anchor proof"):
        c.mine([bad])
    c.mine([good])                                   # the original still matches


@pytest.mark.parametrize("field,value", [("dest", BOB_PQ), ("prev_value", 99), ("cls", "E5")])
def test_challenge_with_a_committed_tx_altered_in_one_field_fails(field, value):
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_a, anc_a = commit_spend(c, a, A)
    c.mine_to(c.h + P.k)
    c.w.expose(A, c.h + 1)
    t = theft(a, 100, A)
    c.mine([t])
    o = tx_a.outputs[0]
    altered = Tx(tx_a.inputs, [dataclasses.replace(o, escrow=dataclasses.replace(o.escrow,
                                                                                **{field: value}))])
    with pytest.raises(Invalid, match="anchor proof"):
        c.mine([Tx([Input(esc(t), None, ChallengeCommit(altered.committed("alice"), anc_a))],
                   reescrowed(altered, esc(t)))])


def test_reorg_moving_the_owners_anchor_later_changes_the_winner():
    """On the first chain Alice committed before Bob; a reorg re-includes her commitment after
    her declared bound. Her evidence is then invalid on the active chain, and Bob's stands."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_a = Tx([Input(ae, "alice")],
              [Out(100, None, EscrowMeta(ae, 100, AE, "E3", ALICE_PQ, c.h + 1))])
    la = H("commit", tx_a.committed("alice").hash)
    base = len(c.blocks)
    c.anchor(la)                                     # alice at base (her bound)
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)   # bob at base + 1
    c.reorg(2, [Block(), c.blocks[base + 1], Block(commitments=[la])])
    anc_a = AnchorProof(base + 2, (la,), la)
    c.mine_to(c.h + P.k)
    sb = e3_spend(tx_b, anc_b)
    c.mine([sb])
    with pytest.raises(Invalid, match="above its declared bound"):
        c.mine([e3_challenge(tx_a, anc_a, sb)])
    c.mine_to(c.h + P.W)
    c.mine([Tx([Input(esc(sb))], [Out(100, BOB_PQ)])])
    assert c.node.balance(BOB_PQ) == 100


# ============================================================ mempool (policy, rev 3)

def escrowed_theft_with_pact():
    c, (a, ae), sp = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    return c, pact, anc, t, sp


def challenge(t, pact, anc, fee=1, sponsor=None, tag=""):
    ins = [Input(esc(t), None, ChallengePact(pact, anc, "alice"))]
    if sponsor is not None:
        ins.append(Input(sponsor, "alice"))
        return Tx(ins, [Out(100 - fee, ALICE_PQ), Out(1000, SPONSOR)], tag=tag)
    return Tx(ins, [Out(100 - fee, ALICE_PQ)], tag=tag)


def test_mempool_attacker_cannot_replace_owners_challenge():
    c, pact, anc, t, sp = escrowed_theft_with_pact()
    m = Mempool(c)
    m.accept(challenge(t, pact, anc, fee=1))
    with pytest.raises(Invalid, match="recovery key"):      # no valid evidence of his own
        m.accept(Tx([Input(esc(t), None, ChallengePact(pact, anc, "bob"))], [Out(50, BOB_PQ)]))
    with pytest.raises(Invalid, match="before W"):          # nor an early settlement
        m.accept(Tx([Input(esc(t))], [Out(100, BOB_PQ)]))
    m.mine()
    assert c.node.balance(ALICE_PQ) == 99


def test_mempool_owner_can_fee_bump_her_challenge():
    c, pact, anc, t, sp = escrowed_theft_with_pact()
    m = Mempool(c)
    m.accept(challenge(t, pact, anc, fee=1))
    with pytest.raises(Invalid, match="strictly higher"):
        m.accept(challenge(t, pact, anc, fee=1, tag="same-fee"))
    m.accept(challenge(t, pact, anc, fee=5))
    assert len(m.txs) == 1
    m.mine()
    assert c.node.balance(ALICE_PQ) == 95


def test_mempool_challenge_near_the_deadline_is_dropped_when_the_window_closes():
    c, pact, anc, t, sp = escrowed_theft_with_pact()
    e = c.h
    c.mine_to(e + P.W - 1)                                 # next block is e + W - 1: last chance
    m = Mempool(c)
    ch = challenge(t, pact, anc)
    m.accept(ch)
    m.txs.clear()                                          # evicted
    m.accept(ch)                                           # reintroduced in time
    c.mine()                                               # but a block without it arrives
    m.revalidate()
    assert not m.txs                                       # window closed: dropped
    with pytest.raises(Invalid, match="after the window"):
        m.accept(ch)


def test_mempool_conflicting_challenges_at_two_nodes_resolve_by_the_block():
    """Node 1 holds Alice's PACT challenge, node 2 her rescue challenge (two valid, conflicting
    spends of one escrow). Whichever a block confirms wins; the other node drops its copy."""
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    tx_r, anc_r = rescue(c, ae, dest=ALICE_PQ2, value=99)     # rescue with a 1-unit fee
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    m1, m2 = Mempool(c), Mempool(c)
    ch1 = Tx([Input(esc(t), None, ChallengePact(pact, anc, "alice"))], [Out(99, ALICE_PQ)])
    ch2 = Tx([Input(esc(t), None, ChallengeCommit(tx_r.committed("alice"), anc_r))],
             list(tx_r.outputs))
    m1.accept(ch1)
    m2.accept(ch2)
    m2.mine()                                       # node 2's miner finds the block
    m1.revalidate()
    assert c.node.balance(ALICE_PQ2) == 99 and not m1.txs and not m2.txs


def test_mempool_reorg_that_removes_the_anchor_drops_the_challenge():
    c, (a, ae), sp = fresh_world()
    c.mine_to(P.T)
    tx_a, anc_a = commit_spend(c, a, A)
    depth = c.h - anc_a.height + 1
    c.mine_to(c.h + P.k)
    c.w.expose(A, c.h + 1)
    t = theft(a, 100, A)
    c.mine([t])
    m = Mempool(c)
    ch = Tx([Input(esc(t), None, ChallengeCommit(tx_a.committed("alice"), anc_a)),
             Input(sp, "alice")], reescrowed(tx_a, esc(t)) + [Out(999, SPONSOR)])
    m.accept(ch)
    n = len(c.blocks)
    rebuilt = [Block() if i == anc_a.height else c.blocks[i] for i in range(n - depth - P.k, n)]
    c.reorg(depth + P.k, rebuilt)
    m.revalidate()
    assert not m.txs


def test_miner_can_include_a_challenge_policy_would_not_relay():
    """A zero-fee rescue challenge is refused by relay policy but valid in a block."""
    c, (a, ae), _ = fresh_world()
    tx_r, anc_r = rescue(c, ae)
    c.mine_to(P.T)
    t = theft(ae, 100, AE)
    c.mine([t])
    m = Mempool(c)
    ch = Tx([Input(esc(t), None, ChallengeCommit(tx_r.committed("alice"), anc_r))],
            list(tx_r.outputs))
    with pytest.raises(Invalid, match="fee below"):
        m.accept(ch)
    m.mine(extra=[ch])
    assert c.node.balance(ALICE_PQ) == 100


# ============================================================ declared commitment bound (rev 4)

def test_margin_costs_priority_LIMITATION():
    """Alice declares a loose bound (margin 3); Bob, committing a block later with a tight
    bound, has the lower declared bound and wins. Tight bounds are better but riskier."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_a, anc_a = commit_spend(c, ae, AE, margin=3)          # mined at h+1, bound h+4
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)   # mined and bound h+2
    c.mine_to(c.h + P.k)
    sa = e3_spend(tx_a, anc_a)
    c.mine([sa])
    c.mine([e3_challenge(tx_b, anc_b, sa, signer="bob")])
    settle_coin(c, ae)                  # revision 8.5: the challenge re-escrows; settle it
    assert c.node.balance(BOB_PQ) == 100


def test_missed_bound_then_re_sign_and_recommit():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    bound = c.h + 1
    tx = Tx([Input(a, "alice")], [Out(100, None, EscrowMeta(a, 100, A, "E3", ALICE_PQ, bound))])
    c.mine()                                                  # her commitment misses block h+1
    late = c.anchor(H("commit", tx.committed("alice").hash))
    c.mine_to(c.h + P.k)
    with pytest.raises(Invalid, match="above the declared bound"):
        c.mine([e3_spend(tx, late)])
    tx2, anc2 = commit_spend(c, a, A)                         # re-sign with a new bound
    c.mine_to(c.h + P.k)
    c.mine([e3_spend(tx2, anc2)])
    assert len(c.node.escrows()) == 1


def test_e3_evidence_without_a_declared_bound_is_rejected():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    plain = Tx([Input(a, "alice")], [Out(100, ALICE_PQ)])     # post-trigger, no escrow output
    anc = c.anchor(H("commit", plain.committed("alice").hash))
    c.mine_to(c.h + P.k)
    c.w.expose(A, c.h + 1)
    t = theft(a, 100, A)
    c.mine([t])
    with pytest.raises(Invalid, match="declare one commitment bound"):
        c.mine([Tx([Input(esc(t), None, ChallengeCommit(plain.committed("alice"), anc))],
                   [Out(100, ALICE_PQ)])])


def test_e5_escrow_cannot_declare_a_bound():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    with pytest.raises(Invalid, match="E5 escrow declares no"):
        c.mine([Tx([Input(ae, "bob")], [Out(100, None, EscrowMeta(ae, 100, AE, "E5", BOB_PQ, 5))])])


def test_challenging_an_e5_escrow_uses_the_declared_bound_not_the_anchor():
    """Alice's commitment is anchored k+2 blocks before the theft, but she declared a bound
    of anchor+3, which is not k blocks older than the escrow. Priority is the bound."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_a, anc_a = commit_spend(c, a, A, margin=3)            # anchor h+1, bound h+4
    c.mine_to(anc_a.height + P.k + 2)
    c.w.expose(A, c.h + 1)
    t = theft(a, 100, A)
    c.mine([t])                                              # e = anchor + k + 2 < bound + k
    with pytest.raises(Invalid, match="k blocks older"):
        c.mine([e3_challenge(tx_a, anc_a, t)])


# ============================================================ revision 8.5: E3 challenges re-escrow
# Under 8.4.5 an E3 challenge was final, so a thief could spend a coin without evidence and
# challenge his own escrow with his own commitment in the next block. These tests failed then
# (the thief's self-challenge settled at once); 8.5 makes it a re-escrow with the same height.

def self_challenge(c, u, key, thief="bob", dest=BOB_PQ):
    """Thief commits, waits k, steals without evidence (E5), then challenges his own escrow."""
    tx_b, anc_b = commit_spend(c, u, key, signer=thief, dest=dest)
    c.mine_to(c.h + P.k + 1)
    t = theft(u, 100, key, thief=thief, dest=dest)
    c.mine([t])
    s = settle_h(c, esc(t))
    ch = e3_challenge(tx_b, anc_b, t, signer=thief)
    c.mine([ch])
    return t, ch, s


def test_85_self_challenge_re_escrows_with_the_same_settlement_height():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    t, ch, s = self_challenge(c, ae, AE)
    assert c.node.balance(BOB_PQ) == 0                       # nothing settled
    m = c.node.utxos[esc(ch)].out.escrow
    assert m.cls == "R" and m.settle_h == s and m.dest == BOB_PQ


def test_85_pre_signed_rescue_reclaims_after_a_self_challenge():
    c, (a, ae), _ = fresh_world()
    tx, anc = rescue(c, ae)                                  # E1, before T
    c.mine_to(P.T)
    t, ch, s = self_challenge(c, ae, AE)
    c.mine([Tx([Input(esc(ch), None, ChallengeCommit(tx.committed("alice"), anc))],
               list(tx.outputs))])
    assert c.node.balance(ALICE_PQ) == 100 and c.node.balance(BOB_PQ) == 0


def test_85_pact_reclaims_after_a_self_challenge():
    c, (a, ae), _ = fresh_world()
    pact, anc = make_pact(c, AE)
    c.mine_to(P.T)
    t, ch, s = self_challenge(c, ae, AE)
    c.mine([Tx([Input(esc(ch), None, ChallengePact(pact, anc, "alice"))], [Out(100, ALICE_PQ)])])
    assert c.node.balance(ALICE_PQ) == 100 and c.node.balance(BOB_PQ) == 0


def test_85_lower_bound_reclaims_after_a_self_challenge():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_a, anc_a = commit_spend(c, ae, AE)                    # owner's bound is lowest
    t, ch, s = self_challenge(c, ae, AE)
    c.mine([e3_challenge(tx_a, anc_a, ch)])
    settle_coin(c, ae)
    assert c.node.balance(ALICE_PQ) == 100 and c.node.balance(BOB_PQ) == 0


def test_85_ladder_keeps_the_settlement_height_and_lowers_the_bound():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    commits = [commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ) for _ in range(3)]  # bounds rise
    c.mine_to(c.h + P.k + 1)
    t = theft(ae, 100, AE)
    c.mine([t])
    s0, prev, bounds = settle_h(c, esc(t)), t, []
    for tx_b, anc_b in reversed(commits):                    # highest bound first
        ch = e3_challenge(tx_b, anc_b, prev, signer="bob")
        c.mine([ch])
        m = c.node.utxos[esc(ch)].out.escrow
        assert m.settle_h == s0 and m.cls == "R"
        bounds.append(m.commit_h)
        prev = ch
    assert bounds == sorted(bounds, reverse=True) and len(set(bounds)) == 3
    with pytest.raises(Invalid, match="strictly older"):     # a higher bound cannot follow
        c.mine([e3_challenge(*commits[1], prev, signer="bob")])


def test_85_thief_with_the_lower_bound_still_wins_LIMITATION():
    """8.5 does not change who wins: the lower declared bound wins (accepted residue)."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)   # bob's bound lower
    tx_a, anc_a = commit_spend(c, ae, AE)
    c.mine_to(c.h + P.k + 1)
    t = theft(ae, 100, AE)
    c.mine([t])
    ch = e3_challenge(tx_b, anc_b, t, signer="bob")
    c.mine([ch])
    with pytest.raises(Invalid, match="strictly older"):
        c.mine([e3_challenge(tx_a, anc_a, ch)])
    settle_coin(c, ae)
    assert c.node.balance(BOB_PQ) == 100


@pytest.mark.parametrize("first", ["alice", "bob"])
def test_85_equal_bounds_first_to_confirm_stands(first):
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    bound = c.h + 1
    tx_a = Tx([Input(ae, "alice")], [Out(100, None, EscrowMeta(ae, 100, AE, "E3", ALICE_PQ, bound))])
    tx_b = Tx([Input(ae, "bob")], [Out(100, None, EscrowMeta(ae, 100, AE, "E3", BOB_PQ, bound))])
    la, lb = H("commit", tx_a.committed("alice").hash), H("commit", tx_b.committed("bob").hash)
    blk = c.mine(commitments=[la, lb])
    anc_a = AnchorProof(c.h, tuple(blk.commitments), la)
    anc_b = AnchorProof(c.h, tuple(blk.commitments), lb)
    c.mine_to(c.h + P.k + 1)
    t = theft(ae, 100, AE, thief="carol", dest=CAROL_PQ)
    c.w.give("carol", AE)
    c.mine([t])
    order = [(tx_a, anc_a, "alice"), (tx_b, anc_b, "bob")]
    if first == "bob":
        order.reverse()
    (t1, n1, s1), (t2, n2, s2) = order
    ch = e3_challenge(t1, n1, t, signer=s1)
    c.mine([ch])
    with pytest.raises(Invalid, match="strictly older"):
        c.mine([e3_challenge(t2, n2, ch, signer=s2)])
    settle_coin(c, ae)
    winner = ALICE_PQ if first == "alice" else BOB_PQ
    assert c.node.balance(winner) == 100


def test_85_challenge_at_the_settlement_height_fails_and_one_block_before_succeeds():
    c, (a, ae), _ = fresh_world()
    tx, anc = rescue(c, ae)
    c.mine_to(P.T)
    t, ch, s = self_challenge(c, ae, AE)
    rescue_ch = Tx([Input(esc(ch), None, ChallengeCommit(tx.committed("alice"), anc))], list(tx.outputs))
    c.mine_to(s)                                             # next block is s
    with pytest.raises(Invalid, match="after the window"):
        c.mine([rescue_ch])
    c2, (a2, ae2), _ = fresh_world()
    tx2, anc2 = rescue(c2, ae2)
    c2.mine_to(P.T)
    t2, ch2, s2 = self_challenge(c2, ae2, AE)
    c2.mine_to(s2 - 1)                                       # next block is s - 1
    c2.mine([Tx([Input(esc(ch2), None, ChallengeCommit(tx2.committed("alice"), anc2))], list(tx2.outputs))])
    assert c2.node.balance(ALICE_PQ) == 100


def test_85_re_escrow_settles_only_at_its_inherited_height():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    t, ch, s = self_challenge(c, ae, AE)
    st = Tx([Input(esc(ch))], [Out(100, BOB_PQ)])
    c.mine_to(s - 1)
    with pytest.raises(Invalid, match="before W"):
        c.mine([st])                                         # block s - 1
    c.mine()
    c.mine([st])                                             # block s
    assert c.node.balance(BOB_PQ) == 100


@pytest.mark.parametrize("bad", [dict(settle_h=+1), dict(dest="alice"), dict(prev_value=-1)])
def test_85_re_escrow_output_must_be_exactly_the_required_one(bad):
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    tx_b, anc_b = commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ)
    c.mine_to(c.h + P.k + 1)
    t = theft(ae, 100, AE)
    c.mine([t])
    [good] = reescrowed(tx_b, esc(t))
    m = good.escrow
    k, d = next(iter(bad.items()))
    if k == "settle_h":
        m2 = dataclasses.replace(m, settle_h=m.settle_h + d)
    elif k == "dest":
        m2 = dataclasses.replace(m, dest=ALICE_PQ)
    else:
        m2 = dataclasses.replace(m, prev_value=m.prev_value + d)
    with pytest.raises(Invalid):
        c.mine([Tx([Input(esc(t), None, ChallengeCommit(tx_b.committed("bob"), anc_b))],
                   [Out(good.value, None, m2)])])


def test_85_committed_escrow_worth_less_than_u_cannot_challenge():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    bound = c.h + 1
    tx_b = Tx([Input(ae, "bob")], [Out(90, None, EscrowMeta(ae, 100, AE, "E3", BOB_PQ, bound))])
    anc_b = c.anchor(H("commit", tx_b.committed("bob").hash))
    c.mine_to(c.h + P.k + 1)
    t = theft(ae, 100, AE)
    c.mine([t])
    with pytest.raises(Invalid, match="not worth U's amount"):
        c.mine([e3_challenge(tx_b, anc_b, t, signer="bob")])


def test_85_re_escrow_cannot_be_created_outside_an_e3_challenge():
    c, (a, ae), sp = fresh_world()
    c.mine_to(P.T)
    fake = EscrowMeta(ae, 100, AE, "R", BOB_PQ, c.h, c.h + 50)
    with pytest.raises(Invalid, match="ES3"):
        c.mine([Tx([Input(sp, "alice")], [Out(100, None, fake)])])


def test_85_reorg_removing_the_first_escrow_removes_its_re_escrows():
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    t, ch, s = self_challenge(c, ae, AE)
    c.reorg(2, [Block([]), Block([])])
    assert not any(cn.out.escrow for cn in c.node.utxos.values())


def test_85_invariants_over_random_ladders():
    """Property test: every escrow descended from one escrow keeps s, holds U's amount,
    and has a strictly falling bound."""
    import random
    for seed in range(20):
        rnd = random.Random(seed)
        c, (a, ae), _ = fresh_world()
        c.mine_to(P.T)
        commits = [commit_spend(c, ae, AE, signer="bob", dest=BOB_PQ, margin=rnd.randint(0, 2))
                   for _ in range(rnd.randint(1, 5))]
        c.mine_to(c.h + P.k + 3)
        t = theft(ae, 100, AE)
        c.mine([t])
        s0, prev, last_bound = settle_h(c, esc(t)), t, None
        for tx_b, anc_b in sorted(commits, key=lambda x: -x[0].outputs[0].escrow.commit_h):
            ch = e3_challenge(tx_b, anc_b, prev, signer="bob")
            b = tx_b.outputs[0].escrow.commit_h
            if last_bound is not None and b >= last_bound:
                with pytest.raises(Invalid):
                    c.mine([ch])
                continue
            c.mine([ch])
            m = c.node.utxos[esc(ch)].out.escrow
            assert m.settle_h == s0 and m.prev_value == 100 and m.commit_h == b
            assert m.commit_h >= P.T
            last_bound, prev = b, ch


@pytest.mark.parametrize("field,value", [("prev_value", 200), ("prev_script", "A"), ("cls", "E5")])
def test_85_committed_escrow_must_name_es_u_exactly(field, value):
    """CD's U fields must equal E's (revision 8.5, CHAL.E3_U_MISMATCH / CHAL.E3_DESCRIPTOR)."""
    c, (a, ae), _ = fresh_world()
    c.mine_to(P.T)
    bound = c.h + 1
    meta = EscrowMeta(ae, 100, AE, "E3", BOB_PQ, bound)
    meta = dataclasses.replace(meta, **{field: A if value == "A" else value})
    tx_b = Tx([Input(ae, "bob")], [Out(100, None, meta)])
    anc_b = c.anchor(H("commit", tx_b.committed("bob").hash))
    c.mine_to(c.h + P.k + 1)
    t = theft(ae, 100, AE)
    c.mine([t])
    m = c.node.utxos[esc(t)].out.escrow
    out = Out(100, None, EscrowMeta(m.outpoint, 100, AE, "R", BOB_PQ, bound, settle_h(c, esc(t))))
    with pytest.raises(Invalid, match="does not match E's U"):
        c.mine([Tx([Input(esc(t), None, ChallengeCommit(tx_b.committed("bob"), anc_b))], [out])])
