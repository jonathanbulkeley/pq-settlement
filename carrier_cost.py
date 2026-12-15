"""Carrier cost after the trigger (docs/STRAWMAN.md, open question 12).

Builds each case with the prototype, has the model node (not Bitcoin Core) validate it,
breaks its weight down, then replaces the 64-byte stand-in carrier signature with a SHRINCS
signature plus an assumed P2MR-like leaf script and control block. SHRINCS sizes are from the
SHRINCS BIP draft at commit 9a04e76; the leaf's scheme flag byte is from the CHECKSIGMUX draft
(leaf version 0xc2) at commit ae38afd. The carrier output type is not final.

    python3 carrier_cost.py
"""
import sys, math, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_es8 as T
from es8 import (Tx, TxIn, TxOut, CLASS_E5, EV_NONE, EV_SETTLE, EV_RESCUE, bundle, e5_payload,
                 escrow_ev, varbytes, Descriptor, sign_e0, e0_standin, e1_payload, compact)

SIGS = {"stateful 548": 548, "stateful 4,619": 4619, "stateless 5,777": 5777}
SCRIPT, CTRL = 51, 33          # leaf script: push, CHECKSIGMUX scheme flag, 48-byte key, OP_CHECKSIG; control block (depth 0)

def cs(n): return len(compact(n))

def decompose(tx, carriers):
    base = len(tx.ser(witness=False)); full = len(tx.ser(witness=True)); wit = full - base
    ins = [36 + cs(len(i.script_sig)) + len(i.script_sig) + 4 for i in tx.vin]
    outs = [8 + cs(len(o.spk)) + len(o.spk) for o in tx.vout]
    wits = [cs(len(i.witness)) + sum(cs(len(x)) + len(x) for x in i.witness) for i in tx.vin]
    ovh_base = base - sum(ins) - sum(outs)
    ovh_wit = wit - sum(wits)
    car_w = sum(wits[j] for j in carriers)
    car_sig = sum(1 + 64 for j in carriers)
    return dict(base=base, wit=wit, weight=4 * base + wit, ovh_base=ovh_base, ovh_wit=ovh_wit,
                ins=ins, outs=outs, wits=wits, car_wit=car_w, car_sig_wit=car_sig)

def pq_weight(d, ncar, s):
    delta = (cs(s) + s) + (1 + SCRIPT) + (1 + CTRL) - (1 + 64)
    return d["weight"] + ncar * delta

def coins(n): return [((i + 1).to_bytes(2, "big") + b"\x07" * 30, 0) for i in range(n)]

def e5_batch(n):
    us = coins(n)
    ch = T.chain(coins=tuple((u, T.AMT, T.SPK) for u in us))
    ch.mine_to(T.P.T)                                   # after the trigger
    c = T.CARS.next(T.CAR_B)
    ds = [Descriptor(u[0], u[1], T.AMT, T.SPK, CLASS_E5, T.DEST_B, 0) for u in us]
    tx = Tx([TxIn(*u) for u in us] + [TxIn(*c)],
            [TxOut(T.AMT, d.spk()) for d in ds] + [TxOut(T.CAR_AMT - 2000, e0_standin(T.CAR_B))])
    T.sign_all(tx, [(T.AMT, T.SPK)] * n + [(T.CAR_AMT, e0_standin(T.CAR_B))],
               {i: T.ALICE for i in range(n)}, T.CAR_B)
    tx.vin[n].witness = tx.vin[n].witness[:1] + [bundle([(i, EV_NONE, e5_payload(i, T.DEST_B)) for i in range(n)])]
    fee_e = ch.node.validate(tx, ch.h + 1); ch.mine([tx])
    ch.mine_to(ch.node.utxos[(tx.txid, 0)].height + T.P.W - 1)
    c2 = T.CARS.next(T.CAR_B)
    st = Tx([TxIn(tx.txid, i, witness=[escrow_ev(EV_SETTLE, varbytes(ds[i].ser()))]) for i in range(n)] + [TxIn(*c2)],
            [TxOut(T.AMT, T.DEST_B) for _ in range(n)] + [TxOut(T.CAR_AMT - 2000, e0_standin(T.CAR_B))])
    prev = [(T.AMT, d.spk()) for d in ds] + [(T.CAR_AMT, e0_standin(T.CAR_B))]
    sign_e0(st, n, T.CAR_B, prev)
    fee_s = ch.node.validate(st, ch.h + 1); ch.mine([st])
    assert sum(1 for x in ch.node.utxos.values() if x.spk == T.DEST_B) == n
    return tx, st, n, fee_e, fee_s

def e1_one():
    ch = T.chain(); ch.mine_to(10)
    tx, a = T.rescue(ch)
    ch.mine_to(T.P.T - 1)
    tx = T.with_bundle(tx, [(0, EV_RESCUE, e1_payload(a, T.dchange(tx)))])
    fee = ch.node.validate(tx, ch.h + 1); ch.mine([tx])
    return tx, fee

def p2wpkh_today(n_out):
    tx = Tx([TxIn(*T.U)], [TxOut(1000, T.DEST_B) for _ in range(n_out)])
    T.sign_all(tx, [(T.AMT, T.SPK)], {0: T.ALICE}, T.CAR_A)
    return tx

if __name__ == "__main__":
    vb = lambda w: math.ceil(w / 4)
    for k in (1, 2):
        d = decompose(p2wpkh_today(k), [])
        print(f"TODAY p2wpkh 1-in {k}-out: weight {d['weight']} = {vb(d['weight'])} vB; base {d['base']}, wit {d['wit']}")
    tx, fee = e1_one(); d = decompose(tx, [1])
    print(f"\nE1 rescue (validated, fee {fee}): base {d['base']} (ovh {d['ovh_base']}, ins {d['ins']}, outs {d['outs']}), "
          f"wit {d['wit']} (ovh {d['ovh_wit']}, per-input {d['wits']}), weight {d['weight']} = {vb(d['weight'])} vB")
    for nm, s in SIGS.items():
        print(f"   with {nm}: {vb(pq_weight(d, 1, s))} vB")
    for n in (1, 10, 100):
        etx, stx, n, fe, fs = e5_batch(n)
        de, dsx = decompose(etx, [n]), decompose(stx, [n])
        print(f"\nE5 N={n} (validated; fees {fe}, {fs})")
        for lab, d in (("escrow", de), ("settle", dsx)):
            print(f"  {lab}: base {d['base']} (ovh {d['ovh_base']}, in0 {d['ins'][0]}, out0 {d['outs'][0]}, car-out {d['outs'][-1]}), "
                  f"wit {d['wit']} (ovh {d['ovh_wit']}, in0 {d['wits'][0]}, carrier {d['wits'][-1]}), weight {d['weight']} = {vb(d['weight'])} vB")
        for nm, s in SIGS.items():
            tot = vb(pq_weight(de, 1, s)) + vb(pq_weight(dsx, 1, s))
            print(f"   with {nm}: escrow {vb(pq_weight(de,1,s))} + settle {vb(pq_weight(dsx,1,s))} = {tot} vB; per coin {tot/n:.1f}")
