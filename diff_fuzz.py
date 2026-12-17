"""Differential test corpus for second implementations (in-house: it uses es8.py, so it stays out
of the implementer kit). Mutates every attempt in es8_vectors.json (evidence bit and byte flips,
truncation and extension, output value changes, dropped, duplicated or swapped outputs, witness
items removed or added), has es8.py judge each mutant, and writes a vectors file in the same
format. A mutant may break several rules, so none is marked single_violation (until round 3 all
were, which made reason differences show as failures): an implementation replaying the file then
compares only the verdict and, when valid, the fee. Verdict or fee differences are findings;
reason differences are not (check order is not normative).

Usage: python3 diff_fuzz.py SEED PER_ATTEMPT OUT.json [SOURCE.json]
SOURCE defaults to es8_vectors.json beside this script; for the pair vectors pass
es8_vectors_pair_draft.json (or a historical copy of it).
"""
import json, random, sys, copy
sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent))
from es8 import Block, Coin, Invalid, Node, Params, parse_tx, reason_id, TxOut
from replay_vectors import blk

R = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1)
N = int(sys.argv[2]) if len(sys.argv) > 2 else 30
v = json.load(open(sys.argv[4] if len(sys.argv) > 4 else
                   str(__import__("pathlib").Path(__file__).with_name("es8_vectors.json"))))

def mutants(raw):
    out = []
    for _ in range(N):
        tx = parse_tx(raw)
        m = R.randrange(7)
        wits = [(i, j) for i, inp in enumerate(tx.vin) for j, w in enumerate(inp.witness) if len(w) > 70]
        if m <= 2 and wits:                       # byte flip in a long witness item (evidence)
            i, j = R.choice(wits); w = bytearray(tx.vin[i].witness[j])
            p = R.randrange(len(w)); w[p] ^= 1 << R.randrange(8) if m < 2 else R.randrange(1, 256)
            tx.vin[i].witness[j] = bytes(w); tag = f"flip i{i} w{j} @{p}"
        elif m == 3 and wits:                     # truncate or extend evidence
            i, j = R.choice(wits); w = tx.vin[i].witness[j]
            w = w[:-R.randrange(1, 40)] if R.random() < .5 else w + bytes([R.randrange(256)])
            tx.vin[i].witness[j] = w; tag = f"len i{i} w{j}"
        elif m == 4 and tx.vout:                  # change an output value
            k = R.randrange(len(tx.vout)); d = R.choice([-1000, -1, 1, 1000])
            tx.vout[k].value = max(0, tx.vout[k].value + d); tag = f"value o{k} {d:+}"
        elif m == 5 and len(tx.vout) > 1:         # drop / duplicate / swap outputs
            k = R.randrange(len(tx.vout)); c = R.randrange(3)
            if c == 0: del tx.vout[k]
            elif c == 1: tx.vout.insert(k, TxOut(tx.vout[k].value, tx.vout[k].spk))
            else:
                a = R.randrange(len(tx.vout)); tx.vout[a], tx.vout[k] = tx.vout[k], tx.vout[a]
            tag = f"outs o{k} c{c}"
        else:                                     # drop or add a witness item
            i = R.randrange(len(tx.vin)); w = tx.vin[i].witness
            if w and R.random() < .5: w.pop(); tag = f"witpop i{i}"
            else: w.append(bytes([0x45,0x53,0x45,0x56,2,0])); tag = f"witadd i{i}"
        out.append((tag, tx.ser().hex()))
    return out

stats = {"valid": 0, "invalid": 0}
for sc in v["scenarios"]:
    p = sc["params"]; params = Params(T=p["T"], W=p["W"], k=p["k"], d=p["d"])
    funding = {(bytes.fromhex(f["txid"])[::-1], f["vout"]): Coin(f["amount"], bytes.fromhex(f["spk"]), 0) for f in sc["funding"]}
    def fresh():
        n = Node(params); n.utxos = dict(funding); return n
    node, blocks, steps = fresh(), [], []
    for st in sc["steps"]:
        if "empty_blocks" in st:
            for _ in range(st["empty_blocks"]):
                b = Block(); node.apply_block(b); blocks.append(b)
            steps.append(st)
        elif "block" in st:
            b = blk(st["block"]); node.apply_block(b); blocks.append(b); steps.append(st)
        elif "reorg" in st:
            blocks = blocks[:len(blocks) - st["reorg"]["disconnect"]] + [blk(j) for j in st["reorg"]["connect"]]
            node = fresh()
            for b in blocks: node.apply_block(b)
            steps.append(st)
        else:
            steps.append(st)
            for tag, hx in mutants(bytes.fromhex(st["tx"])):
                tx = parse_tx(bytes.fromhex(hx))
                try:
                    fee, got, why = node.validate(tx, node.height + 1), "valid", None
                except Invalid as e:
                    fee, got, why = None, "invalid", reason_id(e)
                except Exception as e:
                    fee, got, why = None, "invalid", "PYEXC:" + type(e).__name__
                stats[got] += 1
                n = dict(attempt=st["attempt"] + " | MUT " + tag, height=st["height"], tx=hx,
                         txid=tx.txid[::-1].hex(), expect=got, single_violation=False, reason=why)
                if got == "valid": n["fee"] = fee
                steps.append(n)
    sc["steps"] = steps
json.dump(v, open(sys.argv[3] if len(sys.argv) > 3 else "es8_vectors_mutated.json", "w"))
print(stats)
