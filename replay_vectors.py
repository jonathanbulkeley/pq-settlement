"""Replay es8_vectors.json scenarios from the JSON alone and check every outcome.

This uses es8.py's validation, but nothing else from the generator: coins, blocks, reorgs and
attempts come only from the file. It shows the vectors are self-contained; a second
implementation does the same with its own code (see VECTORS.md).
"""
import json
import sys

from es8 import Block, Coin, Invalid, Node, Params, parse_tx, reason_id


def blk(j):
    return Block([parse_tx(bytes.fromhex(t)) for t in j["txs"]],
                 [parse_tx(bytes.fromhex(t)) for t in j["commit_txs"]], j["canary"])


def replay(sc):
    p = sc["params"]
    params = Params(T=p["T"], W=p["W"], k=p["k"], d=p["d"],
                    hashstone_h=p.get("hashstone_h", 0), es8_h=p.get("es8_h", 0))   # 8.8, R1; absent means 0
    funding = {(bytes.fromhex(f["txid"])[::-1], f["vout"]): Coin(f["amount"], bytes.fromhex(f["spk"]), 0)
               for f in sc["funding"]}

    def fresh():
        n = Node(params)
        n.utxos = dict(funding)
        return n

    node, blocks, bad = fresh(), [], []
    for st in sc["steps"]:
        if "empty_blocks" in st:
            for _ in range(st["empty_blocks"]):
                b = Block()
                node.apply_block(b)
                blocks.append(b)
        elif "block" in st:
            b = blk(st["block"])
            node.apply_block(b)
            blocks.append(b)
        elif "reorg" in st:
            blocks = blocks[:len(blocks) - st["reorg"]["disconnect"]] + [blk(j) for j in st["reorg"]["connect"]]
            node = fresh()
            for b in blocks:
                node.apply_block(b)
        else:
            tx = parse_tx(bytes.fromhex(st["tx"]))
            try:
                fee, got, why = node.validate(tx, node.height + 1), "valid", None
            except Invalid as e:
                fee, got, why = None, "invalid", reason_id(e)
            ok = got == st["expect"] and (got == "invalid" or fee == st["fee"])
            if got == "invalid" and st.get("single_violation"):
                ok = ok and why == st["reason"]
            if not ok:
                bad.append((st["attempt"], got, why, st["expect"], st.get("reason")))
    return bad


if __name__ == "__main__":
    v = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "es8_vectors.json"))
    fails = 0
    for sc in v["scenarios"]:
        bad = replay(sc)
        fails += len(bad)
        for b in bad:
            print("MISMATCH", sc["name"], b)
    n = sum(1 for s in v["scenarios"] for st in s["steps"] if "attempt" in st)
    print(f"{len(v['scenarios'])} scenarios, {n} attempts, {fails} mismatches")
    sys.exit(1 if fails else 0)
