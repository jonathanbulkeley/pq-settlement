"""Static vectors for the revision 8.8 draft's carrier (docs/ES8_8.8_DRAFT.md): R5 byte for byte for
SIGHASH_DEFAULT and SIGHASH_ALL, and the largest carrier witness. Writes vectors/es8_88_carrier.json;
test_es88.py checks that the file matches what this script produces.

Usage: python3 carrier_vectors.py"""
import json
import pathlib

import es8
import test_es8 as T
import test_es88 as T88
from es8 import SHRINCS363, SHRINCS_CTX, TAPLEAF_C2, CLASS_E5, EV_NONE, e5_payload, tapleaf_hash, varbytes

OUT = pathlib.Path(__file__).with_name("vectors") / "es8_88_carrier.json"


def r5_record(ht):
    tx, d = T.escrowing(T.U, CLASS_E5, T.DEST_B)
    coins = [(T.AMT, T.SPK), (T.CAR_AMT, T.e0_standin(T.CAR_B))]
    tx.vin[1].witness[0] = es8.carrier_sig(tx, 1, T.CAR_B, coins, ht)
    spend = T.with_bundle(tx, [(0, EV_NONE, e5_payload(0, T.DEST_B))])
    sig, _, script, control = spend.vin[1].witness
    msg, _ = T88.bip341_c2_msg(spend, 1, coins, ht, script)
    cf = es8.parse_tx(es8.committed_form(spend, coins))
    msg_cf, _ = T88.bip341_c2_msg(cf, 1, coins, ht, cf.vin[1].witness[1])
    body = sig if ht == 0 else sig[:-1]
    return {
        "name": "R5 carrier message, hash type 0x%02x" % ht,
        "spend_tx": spend.ser().hex(),
        "committed_form": cf.ser().hex(),
        "input_index": 1,
        "prevouts": [{"amount": a, "scriptPubKey": s.hex()} for a, s in coins],
        "script": script.hex(),
        "key": script[2:50].hex(),
        "control_block": control.hex(),
        "tapleaf_hash": tapleaf_hash(script, TAPLEAF_C2).hex(),
        "hash_type": ht,
        "signature_length": len(sig),
        "signature": sig.hex(),
        "msg": msg.hex(),
        "msg_equals_committed_form_msg": msg == msg_cf,
        "result": bool(SHRINCS363.shrincs_verify(msg, body, SHRINCS_CTX, script[2:50])),
    }


def largest_record():
    t, coins = T88.largest_carrier()
    w = t.vin[1].witness
    size = len(es8.compact(len(w))) + sum(len(varbytes(x)) for x in w)
    ch = T.chain(); ch.mine_to(T.P.T - 1)
    fee = ch.node.validate(t, ch.h + 1)
    return {
        "name": "largest carrier witness: 6,000-byte bundle, stateless SIGHASH_ALL signature",
        "tx": t.ser().hex(),
        "prevouts": [{"amount": a, "scriptPubKey": s.hex()} for a, s in coins],
        "carrier_index": 1,
        "element_sizes": [len(x) for x in w],
        "serialized_witness_size": size,
        "sigops_budget_available": 50 + size,
        "sigops_budget_consumed": 1000,
        "script_result": "success",
        "valid": True,
        "fee": fee,
        "relay_policy": "not checked: the prototype has no relay policy",
    }


def build():
    return {"draft": "docs/ES8_8.8_DRAFT.md (8.8.3)", "hashstone": "bitcoin-hashstone/bips 8d59a4c3",
            "shrincs": "BIP363 at 19e39029f7", "vectors": [r5_record(0x00), r5_record(0x01), largest_record()]}


if __name__ == "__main__":
    OUT.write_text(json.dumps(build(), indent=1) + "\n")
    print(f"wrote {OUT}")
