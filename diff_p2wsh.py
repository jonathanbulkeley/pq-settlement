"""P2WSH differential (DIFFERENTIAL.md, round 5). Writes random P2WSH scripts and witnesses built
from the prototype's P2WSH subset (pushes of every form and size around 520 bytes, truncated
pushes, OP_IF nesting, disabled and undefined opcodes, opcode-count, multisig-count, script-size
and stack-size edges), judges each with es8.run_p2wsh, and compares the verdicts with the Go
implementation's. Run through diff_p2wsh.sh.

  python3 diff_p2wsh.py gen SEED N CASES.json
  python3 diff_p2wsh.py judge CASES.json PY.json
  python3 diff_p2wsh.py compare CASES.json PY.json GO.json
"""
import collections, hashlib, json, random, sys


def gen(seed, N, path):
    random.seed(seed)
    DIS=[0x65,0x66,0x7e,0x7f,0x80,0x81,0x83,0x84,0x85,0x86,0x8d,0x8e,0x95,0x96,0x97,0x98,0x99]
    SUP=[0x00]+list(range(0x51,0x61))+[0x74,0x75,0x87,0x88,0xac,0xae]
    def push(n, form=None):
        d=bytes(random.getrandbits(8) for _ in range(n))
        form=form or (random.choice(['d','1','2','4']) if n<=0x4b else random.choice(['1','2','4']))
        if form=='d' and n<=0x4b: return bytes([n])+d
        if form=='1' and n<256: return b'\x4c'+bytes([n])+d
        if form=='2': return b'\x4d'+n.to_bytes(2,'little')+d
        return b'\x4e'+n.to_bytes(4,'little')+d
    def tok(depth=0):
        r=random.random()
        if r<0.25: return push(random.choice([0,1,2,20,32,33,75,76,255,256,519,520,521]))
        if r<0.55: return bytes([random.choice(SUP)])
        if r<0.62: return bytes([random.choice(DIS)])
        if r<0.66: return bytes([random.randint(0xba,0xff)])
        if r<0.70: return random.choice([b'\x4c',b'\x4d\x05',b'\x4e\x10\x00',b'\x05ab'])  # truncated pushes
        if r<0.85 and depth<3:
            body=b''.join(tok(depth+1) for _ in range(random.randint(0,4)))
            els=b'\x67'+b''.join(tok(depth+1) for _ in range(random.randint(0,3))) if random.random()<0.5 else b''
            end=b'\x68' if random.random()<0.93 else b''
            return bytes([random.choice([0x63,0x64])])+body+els+end
        if r<0.90: return random.choice([b'\x67',b'\x68'])
        return bytes([random.choice([0x00,0x51,0x75])])
    ITEMS=[b'',b'\x01',b'\x00',b'\x80',b'\x00\x00',b'\x81',bytes(32),bytes(520),bytes(521),b'\x14',b'\x15',b'\x01\x00\x00\x00\x00']
    cases=[]
    for _ in range(N):
        m=random.random()
        if m<0.04:   s=b'\x75'*random.choice([200,201,202])+b'\x51'                    # op count edges
        elif m<0.07: s=b'\x00\x63'+b'\xac'*random.choice([199,200,201])+b'\x68\x51'    # unexecuted ops count
        elif m<0.10: s=b'\x00'*random.choice([3,19,20])+bytes([random.choice([0x60,0x5f,0x54])])+b'\xae'*random.choice([1,2])  # multisig counts
        elif m<0.13: s=(b'\x51'*random.choice([998,999,1000,1001]))+b'\x75'*random.randint(0,3)
        elif m<0.15: s=push(520,'2')*random.choice([19,20])                             # script size near 10k
        else: s=b''.join(tok() for _ in range(random.randint(0,8)))
        w=[random.choice(ITEMS) for _ in range(random.choice([0,0,1,1,2,3,5]))]
        if random.random()<0.03: w=[b'\x01']*random.choice([999,1000,1001])
        cases.append({"s":s.hex(),"w":[x.hex() for x in w]})
    json.dump(cases, open(path, "w"))


def judge(cases_path, out_path):
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent))
    import es8
    out = []
    for c in json.load(open(cases_path)):
        s = bytes.fromhex(c["s"]); w = [bytes.fromhex(x) for x in c["w"]] + [s]
        spk = b"\x00\x20" + hashlib.sha256(s).digest()
        tx = es8.Tx(vin=[es8.TxIn(txid=b"\x11" * 32, vout=0, witness=w)], vout=[es8.TxOut(900, b"\x51")])
        try:
            es8.run_p2wsh(tx, 0, w, spk, 1000); out.append(["valid", ""])
        except es8.Invalid as e:
            out.append(["invalid", str(e)])
    json.dump(out, open(out_path, "w"))


def compare(cases_path, py_path, go_path):
    p, g = json.load(open(py_path)), json.load(open(go_path))
    n, bad = 0, collections.Counter()
    for a, b in zip(p, g):
        if a[1] == "p2wsh: opcode not in prototype":    # outside the subset both implement
            continue
        n += 1
        if a[0] != b[0]:
            bad[(a[0], a[1], b[0], b[1][:60])] += 1
    print(f"compared {n}, verdict disagreements {sum(bad.values())}")
    for k, v in bad.most_common(10):
        print(v, k)
    return 1 if bad or n == 0 else 0


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "gen":
        gen(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
    elif cmd == "judge":
        judge(sys.argv[2], sys.argv[3])
    else:
        sys.exit(compare(sys.argv[2], sys.argv[3], sys.argv[4]))
