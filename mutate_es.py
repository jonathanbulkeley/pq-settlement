"""Mutation check for model_es.py: each rule removed must make at least one test fail."""
import pathlib, subprocess, sys, shutil, tempfile
SRC = pathlib.Path(__file__).with_name("model_es.py").read_text()
MUTANTS = {
    "ES4 no fee from escrow": ('if sum(o.value for o in rest) > regular_in:', 'if False:'),
    "E3 evidence classified after T": ('if T is None or ca >= T:               # E3 evidence', 'if False:'),
    "E3 challenge k-older": ('elif bound > e - p.k:', 'elif False:'),
    "E3 spend k-old": ('if ca > h - p.k:', 'if False:'),
    "commit signer at commit time": ('if not w.can_sign(inp.signer, key, ca):', 'if False:'),
    "challenge signer at commit time": ('if not w.can_sign(c.signer, m.prev_script, ca):', 'if False:'),
    "PACT before T": ('if T is None or anchor.height >= T:', 'if False:'),
    "PACT control proof": ('if not w.can_sign(pact.signer, key, anchor.height):', 'if False:'),
    "recovery key authorizes": ('if not w.is_owner(auth, pact.rk):', 'if False:'),
    "older E3 strictly older": ('if bound >= m.commit_h:', 'if bound > m.commit_h:'),
    "older E3 at all": ('if bound >= m.commit_h:', 'if False:'),
    "E3 challenge k-older uses bound": ('elif bound > e - p.k:', 'elif ca > e - p.k:'),
    "challenge anchor within declared bound": ('if ca > bound:', 'if False:'),
    "spend anchor within declared bound": ('if m.cls == "E3" and (m.commit_h is None or m.commit_h < anchor_h):', 'if False:'),
    "E5 declares no bound": ('if m.cls == "E5" and m.commit_h is not None:', 'if False:'),
    "E3 evidence declares a bound": ('if len(bounds) != 1 or None in bounds:', 'if False:'),
    "committed digest covers signatures": ('return H("tx", self.inputs, self.outputs, self.signer, self.sigs)', 'return H("tx", self.inputs, self.outputs, self.signer)'),
    "policy: RBF needs higher fee": ('if conflicts and fee <= max(', 'if False and fee <= max('),
    "policy: minimum fee": ('if fee < self.min_fee:', 'if False:'),
    "policy: revalidate after blocks": ('            except Invalid:\n                del self.txs[txid]', '            except Invalid:\n                pass'),
    "trigger from canary": ('            if self._h[h][1]:\n                return h + p.d', '            if False:\n                return h + p.d'),
    "ES3 count": ('if len(escrow_outs) != len(escrowed):', 'if False:'),
    "ES3 match": ('or o.script is not None):', 'or False) and False:'),
    "evidence-fixed outputs": ('if r not in rest:', 'if False:'),
    "challenge before W only": ('if inp.evidence is not None:', 'if False:'),
    "anchor verifies": ('if a.leaf != leaf or leaf not in a.leaves or v.header(a.height) != H("root", a.leaves):', 'if False:'),
    "O4 single-input committed": ('if c.inputs != (m.outpoint,):', 'if False:'),
}
here = pathlib.Path(__file__).parent
survivors = []
for name, (old, new) in MUTANTS.items():
    assert SRC.count(old) == 1, name
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(here / "test_model_es.py", d)
        pathlib.Path(d, "model_es.py").write_text(SRC.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", d],
                           capture_output=True, text=True)
        killed = r.returncode != 0
        print(f"{'killed' if killed else 'SURVIVED':8} {name}")
        if not killed:
            survivors.append(name)
print(f"{len(MUTANTS) - len(survivors)}/{len(MUTANTS)} killed")
