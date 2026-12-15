"""Mutation check for es8.py (revision 8.4): each consensus check removed must make a test fail."""
import pathlib, shutil, subprocess, sys, tempfile
SRC = pathlib.Path(__file__).with_name("es8.py").read_text()
M = {
    "bundle tag": ('if len(item) < 6 or item[:4] != EV_TAG:\n        raise Invalid("evidence: missing or wrong tag")\n    if item[4] != BUNDLE_VERSION:',
                   'if len(item) < 6:\n        raise Invalid("evidence: missing or wrong tag")\n    if item[4] != BUNDLE_VERSION:'),
    "bundle version": ('if item[4] != BUNDLE_VERSION:', 'if False:'),
    "bundle entries ordered": ('if idx <= last:', 'if False:'),
    "bundle read to end": ('        out[idx] = (kind, p)\n    r.end()', '        out[idx] = (kind, p)'),
    "entry payload read to end": ('        pr.end()\n', '\n'),
    "canonical compact size": ('if n < lo:', 'if False:'),
    "bundle on lowest-index carrier": ('if idx != e0_idx[0]:', 'if False:'),
    "change total capped": ('if sum(tx.vout[i].value for i in change) > sum(prevouts[j][0] for j in carriers):', 'if False:'),
    "change list increasing and in range": ('if i <= last or i >= len(tx.vout):', 'if False:'),
    "change output pays a carrier": ('if tx.vout[i].spk not in spks:', 'if False:'),
    "leaf binds prevouts": ('po = compact(len(prevouts)) + b"".join(u64(v) + varbytes(s) for v, s in prevouts)\n    return tagged', 'po = b""\n    return tagged'),
    "leaf binds change list": ('committed_form(tx, prevouts) + po + change_list(change))', 'committed_form(tx, prevouts) + po)'),
    "challenge checks change list": ('check_change(c, cprev, change, [j for j in range(len(c.vin)) if j != uj])', 'pass'),
    "direct rescue checks change list": ('                check_change(tx, prevouts, change, e0_idx)\n                self.check_anchor', '                self.check_anchor'),
    "direct E3 checks change list": ('                    check_change(tx, prevouts, change, e0_idx)\n                    self.check_anchor', '                    self.check_anchor'),
    "bundle covers EC inputs": ('if sorted(entries) != ec_idx:', 'if False:'),
    "bundle required after T": ('            if not bundles:\n', '            if False:\n'),
    "no bundle before T": ('        elif bundles:\n            raise', '        elif False:\n            raise'),
    "carrier signature": ('if not verify_schnorr(prevouts[idx][1][2:], i.witness[0],', 'if False and not verify_schnorr(prevouts[idx][1][2:], i.witness[0],'),
    "committed form strips only the bundle": ('            i.witness = i.witness[:1]', '            pass'),
    "outer position consumed": ('    if pos != 0:\n        raise Invalid("anchor: outer position out of range")', '    pass'),
    "anchor reaches header": ('if branch_root(ctx.txid, a.branch, a.position) != hdr[0]:', 'if False:'),
    "anchor carries root": ('if a.vout >= len(ctx.vout) or ctx.vout[a.vout].spk != op_return(root):', 'if a.vout >= len(ctx.vout):'),
    "inner path climbed": ('root = agg_climb(leaf, a.inner, a.inner_position)', 'root = leaf if not a.inner else agg_root([leaf])'),
    "E3 anchor within bound": ('if a.height > bound:', 'if False:'),
    "E3 younger than k": ('if a.height > h - p.k:', 'if False:'),
    "rescue before T": ('if a.height >= T:\n                    raise Invalid("rescue', 'if False:\n                    raise Invalid("rescue'),
    "challenge strictly older bound": ('if cd.commit_h >= d.commit_h:', 'if False:'),
    "challenge k older for E5": ('elif cd.commit_h > e - p.k:', 'elif False:'),
    "challenge anchor within its bound": ('if a.height > cd.commit_h:', 'if False:'),
    "U check": ('u = [j for j, i in enumerate(c.vin) if (i.txid, i.vout) == (d.txid, d.vout)]', 'u = [0]'),
    "committed EC input is only U": ('if any(not is_e0(s) for j, (_, s) in enumerate(cprev) if j != uj):', 'if False:'),
    "committed signature against U": ('verify_input(c, uj, c.vin[uj].witness, cprev)', 'pass'),
    "carrier change excluded": ('outs = [(o.value, o.spk) for k, o in enumerate(c.vout) if k not in change]', 'outs = [(o.value, o.spk) for o in c.vout]'),
    "escrow output matches": ('if oi >= len(tx.vout) or (tx.vout[oi].value, tx.vout[oi].spk) != (amt, s):', 'if oi >= len(tx.vout):'),
    "unnamed escrow output": ('            if is_escrow(tx.vout[oi].spk):\n                raise', '            if False:\n                raise'),
    "same escrow output twice": ('if out_index in escrow_need:', 'if False:'),
    "evidence-fixed outputs": ('if hit is None:', 'if False:'),
    "ES4 accounting": ('if free_out > free_in or sum(a for a, _ in required) > escrow_in:', 'if False:'),
    "settle only after W": ('if h < s:\n                        raise Invalid("settlement', 'if False:\n                        raise Invalid("settlement'),
    "challenge only before W": ('if h >= s:', 'if False:'),
    "descriptor hashes to E": ('if d.spk() != spk or d.amount != amount:', 'if d.amount != amount:'),
    "U signature verified": ('verify_input(tx, idx, i.witness, prevouts)       # untouched', 'pass  # untouched'),
    "p2wpkh signature": ('if not ok:\n        raise Invalid("p2wpkh: bad signature")', 'if False:\n        raise Invalid("p2wpkh: bad signature")'),
    "p2pkh signature": ('if not ok:\n        raise Invalid("p2pkh: bad signature")', 'if False:\n        raise Invalid("p2pkh: bad signature")'),
    "taproot signature": ('if not verify_schnorr(prevouts[idx][1][2:], sig, msg):', 'if False:'),
    "p2wsh script hash": ('if sha256(script) != spk[2:]:', 'if False:'),
    "legacy sighash SINGLE": ('        b += compact(idx + 1)\n', '        b += compact(idx)\n'),
    "trigger from canary": ('            if self.headers[h][1]:', '            if False:'),
    "unnamed escrow output, every transaction": ('            if is_escrow(tx.vout[oi].spk):', '            if is_escrow(tx.vout[oi].spk) and after_T and ec_idx and not any(is_escrow(s) for _, s in prevouts):'),
    "trigger above 32 bits is none": ('return t if t <= 0xFFFFFFFF else None', 'return t'),
    # revision 8.5: E3 challenges re-escrow with the inherited settlement height
    "8.5 settlement height inherited": ('s = d.settle_h if d.cls == CLASS_R else e + p.W', 's = e + p.W'),
    "8.5 re-escrow challenged as E3": ('if d.cls in (CLASS_E3, CLASS_R):', 'if d.cls == CLASS_E3:'),
    "8.5 E3 challenge re-escrows": ('outs[esc[0]] = (d.amount, rd.spk())', 'outs[esc[0]] = (d.amount, cd.dest_spk)'),
    "8.5 committed escrow worth U": ('if outs[esc[0]][0] != d.amount:', 'if False:'),
    "8.5 committed escrow names E's U": ('if (cd.txid, cd.vout, cd.amount, cd.prev_spk) != (d.txid, d.vout, d.amount, d.prev_spk):', 'if False:'),
    "8.5 settlement height range": ('if s > 0xFFFFFFFF:', 'if False:'),
    "8.5 re-escrow declares a bound": ('if d.cls == CLASS_R and d.commit_h == 0:', 'if False:'),
    "8.5 committed carriers carry only a signature": ('if any(len(c.vin[j].witness) != 1 for j in range(len(c.vin)) if j != uj):', 'if False:'),
    # bare P2PK spending U (added after 8.5, in reply to the PWLR review)
    "P2PK is an elliptic-curve input": ('return is_p2wpkh(spk) or is_p2pkh(spk) or is_p2pk(spk) or', 'return is_p2wpkh(spk) or is_p2pkh(spk) or'),
    "P2PK signature checked": ('        ok = PublicKey(spk[1:-1]).verify(sig[:-1], legacy_sighash(tx, idx, spk, 1), hasher=None)', '        ok = True'),
    "P2PK sighash type checked": ('    if sig[-1:] != b"\\x01":\n        raise Invalid("p2pk: wrong sighash type")', '    pass'),
    "8.5.2: committed carriers' signatures verified": ('            if j != uj and not verify_schnorr(cprev[j][1][2:]', '            if False and not verify_schnorr(cprev[j][1][2:]'),
    "8.5.2: U signed ALL in direct whole-tx evidence": ('                require_u_all(tx, idx, spk)                   # 8.5.2', '                pass'),
    "8.5.2: U signed ALL in a challenge": ('        require_u_all(c, uj, d.prev_spk)                      # 8.5.2', '        pass'),
    "8.5.1: escrow entry D_s not escrow form": ('                if is_escrow(dest):', '                if False:'),
    "8.5.1: E3 challenge CD's D_s not escrow form": ('            if is_escrow(cd.dest_spk):', '            if False:'),
    "P2PK signature checked": ('        ok = PublicKey(spk[1:-1]).verify(der_low_s(sig[:-1]), legacy_sighash(tx, idx, spk, sig[-1]), hasher=None)', '        ok = True'),
    "P2PK sighash type checked": ('    if sig[-1:] not in LEGACY_HT:\n        raise Invalid("p2pk: wrong sighash type")', '    pass'),
    "8.5 settlement height in the hash": ('+ (u32(self.settle_h) if self.cls == CLASS_R else b""))', '+ b"")'),
    # DRAFT: per-pair E1 (branch A, for review)
    "pair: direct rescue anchored before T": ('if a.height >= T:  # pair', 'if False:'),
    "pair: leaf binds the signature": ('+ varbytes(prev_spk) + varbytes(script_sig) + wit + u64', '+ varbytes(prev_spk) + wit + u64'),
    "pair: direct rescue checks the anchor": ('self.check_anchor(a, pair_leaf(tx, idx, prevouts[idx]))', 'pass'),
    "pair: direct rescue legacy only": ('if not is_legacy(spk):', 'if False:'),
    "pair: challenge legacy only": ('if not is_legacy(d.prev_spk):', 'if False:'),
    "pair: challenge verifies U's signature": ('            ok = PublicKey(pub).verify(sig[:-1], msg, hasher=None)', '            ok = True'),
    "pair: challenge position bounded": ('if idx > MAX_PAIR_INDEX:', 'if False:'),
    "pair: challenge has no witness": ('        if wit:\n            raise Invalid("pair challenge', '        if False:\n            raise Invalid("pair challenge'),
    "pair: evidence signature is 0x83": ('if sig[-1:] != b"\\x83":', 'if False:'),
    "pair: evidence P2PKH key matches": ('if is_p2pkh(prev_spk) and hash160(pub) != prev_spk[3:23]:', 'if False:'),
    "v2.2: P2PK reads an empty signature safely": ('    if sig[-1:] not in LEGACY_HT:\n        raise Invalid("p2pk', '    if bytes([sig[-1]]) not in LEGACY_HT:\n        raise Invalid("p2pk'),
    "v2.2: P2PKH reads an empty signature safely": ('or sig[-1:] not in LEGACY_HT:', 'or bytes([sig[-1]]) not in LEGACY_HT:'),
    "v2.2: challenge reads an empty signature safely": ('if sig[-1:] != b"\\x83":', 'if bytes([sig[-1]]) != b"\\x83":'),
    "v2.2.1: pair evidence scriptSig is direct pushes": ('        if n > 0x4b:', '        if False:'),
    "pair: direct hash covers the position": ('+ compact(idx + 1) + (u64(0xffffffffffffffff) + compact(0)) * idx', '+ compact(1)'),
    "pair: challenge checks the anchor": ('self.check_anchor(a, pair_leaf_fields(idx, d.txid, d.vout, seq, d.amount, d.prev_spk, ss, wit, ov, ospk))', 'pass'),
    "pair: challenge anchored before T": ('if T is None or a.height >= T:\n            raise Invalid("pair challenge', 'if False:\n            raise Invalid("pair challenge'),
    "pair: challenge output not escrow form": ('if is_escrow(ospk):', 'if False:'),
    "pair: challenge output within the escrow": ('if ov > d.amount:', 'if False:'),
    "pair: challenge within the window": ('if s <= h:  # pair', 'if False:'),
    "v2.5: pair evidence has a low S": ('    if rs is not None and rs[1] > SECP_N // 2:', '    if False:'),
    "v2.5: a legacy verifier normalises S": ('        ok = PublicKey(spk[1:-1]).verify(der_low_s(sig[:-1])', '        ok = PublicKey(spk[1:-1]).verify((sig[:-1])'),
    "v2.5: P2PKH normalises S": ('        ok = PublicKey(pub).verify(der_low_s(sig[:-1]), legacy_sighash', '        ok = PublicKey(pub).verify((sig[:-1]), legacy_sighash'),
    "v2.5.1: P2WPKH normalises S": ('        ok = PublicKey(pub).verify(der_low_s(sig[:-1]), digest, hasher=None)   # v2.5.1', '        ok = PublicKey(pub).verify((sig[:-1]), digest, hasher=None)'),
    "v2.5.1: P2WSH CHECKSIG normalises S": ('            return PublicKey(pub).verify(der_low_s(sig[:-1]), digest, hasher=None)   # v2.5.1', '            return PublicKey(pub).verify((sig[:-1]), digest, hasher=None)'),
    "v2.5: the block's blank-output budget": ('                if blanks > self.p.pair_blank_budget:   # §19 v2.5', '                if False:'),
    "v2.4: a direct pair's output is not escrow form": ('if is_escrow(dspk):', 'if False:'),
    "v2.4: a direct pair's output within U's amount": ('if dv > amount:', 'if False:'),
    "v2.4: a direct pair's surplus is fee": ('pair_out.append(idx)', 'free_in += amount'),
    "v2.3: a direct pair has the evidence form": ('                pair_scriptsig(i.script_sig, spk)', '                pass'),
    "v2.3: a legacy scriptSig may use OP_PUSHDATA": ('    if op in (0x4c, 0x4d, 0x4e):', '    if False:'),
    # DRAFT, HELD: bounded release (Faycal's rule), branch draft/remainder-rule
    "release: protected coin refuses E5 and E3": ('if q is not None and kind in (EV_NONE, EV_COMMIT):', 'if False:'),
    "release: protected coin refuses E3 too": ('if q is not None and kind in (EV_NONE, EV_COMMIT):', 'if q is not None and kind in (EV_NONE,):'),
    "release: N validated": ('if self.N is not None and (type(self.N) is not int or self.N < 1):', 'if False:'),
    "release: N rejects a Boolean": ('(type(self.N) is not int or self.N < 1)', '(not isinstance(self.N, int) or self.N < 1)'),
    "release: P rejects a Boolean": ('if type(self.P) is not int or self.P < 1:', 'if not isinstance(self.P, int) or self.P < 1:'),
    "release: P validated": ('if type(self.P) is not int or self.P < 1:', 'if False:'),
    "release: only from a protected coin": ('if q is None:\n                    raise Invalid("bounded release: input', 'if False:\n                    raise Invalid("bounded release: input'),
    "release: waits a period": ('if born >= (h - T) // p.P:', 'if False:'),
    "release: positive": ('if loss <= 0:', 'if False:'),
    "release: within the cap": ('if loss > q:', 'if False:'),
    "release: successor has the same script": ('tx.vout[idx].spk == spk else 0', 'True else 0'),
    "release: successor keeps the old cap": ('Coin(o.value, o.spk, h, caps.get(j))', 'Coin(o.value, o.spk, h)'),
    "release: originals are pre-trigger EC coins": ('if coin.height < T and is_ec(coin.spk):', 'if is_ec(coin.spk):'),
    "release: successor is not an escrow output": ('            if oi in escrow_need:\n                raise Invalid("bounded release: successor', '            if False:\n                raise Invalid("bounded release: successor'),
}
here = pathlib.Path(__file__).parent
alive = []
for name, (old, new) in M.items():
    assert SRC.count(old) == 1, name
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(here / "test_es8.py", d)
        shutil.copy(here / "test_draft_pair_e1.py", d)
        shutil.copy(here / "test_draft_release.py", d)
        shutil.copy(here / "es8_vectors_pair_draft.json", d)
        shutil.copy(here / "secp.py", d)
        shutil.copy(here / "replay_vectors.py", d)
        shutil.copy(here / "es8_vectors.json", d)
        shutil.copytree(here / "vectors", pathlib.Path(d) / "vectors")
        pathlib.Path(d, "es8.py").write_text(SRC.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", d],
                           capture_output=True, text=True)
        k = r.returncode != 0
        print(f"{'killed' if k else 'SURVIVED':8} {name}")
        alive += [] if k else [name]
print(f"{len(M) - len(alive)}/{len(M)} killed")
sys.exit(1 if alive else 0)
