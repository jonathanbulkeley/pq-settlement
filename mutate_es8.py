"""Mutation check for es8.py (revision 8.4, extended for the SHRINCS predicate): each consensus check removed must make a test fail."""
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
    # revision 8.6: a canary-derived trigger lies above the canary header (d >= 1)
    "8.6 canary trigger needs d >= 1": ('if self.T is None and self.d < 1:', 'if False:'),
    "8.6 canary trigger offset applied": ('t = h + self.p.d                # plain', 't = h                # plain'),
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
    "8.5 settlement height in the hash": ('+ (u32(self.settle_h) if self.cls == CLASS_R else b""))', '+ b"")'),
    # Taproot script path and the authorizing SHRINCS predicate (docs/MINIMAL_CORE.md draft 3.15)
    "predicate: qualifying spends are E0": ('                 and verify_input(tx, j, tx.vin[j].witness, prevouts)}', '                 and False}'),
    "predicate: key pushed directly by 0x30": ('direct = prev[0] == 0x30 and prev[1] is not None and len(prev[1]) == 48', 'direct = True'),
    "predicate: only the two qualifying forms": ('form = op == OP_CHECKSHRINCSVERIFY or (op == OP_CHECKSHRINCS and n == len(ins) - 1)', 'form = True'),
    "predicate: OP_CHECKSHRINCS only when last": ('(op == OP_CHECKSHRINCS and n == len(ins) - 1)', '(op == OP_CHECKSHRINCS)'),
    "predicate: SIGHASH_DEFAULT or ALL only": ('if verified and direct and form and ht in (0x00, 0x01):', 'if verified and direct and form:'),
    # "a verification ran" is not listed: with a direct 48-byte push and a qualifying form, an
    # unverified check always fails the leaf (VERIFY fails, or the terminal result is false), so
    # removing that condition is an equivalent mutant that no test can kill.
    "EV.U_SCRIPT_PATH in direct evidence": ('                require_key_path_u(tx, idx, spk)\n', '                pass\n'),
    "EV.U_SCRIPT_PATH in a challenge": ('        require_key_path_u(c, uj, d.prev_spk)\n', '        pass\n'),
    "control block commits to the leaf": ('return q is not None and q[0] == output_key and q[1] == control[0] & 1', 'return q is not None'),
    "control block parity": ('return q is not None and q[0] == output_key and q[1] == control[0] & 1', 'return q is not None and q[0] == output_key'),
    "carrier signature is 64 bytes": ('if len(i.witness) not in (1, 2) or len(i.witness[0]) != 64:', 'if len(i.witness) not in (1, 2):'),
    "tapscript stack limit on pushes": ('                st.append(data)\n                if len(st) + len(alt) > 1000:', '                st.append(data)\n                if False:'),
    "tapscript sigops budget": ('                    budget -= 50\n', '                    budget -= 0\n'),
    "SHRINCS stateful charge 75": ('budget -= 750 if sig[0] == 255 else 75', 'budget -= 750 if sig[0] == 255 else 0'),
    "SHRINCS stateless charge 750": ('budget -= 750 if sig[0] == 255 else 75', 'budget -= 75 if sig[0] == 255 else 75'),
    "SHRINCS signature length from the indicator": ('body, ht = _sig_and_type(sig, shrincs_sig_size(sig[0]))', 'body, ht = sig, 0x00'),
    "SHRINCS context string": ('SHRINCS_CTX = b"bitcoin/tapscript"', 'SHRINCS_CTX = b""'),
    "P2WSH: OP_PUSHDATA data skipped in an unexecuted branch": ('        if 0x01 <= op <= 0x4e:                             # direct pushes and OP_PUSHDATA1/2/4, parsed', '        if 0x01 <= op <= 0x4b:                             # direct pushes and OP_PUSHDATA1/2/4, parsed'),
    "P2WSH: push past the end fails": ('            if i + n > len(script):\n                raise Invalid("p2wsh: push past the end of the script")', '            if False:\n                raise Invalid("p2wsh: push past the end of the script")'),
    "P2WSH: 520-byte push limit": ('            if n > 520:                                    # MAX_SCRIPT_ELEMENT_SIZE', '            if False:                                      # MAX_SCRIPT_ELEMENT_SIZE'),
    "P2WSH: 520-byte witness item limit": ('    if any(len(e) > 520 for e in stack):                   # BIP141', '    if False:                                              # BIP141'),
    "P2WSH: disabled opcodes fail even unexecuted": ('        if op in P2WSH_ALWAYS_FAIL:                        # fail even in an unexecuted branch', '        if False:                                          # fail even in an unexecuted branch'),
    "P2WSH: 201-opcode limit": ('            ops += 1\n            if ops > 201:', '            ops += 1\n            if False:'),
    "P2WSH: multisig keys count towards the limit": ('            ops += n                                       # each key counts', '            ops += 0                                       # each key counts'),
    "P2WSH: 10,000-byte script limit": ('    if len(script) > 10000:                                # MAX_SCRIPT_SIZE', '    if False:                                              # MAX_SCRIPT_SIZE'),
    "P2WSH: multisig key count bounded": ('            if not 0 <= n <= 20:', '            if not 0 <= n:'),
    "P2WSH: multisig signature count bounded": ('            if not 0 <= m <= n:', '            if not 0 <= m:'),
    "tapscript: OP_VERIF fails even unexecuted": ('        if op in (0x65, 0x66):                             # OP_VERIF, OP_VERNOTIF', '        if False:                                          # OP_VERIF, OP_VERNOTIF'),
    "P2WSH: 1,000-element stack limit": ('        if i and len(stack) > 1000:                        # MAX_STACK_SIZE', '        if False:                                          # MAX_STACK_SIZE'),
    "P2WSH: stack limit after the last opcode": ('    if script and len(stack) > 1000:                       # after the last opcode', '    if False:                                              # after the last opcode'),
    "P2WSH: final item cast to bool": ('    if len(stack) != 1 or not _cast_bool(stack[0]):', '    if len(stack) != 1 or stack[0] in (b"", b"\\x00"):'),
    "P2WSH: undefined opcodes fail when executed": ('        if op >= 0xba:                                     # undefined in segwit v0', '        if False:                                          # undefined in segwit v0'),
    "tapscript 6,000-byte limit only with SHRINCS opcodes": ('limit = 6000 if fork and any(op in SHRINCS_OPS for op, _ in ins) else 520', 'limit = 6000'),
    "OP_CODESEPARATOR position in the sighash": ('                codesep = n\n', '                pass\n'),
    "SHRINCS signature verified": ('if not SHRINCS_REF.shrincs_verify(msg, body, SHRINCS_CTX, pk):', 'if False:'),
    "SHRINCS opcodes defined under the fork": ('success_ops = TAPSCRIPT_SUCCESS - set(SHRINCS_OPS) if fork else TAPSCRIPT_SUCCESS', 'success_ops = TAPSCRIPT_SUCCESS'),
    "SHRINCS opcodes are OP_SUCCESSx before the fork": ('success_ops = TAPSCRIPT_SUCCESS - set(SHRINCS_OPS) if fork else TAPSCRIPT_SUCCESS', 'success_ops = TAPSCRIPT_SUCCESS - set(SHRINCS_OPS)'),
    "explicit hash type 0x00 refused": ('if len(sig) == size + 1 and sig[size] != 0x00:', 'if len(sig) == size + 1:'),
    "pre-fork check rejects duplicate inputs": ('if len({(i.txid, i.vout) for i in tx.vin}) != len(tx.vin):\n        raise Invalid("duplicate input")\n    for idx', 'if False:\n        raise Invalid("duplicate input")\n    for idx'),
    "bundle size limit (8.7)": ('if len(i.witness[1]) > MAX_BUNDLE:', 'if False:'),
}
here = pathlib.Path(__file__).parent
alive = []
for name, (old, new) in M.items():
    assert SRC.count(old) == 1, name
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(here / "test_es8.py", d)
        shutil.copy(here / "secp.py", d)
        shutil.copy(here / "replay_vectors.py", d)
        shutil.copy(here / "es8_vectors.json", d)
        shutil.copytree(here / "vectors", pathlib.Path(d) / "vectors")
        shutil.copytree(here / "vendor", pathlib.Path(d) / "vendor")
        pathlib.Path(d, "es8.py").write_text(SRC.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", d],
                           capture_output=True, text=True)
        k = r.returncode != 0
        print(f"{'killed' if k else 'SURVIVED':8} {name}")
        alive += [] if k else [name]
print(f"{len(M) - len(alive)}/{len(M)} killed")
