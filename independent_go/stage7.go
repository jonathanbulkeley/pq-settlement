package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// §7 direct-spend validation. All errors are stable ES8 §17 reason IDs unless
// explicitly prefixed PROTO for an input/script outside the frozen subset.
func hash160(b []byte) []byte { return ripemd160(sha(b)) }

func pushOnly(script []byte) ([][]byte, error) {
	var out [][]byte
	for p := 0; p < len(script); {
		op := script[p]
		p++
		var n uint64
		switch {
		case op == 0:
			n = 0
		case op >= 1 && op <= 75:
			n = uint64(op)
		case op == 0x4c:
			if p >= len(script) {
				return nil, errors.New("SIG.P2PKH")
			}
			n = uint64(script[p])
			p++
		case op == 0x4d:
			if p+2 > len(script) {
				return nil, errors.New("ENC.TRUNCATED")
			}
			n = uint64(binary.LittleEndian.Uint16(script[p:]))
			p += 2
		case op == 0x4e:
			if p+4 > len(script) {
				return nil, errors.New("ENC.TRUNCATED")
			}
			n = uint64(binary.LittleEndian.Uint32(script[p:]))
			p += 4
		default:
			return nil, errors.New("PROTO.SCRIPTSIG_OPCODE")
		}
		if n > uint64(len(script)-p) {
			return nil, errors.New("ENC.TRUNCATED")
		}
		out = append(out, append([]byte{}, script[p:p+int(n)]...))
		p += int(n)
	}
	return out, nil
}

func verifyECDSAStack(sigWithType, pub, digest []byte, expectedHash []byte) error {
	if len(sigWithType) < 2 {
		return errors.New("SIG.P2PKH")
	}
	ht := sigWithType[len(sigWithType)-1]
	if ht != 1 && ht != 0x83 {
		return errors.New("SIG.P2PKH_KEY")
	} // §18 prototype subset: SIGHASH_ALL or SINGLE|ANYONECANPAY
	if !bytes.Equal(hash160(pub), expectedHash) {
		return errors.New("SIG.P2PKH_KEY")
	}
	if !ecdsaVerify(pub, sigWithType[:len(sigWithType)-1], digest) {
		return errors.New("SIG.P2PKH")
	}
	return nil
}

// parseDirectPushes is intentionally narrower than pushOnly: pair evidence
// requires direct push opcodes only, not PUSHDATA encodings.
func parseDirectPushes(script []byte) ([][]byte, error) {
	var out [][]byte
	for p := 0; p < len(script); {
		n := int(script[p])
		p++
		if n > 75 {
			return nil, errors.New("PAIR.SCRIPTSIG")
		}
		if p+n > len(script) {
			return nil, errors.New("ENC.TRUNCATED")
		}
		out = append(out, append([]byte{}, script[p:p+n]...))
		p += n
	}
	if len(out) == 0 {
		return nil, errors.New("ENC.TRUNCATED")
	}
	return out, nil
}

func derSignatureLowS(der []byte) bool {
	if len(der) < 8 || der[0] != 0x30 || int(der[1]) != len(der)-2 || der[2] != 2 {
		return false
	}
	lr := int(der[3])
	if lr == 0 || 4+lr+2 > len(der) {
		return false
	}
	rp := 4 + lr
	if der[rp] != 2 {
		return false
	}
	ls := int(der[rp+1])
	if ls == 0 || rp+2+ls != len(der) {
		return false
	}
	if der[4]&0x80 != 0 || (lr > 1 && der[4] == 0 && der[5]&0x80 == 0) || der[rp+2]&0x80 != 0 || (ls > 1 && der[rp+2] == 0 && der[rp+3]&0x80 == 0) {
		return false
	}
	s := new(big.Int).SetBytes(der[rp+2:])
	return s.Sign() > 0 && s.Cmp(new(big.Int).Rsh(new(big.Int).Set(secN), 1)) <= 0
}

func pairLeaf(tx Tx, prev Prevout, i int) ([]byte, error) {
	if i < 0 || i >= len(tx.ins) || i >= len(tx.outs) {
		return nil, errors.New("PAIR.NO_OUTPUT")
	}
	in, out := tx.ins[i], tx.outs[i]
	b := append([]byte{}, u32(uint64(i))...)
	b = append(b, in.prev...)
	b = append(b, u32(uint64(in.index))...)
	b = append(b, u32(uint64(in.seq))...)
	b = append(b, u64(prev.Amount)...)
	b = append(b, compact(uint64(len(prev.Script)))...)
	b = append(b, prev.Script...)
	b = append(b, compact(uint64(len(in.script)))...)
	b = append(b, in.script...)
	b = append(b, compact(uint64(len(in.wit)))...)
	for _, w := range in.wit {
		b = append(b, compact(uint64(len(w)))...)
		b = append(b, w...)
	}
	b = append(b, u64(out.value)...)
	b = append(b, compact(uint64(len(out.script)))...)
	b = append(b, out.script...)
	return tagged("ES/pair", b), nil
}

func validatePairEvidence(tx Tx, prev []Prevout, i int, entry EvidenceEntry, trigger *uint32, headers map[uint32][]byte) error {
	if i >= len(tx.outs) {
		return errors.New("PAIR.NO_OUTPUT")
	}
	spk := prev[i].Script
	if !((len(spk) == 35 && spk[0] == 33 && spk[34] == 0xac) || (len(spk) == 67 && spk[0] == 65 && spk[66] == 0xac) || (len(spk) == 25 && bytes.Equal(spk[:3], []byte{0x76, 0xa9, 0x14}) && spk[23] == 0x88 && spk[24] == 0xac)) {
		return errors.New("PAIR.SCRIPT_TYPE")
	}
	if len(tx.ins[i].wit) != 0 {
		return errors.New("PAIR.WITNESS")
	}
	pushes, e := parseDirectPushes(tx.ins[i].script)
	if e != nil {
		return e
	}
	var sig, pub []byte
	if len(spk) == 25 {
		if len(pushes) != 2 {
			return errors.New("PAIR.SCRIPTSIG")
		}
		sig, pub = pushes[0], pushes[1]
		if !bytes.Equal(hash160(pub), spk[3:23]) {
			return errors.New("SIG.P2PKH_KEY")
		}
	} else {
		if len(pushes) != 1 {
			return errors.New("PAIR.SCRIPTSIG")
		}
		sig = pushes[0]
		pub = spk[1 : len(spk)-1]
	}
	if len(sig) < 2 || sig[len(sig)-1] != 0x83 {
		return errors.New("PAIR.SIGHASH")
	}
	if !derSignatureLowS(sig[:len(sig)-1]) {
		return errors.New("PAIR.HIGH_S")
	}
	if tx.outs[i].value > prev[i].Amount {
		return errors.New("PAIR.OUTPUT_EXCEEDS")
	}
	if IsEscrowSPK(tx.outs[i].script) {
		return errors.New("CHAL.E1_ESCROW")
	}
	if trigger == nil || entry.Anchor == nil || entry.Anchor.Height >= *trigger {
		return errors.New("CLASS.E1_AFTER_T")
	}
	leaf, e := pairLeaf(tx, prev[i], i)
	if e != nil {
		return e
	}
	return VerifyAnchorProof(leaf, *entry.Anchor, headers)
}

func verifyECInput(tx Tx, prev []Prevout, idx int) error {
	if idx < 0 || idx >= len(tx.ins) || idx >= len(prev) {
		return errors.New("TX.MISSING_INPUT")
	}
	in, spk := tx.ins[idx], prev[idx].Script
	// Bare P2PK, standard compressed (33-byte) and uncompressed (65-byte) keys.
	if (len(spk) == 35 && spk[0] == 33 && spk[34] == 0xac && (spk[1] == 0x02 || spk[1] == 0x03)) ||
		(len(spk) == 67 && spk[0] == 65 && spk[66] == 0xac && spk[1] == 0x04) {
		if len(in.wit) != 0 {
			return errors.New("SIG.P2PK_WITNESS")
		}
		st, er := pushOnly(in.script)
		if len(in.script) == 0 {
			return errors.New("ENC.TRUNCATED")
		}
		if er != nil || len(st) != 1 {
			return errors.New("SIG.P2PK")
		}
		if len(st[0]) < 2 || (st[0][len(st[0])-1] != 1 && st[0][len(st[0])-1] != 0x83) {
			return errors.New("SIG.P2PK_SIGHASH")
		}
		ht := uint32(st[0][len(st[0])-1])
		d, er := legacySigHash(serializeTx(tx, true), spk, idx, ht)
		if er != nil || !ecdsaVerify(spk[1:len(spk)-1], st[0][:len(st[0])-1], d) {
			return errors.New("SIG.P2PK")
		}
		return nil
	}
	// Legacy P2PKH.
	if len(spk) == 25 && bytes.Equal(spk[:3], []byte{0x76, 0xa9, 0x14}) && spk[23] == 0x88 && spk[24] == 0xac {
		if len(in.wit) != 0 {
			return errors.New("SIG.P2PKH_WITNESS")
		}
		st, e := pushOnly(in.script)
		if e != nil || len(st) != 2 {
			return errors.New("SIG.P2PKH")
		}
		if len(st[0]) < 2 || (st[0][len(st[0])-1] != 1 && st[0][len(st[0])-1] != 0x83) {
			return errors.New("SIG.P2PKH_KEY")
		}
		ht := uint32(st[0][len(st[0])-1])
		d, e := legacySigHash(serializeTx(tx, true), spk, idx, ht)
		if e != nil {
			return errors.New("SIG.P2PKH")
		}
		return verifyECDSAStack(st[0], st[1], d, spk[3:23])
	}
	// Native P2WPKH.
	if len(spk) == 22 && spk[0] == 0 && spk[1] == 20 {
		if len(in.script) != 0 || len(in.wit) != 2 {
			return errors.New("SIG.P2WPKH_WITNESS")
		}
		pub := in.wit[1]
		scriptCode := append([]byte{0x76, 0xa9, 0x14}, spk[2:]...)
		scriptCode = append(scriptCode, 0x88, 0xac)
		if len(in.wit[0]) < 2 || in.wit[0][len(in.wit[0])-1] != 1 || !bytes.Equal(hash160(pub), spk[2:]) {
			return errors.New("SIG.P2WPKH_KEY")
		}
		d, e := bip143SigHash(tx, idx, scriptCode, prev[idx].Amount, 1)
		if e != nil || !ecdsaVerify(pub, in.wit[0][:len(in.wit[0])-1], d) {
			return errors.New("SIG.P2WPKH")
		}
		return nil
	}
	// Native P2WSH, limited to the exact §18 opcode set.
	if len(spk) == 34 && spk[0] == 0 && spk[1] == 32 {
		if len(in.script) != 0 || len(in.wit) == 0 {
			return errors.New("SIG.P2WSH_WITNESS")
		}
		ws := in.wit[len(in.wit)-1]
		if !bytes.Equal(sha(ws), spk[2:]) {
			return errors.New("SIG.P2WSH_SCRIPT")
		}
		stack := make([][]byte, 0, len(in.wit)-1)
		for _, x := range in.wit[:len(in.wit)-1] {
			stack = append(stack, append([]byte{}, x...))
		}
		stack, e := evalWitnessScript(ws, stack, tx, prev, idx)
		if e != nil {
			return e
		}
		if len(stack) != 1 || !castBool(stack[0]) {
			return errors.New("SIG.P2WSH")
		}
		return nil
	}
	// Taproot key path only. Script path is explicitly outside §18.
	if len(spk) == 34 && spk[0] == 0x51 && spk[1] == 32 {
		if len(in.script) != 0 || len(in.wit) != 1 {
			return errors.New("SIG.TAPROOT_WITNESS")
		}
		sig := in.wit[0]
		var ht byte
		if len(sig) == 64 {
			ht = 0
		} else if len(sig) == 65 && sig[64] != 0 {
			ht = sig[64]
		} else {
			return errors.New("SIG.TAPROOT_ENCODING")
		}
		msg, e := bip341SigMsg(tx, prev, idx, ht)
		if e != nil {
			return errors.New("SIG.TAPROOT_HASHTYPE")
		}
		d := tagged("TapSighash", msg)
		if !schnorrVerify(spk[2:], sig[:64], d) {
			return errors.New("SIG.TAPROOT")
		}
		return nil
	}
	return errors.New("PROTO.INPUT_TYPE")
}

// requireSighashAll enforces revision 8.5.2 for U in whole-transaction E1/E3
// evidence, regardless of input type. Taproot DEFAULT has all-input/all-output
// semantics; explicit legacy/v0 signatures must carry hash type 0x01.
func requireSighashAll(tx Tx, prev []Prevout, idx int) error {
	bad := func() error { return errors.New("EV.U_SIGHASH") }
	if idx < 0 || idx >= len(tx.ins) || idx >= len(prev) {
		return bad()
	}
	spk, in := prev[idx].Script, tx.ins[idx]
	if len(spk) == 34 && spk[0] == 0x51 && spk[1] == 32 {
		if len(in.wit) != 1 {
			return bad()
		}
		sig := in.wit[0]
		if len(sig) == 64 || (len(sig) == 65 && sig[64] == 0x01) {
			return nil
		}
		return bad()
	}
	var sig []byte
	switch {
	case len(spk) == 22 && spk[0] == 0 && spk[1] == 20:
		if len(in.wit) >= 1 {
			sig = in.wit[0]
		}
	case len(spk) == 34 && spk[0] == 0 && spk[1] == 32:
		// Do not infer which witness stack elements are signatures by scanning
		// their bytes: P2WSH scripts may consume arbitrary data (e.g. a hash
		// preimage) before CHECKSIG. The supported P2WSH interpreter enforces
		// SIGHASH_ALL at each CHECKSIG/CHECKMULTISIG opcode, and verifyECInput
		// runs before this evidence-specific gate.
		return nil
	case (len(spk) == 35 && spk[0] == 33 && spk[34] == 0xac) || (len(spk) == 67 && spk[0] == 65 && spk[66] == 0xac) || (len(spk) == 25 && bytes.Equal(spk[:3], []byte{0x76, 0xa9, 0x14}) && spk[23] == 0x88 && spk[24] == 0xac):
		pushes, err := pushOnly(in.script)
		if err == nil && len(pushes) > 0 {
			sig = pushes[0]
		}
	default:
		return nil // No hash-type extraction for script templates outside this verifier subset.
	}
	if len(sig) < 2 || sig[len(sig)-1] != 0x01 {
		return bad()
	}
	return nil
}

func castBool(b []byte) bool {
	for i, x := range b {
		if x != 0 {
			if i == len(b)-1 && x == 0x80 {
				return false
			}
			return true
		}
	}
	return false
}
func encodeScriptNum(n int) []byte {
	if n == 0 {
		return nil
	}
	b := []byte{}
	for n > 0 {
		b = append(b, byte(n&0xff))
		n >>= 8
	}
	if b[len(b)-1]&0x80 != 0 {
		b = append(b, 0)
	}
	return b
}

func scriptNum(op byte) (int, error) {
	if op == 0 {
		return 0, nil
	}
	if op >= 0x51 && op <= 0x60 {
		return int(op - 0x50), nil
	}
	return 0, errors.New("PROTO.P2WSH_OPCODE")
}
func pop(st *[][]byte) ([]byte, error) {
	if len(*st) == 0 {
		return nil, errors.New("SIG.P2WSH")
	}
	x := (*st)[len(*st)-1]
	*st = (*st)[:len(*st)-1]
	return x, nil
}
func evalWitnessScript(script []byte, stack [][]byte, tx Tx, prev []Prevout, idx int) ([][]byte, error) {
	for p := 0; p < len(script); {
		op := script[p]
		p++
		switch {
		case op == 0:
			stack = append(stack, []byte{})
		case op >= 1 && op <= 75:
			n := int(op)
			if p+n > len(script) {
				return nil, errors.New("SIG.P2WSH_SCRIPT")
			}
			stack = append(stack, append([]byte{}, script[p:p+n]...))
			p += n
		case op == 0x4c || op == 0x4d:
			var n int
			if op == 0x4c {
				if p >= len(script) {
					return nil, errors.New("SIG.P2WSH_SCRIPT")
				}
				n = int(script[p])
				p++
			} else {
				if p+2 > len(script) {
					return nil, errors.New("SIG.P2WSH_SCRIPT")
				}
				n = int(binary.LittleEndian.Uint16(script[p:]))
				p += 2
			}
			if p+n > len(script) {
				return nil, errors.New("SIG.P2WSH_SCRIPT")
			}
			stack = append(stack, append([]byte{}, script[p:p+n]...))
			p += n
		case op == 0x4e:
			if p+4 > len(script) {
				return nil, errors.New("SIG.P2WSH_SCRIPT")
			}
			n := uint64(binary.LittleEndian.Uint32(script[p:]))
			p += 4
			if n > uint64(len(script)-p) {
				return nil, errors.New("SIG.P2WSH_SCRIPT")
			}
			stack = append(stack, append([]byte{}, script[p:p+int(n)]...))
			p += int(n)
		case op == 0x51 || (op >= 0x52 && op <= 0x60):
			n, _ := scriptNum(op)
			stack = append(stack, []byte{byte(n)})
		case op == 0x74:
			stack = append(stack, encodeScriptNum(len(stack))) // OP_DEPTH
		case op == 0x75:
			if _, e := pop(&stack); e != nil {
				return nil, e
			}
		case op == 0x87 || op == 0x88:
			a, e := pop(&stack)
			if e != nil {
				return nil, e
			}
			b, e := pop(&stack)
			if e != nil {
				return nil, e
			}
			same := bytes.Equal(a, b)
			if op == 0x88 {
				if !same {
					return nil, errors.New("SIG.P2WSH_EQUALVERIFY")
				}
			} else if same {
				stack = append(stack, []byte{1})
			} else {
				stack = append(stack, []byte{})
			}
		case op == 0xac:
			sig, e := pop(&stack)
			if e != nil {
				return nil, e
			}
			pub, e := pop(&stack)
			if e != nil {
				return nil, e
			}
			good := false
			if len(sig) > 1 && sig[len(sig)-1] == 1 {
				d, de := bip143SigHash(tx, idx, script, prev[idx].Amount, 1)
				good = de == nil && ecdsaVerify(pub, sig[:len(sig)-1], d)
			}
			if good {
				stack = append(stack, []byte{1})
			} else {
				stack = append(stack, []byte{})
			}
		case op == 0xae:
			// CHECKMULTISIG: stack ... dummy sigs m pubkeys n.
			nb, e := pop(&stack)
			if e != nil || len(nb) > 1 {
				return nil, errors.New("SIG.P2WSH")
			}
			n := 0
			if len(nb) == 1 {
				n = int(nb[0])
			}
			if n < 0 || n > 20 || len(stack) < n+1 {
				return nil, errors.New("SIG.P2WSH")
			}
			pubs := make([][]byte, n)
			for i := n - 1; i >= 0; i-- {
				pubs[i], e = pop(&stack)
				if e != nil {
					return nil, e
				}
			}
			mb, e := pop(&stack)
			if e != nil || len(mb) > 1 {
				return nil, errors.New("SIG.P2WSH")
			}
			m := 0
			if len(mb) == 1 {
				m = int(mb[0])
			}
			if m < 0 || m > n || len(stack) < m+1 {
				return nil, errors.New("SIG.P2WSH")
			}
			sigs := make([][]byte, m)
			for i := m - 1; i >= 0; i-- {
				sigs[i], e = pop(&stack)
				if e != nil {
					return nil, e
				}
			}
			dummy, e := pop(&stack)
			if e != nil || len(dummy) != 0 {
				return nil, errors.New("SIG.P2WSH_NULLDUMMY")
			}
			pi, si := 0, 0
			for si < m && pi < n {
				if len(sigs[si]) > 1 && sigs[si][len(sigs[si])-1] == 1 {
					d, de := bip143SigHash(tx, idx, script, prev[idx].Amount, 1)
					if de == nil && ecdsaVerify(pubs[pi], sigs[si][:len(sigs[si])-1], d) {
						si++
					}
				}
				pi++
				if m-si > n-pi {
					break
				}
			}
			if si == m {
				stack = append(stack, []byte{1})
			} else {
				stack = append(stack, []byte{})
			}
		default:
			return nil, fmt.Errorf("PROTO.P2WSH_OPCODE 0x%02x", op)
		}
	}
	return stack, nil
}

func validateChangeList(tx Tx, prev []Prevout, changes []uint64) error {
	var last uint64
	var total uint64
	carrierScripts := [][]byte{}
	for _, p := range prev {
		if IsCarrierSPK(p.Script) {
			carrierScripts = append(carrierScripts, p.Script)
			if ^uint64(0)-total < p.Amount {
				return errors.New("CHANGE.CAP")
			}
			total += p.Amount
		}
	}
	var changeValue uint64
	for i, x := range changes {
		if x >= uint64(len(tx.outs)) || (i > 0 && x <= last) {
			return errors.New("CHANGE.ORDER_RANGE")
		}
		last = x
		match := false
		for _, spk := range carrierScripts {
			if bytes.Equal(tx.outs[x].script, spk) {
				match = true
				break
			}
		}
		if !match {
			return errors.New("CHANGE.NOT_CARRIER")
		}
		if ^uint64(0)-changeValue < tx.outs[x].value {
			return errors.New("CHANGE.CAP")
		}
		changeValue += tx.outs[x].value
	}
	if changeValue > total {
		return errors.New("CHANGE.CAP")
	}
	return nil
}

func buildLeaf(tx Tx, prev []Prevout, changes []uint64) ([]byte, error) {
	form, e := CommittedForm(tx, prev)
	if e != nil {
		return nil, e
	}
	b := append([]byte{}, form...)
	b = append(b, compact(uint64(len(prev)))...)
	if len(prev) != len(tx.ins) {
		return nil, errors.New("LEAF.PREVOUT_COUNT")
	}
	for _, p := range prev {
		b = append(b, u64(p.Amount)...)
		b = append(b, compact(uint64(len(p.Script)))...)
		b = append(b, p.Script...)
	}
	b = append(b, compact(uint64(len(changes)))...)
	for _, x := range changes {
		b = append(b, compact(x)...)
	}
	return tagged("ES/commit", b), nil
}

func ValidateDirectSpend(tx Tx, prev []Prevout, height uint32, trigger *uint32, k uint32, headers map[uint32][]byte) error {
	if len(prev) != len(tx.ins) {
		return errors.New("LEAF.PREVOUT_COUNT")
	}
	if e := VerifyCarrierInputs(tx, prev); e != nil {
		if bytes.Contains([]byte(e.Error()), []byte("CARRIER.WITNESS")) {
			return errors.New("CARRIER.WITNESS")
		}
		return errors.New("CARRIER.SIGNATURE")
	}
	for i, p := range prev {
		if IsEllipticCurveSPK(p.Script) {
			if e := verifyECInput(tx, prev, i); e != nil {
				return e
			}
		}
	}
	bundle, e := CheckBundlePlacement(tx, prev, trigger != nil && height >= *trigger)
	if e != nil {
		return e
	}
	if bundle == nil {
		// §4 (8.4) applies even when this pre-trigger transaction has no bundle.
		for _, output := range tx.outs {
			if IsEscrowSPK(output.script) {
				return errors.New("ALLOC.UNNAMED_ESCROW_OUTPUT")
			}
		}
		return nil
	}
	usedOut := map[uint32]bool{}
	for _, ent := range bundle.Entries {
		i := int(ent.InputIndex)
		if i < 0 || i >= len(prev) {
			return errors.New("EV.ENTRY_COVERAGE")
		}
		in := tx.ins[i]
		p := prev[i]
		switch ent.Kind {
		case 0x04: // direct per-pair E1
			if er := validatePairEvidence(tx, prev, i, ent, trigger, headers); er != nil {
				return er
			}
		case 0x01: // E1
			if er := requireSighashAll(tx, prev, i); er != nil {
				return er
			}
			if trigger == nil || ent.Anchor == nil || ent.Anchor.Height >= *trigger {
				return errors.New("CLASS.E1_AFTER_T")
			}
			if er := validateChangeList(tx, prev, ent.Change); er != nil {
				return er
			}
			leaf, er := buildLeaf(tx, prev, ent.Change)
			if er != nil {
				return er
			}
			if er = VerifyAnchorProof(leaf, *ent.Anchor, headers); er != nil {
				return er
			}
		case 0x03: // E3
			if er := requireSighashAll(tx, prev, i); er != nil {
				return er
			}
			if trigger == nil || ent.Anchor == nil || ent.Anchor.Height < *trigger {
				return errors.New("CLASS.E3_BEFORE_T")
			}
			if ent.Anchor.Height > ent.CommitH {
				return errors.New("CLASS.E3_ABOVE_BOUND")
			}
			if height < k || ent.Anchor.Height > height-k {
				return errors.New("CLASS.E3_YOUNGER_THAN_K")
			}
			if er := validateChangeList(tx, prev, ent.Change); er != nil {
				return er
			}
			// Revision 8.5.1: reject before rebuilding and matching the E3 escrow.
			if IsEscrowSPK(ent.Destination) {
				return errors.New("DESC.DEST_ESCROW_FORM")
			}
			d := EscrowDescriptor{UTXID: append([]byte{}, in.prev...), UVout: in.index, Amount: p.Amount, PrevSPK: append([]byte{}, p.Script...), Class: 3, DestSPK: append([]byte{}, ent.Destination...), CommitH: ent.CommitH}
			db, er := d.Encode()
			if er != nil {
				return er
			}
			if int(ent.OutIndex) >= len(tx.outs) || usedOut[ent.OutIndex] {
				return errors.New("CLASS.SAME_ESCROW_OUTPUT")
			}
			usedOut[ent.OutIndex] = true
			if tx.outs[ent.OutIndex].value != p.Amount || !bytes.Equal(tx.outs[ent.OutIndex].script, escrowScript(db)) {
				return errors.New("ALLOC.ESCROW_OUTPUT_MISMATCH")
			}
			leaf, er := buildLeaf(tx, prev, ent.Change)
			if er != nil {
				return er
			}
			if er = VerifyAnchorProof(leaf, *ent.Anchor, headers); er != nil {
				return er
			}
		case 0x00: // E5
			// Revision 8.5.1: an escrow destination cannot itself be escrow-form.
			if IsEscrowSPK(ent.Destination) {
				return errors.New("DESC.DEST_ESCROW_FORM")
			}
			d := EscrowDescriptor{UTXID: append([]byte{}, in.prev...), UVout: in.index, Amount: p.Amount, PrevSPK: append([]byte{}, p.Script...), Class: 5, DestSPK: append([]byte{}, ent.Destination...), CommitH: 0}
			db, er := d.Encode()
			if er != nil {
				return er
			}
			if int(ent.OutIndex) >= len(tx.outs) || usedOut[ent.OutIndex] {
				return errors.New("CLASS.SAME_ESCROW_OUTPUT")
			}
			usedOut[ent.OutIndex] = true
			if tx.outs[ent.OutIndex].value != p.Amount || !bytes.Equal(tx.outs[ent.OutIndex].script, escrowScript(db)) {
				return errors.New("ALLOC.ESCROW_OUTPUT_MISMATCH")
			}
		default:
			return errors.New("EV.KIND")
		}
	}
	for oi, o := range tx.outs {
		if IsEscrowSPK(o.script) && !usedOut[uint32(oi)] {
			return errors.New("ALLOC.UNNAMED_ESCROW_OUTPUT")
		}
	}
	return nil
}

// Runs §7 only on scenario attempts that actually spend elliptic-curve coins.
// This is deliberately not a substitute for §8/§9 escrow-spend validation.
func directAttemptAudit(v J) (int, int, int) {
	checked, pass, fail := 0, 0, 0
	for _, sv := range arr(v["scenarios"]) {
		s := obj(sv)
		params := obj(s["params"])
		var c ChainState
		if e := c.init(arr(s["funding"]), params["T"], uint32(num(params["d"]))); e != nil {
			fmt.Printf("DIRECT_SCENARIO\t%s\tINIT_ERROR\t%s\n", str(s["name"]), e)
			continue
		}
		for _, stv := range arr(s["steps"]) {
			st := obj(stv)
			if n, ok := st["empty_blocks"]; ok {
				_ = c.Empty(num(n))
				continue
			}
			if st["block"] != nil {
				b, e := blockFromJSON(st["block"], uint32(num(st["height"])))
				if e == nil {
					e = c.Connect(b)
				}
				if e != nil {
					fmt.Printf("DIRECT_SCENARIO\t%s\tBLOCK_ERROR\t%s\n", str(s["name"]), e)
				}
				continue
			}
			if st["reorg"] != nil {
				r := obj(st["reorg"])
				var bs []SimBlock
				for _, bv := range arr(r["connect"]) {
					b, e := blockFromJSON(bv, 0)
					if e == nil {
						bs = append(bs, b)
					}
				}
				_ = c.Reorg(num(r["disconnect"]), bs, uint32(num(st["height_after"])))
				continue
			}
			if st["attempt"] == nil {
				continue
			}
			raw, e := hexDecode(str(st["tx"]))
			if e != nil {
				continue
			}
			tx, e := parseTx(raw)
			if e != nil {
				continue
			}
			prev, e := c.AttemptPrevouts(raw)
			if e != nil {
				continue
			}
			ec := false
			for _, p := range prev {
				if IsEllipticCurveSPK(p.Script) {
					ec = true
					break
				}
			}
			if !ec {
				continue
			}
			checked++
			h := uint32(num(st["height"]))
			err := ValidateDirectSpend(tx, prev, h, c.Trigger, uint32(num(params["k"])), c.Headers)
			if err == nil {
				bundle, be := CheckBundlePlacement(tx, prev, c.Trigger != nil && h >= *c.Trigger)
				if be != nil {
					err = be
				} else {
					err = validateEscrowOutputNames(tx, bundle)
				}
			}
			actual := "valid"
			reason := "—"
			if err != nil {
				actual = "invalid"
				reason = err.Error()
			}
			expect := str(st["expect"])
			wantReason := str(st["reason"])
			ok := actual == expect && (actual != "invalid" || !boolVal(st["single_violation"]) || reason == wantReason)
			if ok {
				pass++
			} else {
				fail++
			}
			status := "FAIL"
			if ok {
				status = "PASS"
			}
			fmt.Printf("DIRECT_ATTEMPT\t%s\t%s\texpected=%s\tactual=%s\treason=%s\t%s\n", str(s["name"]), str(st["attempt"]), expect, actual, reason, status)
		}
	}
	return checked, pass, fail
}
func boolVal(v interface{}) bool { b, _ := v.(bool); return b }
