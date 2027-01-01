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

// taprootScriptPathPredicate validates a c0 script-path witness and returns
// the execution-time ES8 §1 predicate record. Non-c0 leaves succeed under
// BIP342 but never qualify as authorizing SHRINCS leaves.
func taprootScriptPathPredicate(tx Tx, prev []Prevout, idx int, wit [][]byte, annex []byte, shrincsActive bool) (bool, error) {
	if len(wit) < 2 {
		return false, errors.New("SIG.TAPROOT_WITNESS")
	}
	script, control := wit[len(wit)-2], wit[len(wit)-1]
	ver, _, er := taprootOutputKey(control, script, prev[idx].Script[2:])
	if er != nil {
		return false, er
	}
	if ver != 0xc0 {
		return false, nil
	}
	stack := make([][]byte, len(wit)-2)
	for i := range stack {
		stack[i] = append([]byte{}, wit[i]...)
	}
	predicate := false
	er = tapEvalWithSHRINCSRecord(script, stack, tx, prev, idx, annex, tapLeafHash(ver, script), 50+tapWitnessSize(tx.ins[idx].wit), shrincsActive, &predicate)
	return predicate, er
}

// isEllipticCurveInput applies the revision 8.6 E0 exception. A P2TR script
// path is EC unless its executed c0 leaf satisfies the authorizing predicate.
// The script path is executed here so an invalid spend cannot be classified.
func isEllipticCurveInput(tx Tx, prev []Prevout, idx int, shrincsActive bool) (bool, error) {
	if idx < 0 || idx >= len(tx.ins) || idx >= len(prev) {
		return false, errors.New("TX.MISSING_INPUT")
	}
	spk := prev[idx].Script
	if !IsEllipticCurveSPK(spk) {
		return false, nil
	}
	if len(spk) != 34 || spk[0] != 0x51 || spk[1] != 32 {
		return true, nil
	}
	in := tx.ins[idx]
	if len(in.script) != 0 || len(in.wit) == 0 {
		return true, nil // ordinary validation reports the malformed witness
	}
	wit := append([][]byte{}, in.wit...)
	var annex []byte
	if len(wit) >= 2 && len(wit[len(wit)-1]) > 0 && wit[len(wit)-1][0] == 0x50 {
		annex = wit[len(wit)-1]
		wit = wit[:len(wit)-1]
	}
	if len(wit) < 2 {
		return true, nil // key path (or malformed path) remains EC
	}
	predicate, er := taprootScriptPathPredicate(tx, prev, idx, wit, annex, shrincsActive)
	if er != nil {
		return false, er
	}
	return !predicate, nil
}

func verifyECInput(tx Tx, prev []Prevout, idx int) error {
	return verifyECInputWithSHRINCS(tx, prev, idx, true)
}

// verifyECInputWithSHRINCS selects the opcode activation state. The ordinary
// ES8 path uses the activated rules; pre-fork corpus checks pass false so
// OP_SUCCESS210-212 retain their BIP342 unconditional-success semantics.
func verifyECInputWithSHRINCS(tx Tx, prev []Prevout, idx int, shrincsActive bool) error {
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
	// Taproot key and script paths. Annex detection precedes path selection (BIP341).
	if len(spk) == 34 && spk[0] == 0x51 && spk[1] == 32 {
		if len(in.script) != 0 || len(in.wit) == 0 {
			return errors.New("SIG.TAPROOT_WITNESS")
		}
		wit := append([][]byte{}, in.wit...)
		var annex []byte
		if len(wit) >= 2 && len(wit[len(wit)-1]) > 0 && wit[len(wit)-1][0] == 0x50 {
			annex = wit[len(wit)-1]
			wit = wit[:len(wit)-1]
		}
		if len(wit) >= 2 {
			_, er := taprootScriptPathPredicate(tx, prev, idx, wit, annex, shrincsActive)
			return er
		}
		if len(wit) != 1 {
			return errors.New("SIG.TAPROOT_WITNESS")
		}
		sig := wit[0]
		var ht byte
		if len(sig) == 64 {
			ht = 0
		} else if len(sig) == 65 && sig[64] != 0 {
			ht = sig[64]
		} else {
			return errors.New("SIG.TAPROOT_ENCODING")
		}
		msg, e := tapKeySigMsg(tx, prev, idx, ht, annex)
		if e != nil {
			if e.Error() == "SIGHASH_SINGLE without output" {
				return errors.New("SIG.TAPROOT_SINGLE")
			}
			if e.Error() == "invalid taproot hash type" {
				return errors.New("SIG.TAPROOT_HASHTYPE")
			}
			return errors.New("SIG.TAPROOT")
		}
		d := tagged("TapSighash", msg)
		if !schnorrVerify(spk[2:], sig[:64], d) {
			return errors.New("SIG.TAPROOT")
		}
		return nil
	}
	return errors.New("PROTO.INPUT_TYPE")
}

// requireTaprootKeyPath enforces revision 8.6 for U in E1/E3 evidence.
// A Taproot witness is a script path when, after removing an optional annex,
// it contains the script and control block (at least two items). This gate is
// deliberately called before requireSighashAll so script-path U always gets
// EV.U_SCRIPT_PATH, even when its witness shape would also fail the hash gate.
func requireTaprootKeyPath(tx Tx, prev []Prevout, idx int) error {
	if idx < 0 || idx >= len(tx.ins) || idx >= len(prev) {
		return errors.New("TX.MISSING_INPUT")
	}
	spk := prev[idx].Script
	if len(spk) != 34 || spk[0] != 0x51 || spk[1] != 32 {
		return nil
	}
	wit := tx.ins[idx].wit
	if len(wit) >= 2 && len(wit[len(wit)-1]) > 0 && wit[len(wit)-1][0] == 0x50 {
		wit = wit[:len(wit)-1]
	}
	if len(wit) >= 2 {
		return errors.New("EV.U_SCRIPT_PATH")
	}
	return nil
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
		return nil, errors.New("SIG.P2WSH_UNDERFLOW")
	}
	x := (*st)[len(*st)-1]
	*st = (*st)[:len(*st)-1]
	return x, nil
}

type p2wshOp struct {
	code byte
	data []byte
}

func isP2WSHDisabledOpcode(op byte) bool {
	switch op {
	case 0x65, 0x66, // OP_VERIF, OP_VERNOTIF
		0x7e, 0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86,
		0x8d, 0x8e, 0x95, 0x96, 0x97, 0x98, 0x99:
		return true
	default:
		return false
	}
}

// parseP2WSHScript performs the checks that apply even to an unexecuted
// branch: script size, opcode count, disabled opcodes, and complete/bounded
// push encodings. Execution consumes these parsed operations so pushed bytes
// can never be mistaken for opcodes.
func parseP2WSHScript(script []byte) ([]p2wshOp, int, error) {
	if len(script) > 10000 {
		return nil, 0, errors.New("SIG.P2WSH_SCRIPT_SIZE")
	}
	ops := make([]p2wshOp, 0, len(script))
	count := 0
	for p := 0; p < len(script); {
		op := script[p]
		p++
		if isP2WSHDisabledOpcode(op) {
			return nil, 0, errors.New("SIG.P2WSH_DISABLED_OPCODE")
		}
		if op > 0x60 {
			count++
			if count > 201 {
				return nil, 0, errors.New("SIG.P2WSH_OP_COUNT")
			}
		}
		var n uint64
		switch {
		case op >= 1 && op <= 75:
			n = uint64(op)
		case op == 0x4c:
			if p >= len(script) {
				return nil, 0, errors.New("SIG.P2WSH_PUSH_PAST_END")
			}
			n = uint64(script[p])
			p++
		case op == 0x4d:
			if p+2 > len(script) {
				return nil, 0, errors.New("SIG.P2WSH_PUSH_PAST_END")
			}
			n = uint64(binary.LittleEndian.Uint16(script[p:]))
			p += 2
		case op == 0x4e:
			if p+4 > len(script) {
				return nil, 0, errors.New("SIG.P2WSH_PUSH_PAST_END")
			}
			n = uint64(binary.LittleEndian.Uint32(script[p:]))
			p += 4
		}
		if n > 520 {
			return nil, 0, errors.New("SIG.P2WSH_PUSH_SIZE")
		}
		if n > uint64(len(script)-p) {
			return nil, 0, errors.New("SIG.P2WSH_PUSH_PAST_END")
		}
		var data []byte
		if n > 0 {
			data = append([]byte{}, script[p:p+int(n)]...)
			p += int(n)
		}
		ops = append(ops, p2wshOp{code: op, data: data})
	}
	return ops, count, nil
}

func decodeP2WSHScriptNum(b []byte) (int64, error) {
	if len(b) > 4 {
		return 0, errors.New("SIG.P2WSH_NUM_SIZE")
	}
	if len(b) == 0 {
		return 0, nil
	}
	var n uint64
	for i := len(b) - 1; i >= 0; i-- {
		n = (n << 8) | uint64(b[i])
	}
	negative := b[len(b)-1]&0x80 != 0
	n &^= uint64(0x80) << (8 * (len(b) - 1))
	if negative {
		return -int64(n), nil
	}
	return int64(n), nil
}

func evalWitnessScript(script []byte, stack [][]byte, tx Tx, prev []Prevout, idx int) ([][]byte, error) {
	for _, item := range stack {
		if len(item) > 520 {
			return nil, errors.New("SIG.P2WSH_ITEM_SIZE")
		}
	}
	ops, opCount, err := parseP2WSHScript(script)
	if err != nil {
		return nil, err
	}
	cond := []bool{}
	active := func() bool {
		for _, v := range cond {
			if !v {
				return false
			}
		}
		return true
	}
	checkStack := func() error {
		if len(stack) > 1000 {
			return errors.New("SIG.P2WSH_STACK_SIZE")
		}
		return nil
	}
	for _, tok := range ops {
		op := tok.code
		isActive := active()
		if op == 0x63 || op == 0x64 { // OP_IF / OP_NOTIF
			if isActive {
				v, e := pop(&stack)
				if e != nil {
					return nil, errors.New("SIG.P2WSH_IF_ARGUMENT")
				}
				truth := castBool(v)
				if op == 0x64 {
					truth = !truth
				}
				cond = append(cond, truth)
			} else {
				cond = append(cond, false)
			}
			if e := checkStack(); e != nil {
				return nil, e
			}
			continue
		}
		if op == 0x67 { // OP_ELSE
			if len(cond) == 0 {
				return nil, errors.New("SIG.P2WSH_UNBALANCED_CONDITIONAL")
			}
			outer := true
			for _, v := range cond[:len(cond)-1] {
				if !v {
					outer = false
					break
				}
			}
			if outer {
				cond[len(cond)-1] = !cond[len(cond)-1]
			}
			if e := checkStack(); e != nil {
				return nil, e
			}
			continue
		}
		if op == 0x68 { // OP_ENDIF
			if len(cond) == 0 {
				return nil, errors.New("SIG.P2WSH_UNBALANCED_CONDITIONAL")
			}
			cond = cond[:len(cond)-1]
			if e := checkStack(); e != nil {
				return nil, e
			}
			continue
		}
		if !isActive {
			continue
		}
		switch {
		case op == 0:
			stack = append(stack, []byte{})
		case op >= 1 && op <= 75, op == 0x4c, op == 0x4d, op == 0x4e:
			stack = append(stack, append([]byte{}, tok.data...))
		case op >= 0x51 && op <= 0x60:
			stack = append(stack, []byte{op - 0x50})
		case op == 0x74: // OP_DEPTH
			stack = append(stack, encodeScriptNum(len(stack)))
		case op == 0x75: // OP_DROP
			if _, e := pop(&stack); e != nil {
				return nil, e
			}
		case op == 0x87 || op == 0x88: // OP_EQUAL / OP_EQUALVERIFY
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
		case op == 0xac: // OP_CHECKSIG
			pub, e := pop(&stack)
			if e != nil {
				return nil, e
			}
			sig, e := pop(&stack)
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
		case op == 0xae: // OP_CHECKMULTISIG
			nb, e := pop(&stack)
			if e != nil {
				return nil, e
			}
			n64, e := decodeP2WSHScriptNum(nb)
			if e != nil {
				return nil, e
			}
			if n64 < 0 || n64 > 20 {
				return nil, errors.New("SIG.P2WSH_PUBKEY_COUNT")
			}
			n := int(n64)
			opCount += n
			if opCount > 201 {
				return nil, errors.New("SIG.P2WSH_OP_COUNT")
			}
			if len(stack) < n+1 {
				return nil, errors.New("SIG.P2WSH_UNDERFLOW")
			}
			pubs := make([][]byte, n)
			for i := n - 1; i >= 0; i-- {
				pubs[i], e = pop(&stack)
				if e != nil {
					return nil, e
				}
			}
			mb, e := pop(&stack)
			if e != nil {
				return nil, e
			}
			m64, e := decodeP2WSHScriptNum(mb)
			if e != nil {
				return nil, e
			}
			if m64 < 0 || m64 > int64(n) {
				return nil, errors.New("SIG.P2WSH_SIG_COUNT")
			}
			m := int(m64)
			if len(stack) < m+1 {
				return nil, errors.New("SIG.P2WSH_UNDERFLOW")
			}
			sigs := make([][]byte, m)
			for i := m - 1; i >= 0; i-- {
				sigs[i], e = pop(&stack)
				if e != nil {
					return nil, e
				}
			}
			dummy, e := pop(&stack)
			if e != nil {
				return nil, e
			}
			if len(dummy) != 0 {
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
			if op >= 0xba {
				return nil, errors.New("SIG.P2WSH_BAD_OPCODE")
			}
			return nil, fmt.Errorf("PROTO.P2WSH_OPCODE 0x%02x", op)
		}
		if e := checkStack(); e != nil {
			return nil, e
		}
	}
	if len(cond) != 0 {
		return nil, errors.New("SIG.P2WSH_UNBALANCED_CONDITIONAL")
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

func ellipticCurveInputIndices(tx Tx, prev []Prevout, shrincsActive bool) ([]uint64, error) {
	indices := make([]uint64, 0, len(prev))
	for i := range prev {
		isEC, er := isEllipticCurveInput(tx, prev, i, shrincsActive)
		if er != nil {
			return nil, er
		}
		if isEC {
			indices = append(indices, uint64(i))
		}
	}
	return indices, nil
}

func ValidateDirectSpend(tx Tx, prev []Prevout, height uint32, trigger *uint32, k uint64, headers map[uint32][]byte) error {
	if len(prev) != len(tx.ins) {
		return errors.New("LEAF.PREVOUT_COUNT")
	}
	if e := VerifyCarrierInputs(tx, prev); e != nil {
		if bytes.Contains([]byte(e.Error()), []byte("CARRIER.WITNESS")) {
			return errors.New("CARRIER.WITNESS")
		}
		return errors.New("CARRIER.SIGNATURE")
	}
	for i := range prev {
		isEC, er := isEllipticCurveInput(tx, prev, i, true)
		if er != nil {
			return er
		}
		if isEC {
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
			if er := requireTaprootKeyPath(tx, prev, i); er != nil {
				return er
			}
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
			if er := requireTaprootKeyPath(tx, prev, i); er != nil {
				return er
			}
			if er := requireSighashAll(tx, prev, i); er != nil {
				return er
			}
			if trigger == nil || ent.Anchor == nil || ent.Anchor.Height < *trigger {
				return errors.New("CLASS.E3_BEFORE_T")
			}
			if ent.Anchor.Height > ent.CommitH {
				return errors.New("CLASS.E3_ABOVE_BOUND")
			}
			if uint64(height) < k || uint64(ent.Anchor.Height) > uint64(height)-k {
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
			ecIndices, classErr := ellipticCurveInputIndices(tx, prev, true)
			if len(ecIndices) == 0 && classErr == nil {
				continue
			}
			checked++
			h := uint32(num(st["height"]))
			err := classErr
			if err == nil {
				err = ValidateDirectSpend(tx, prev, h, c.Trigger, uint64(num(params["k"])), c.Headers)
			}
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
