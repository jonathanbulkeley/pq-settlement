package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

func tapLeafHash(ver byte, script []byte) []byte {
	b := []byte{ver}
	b = append(b, compact(uint64(len(script)))...)
	b = append(b, script...)
	return tagged("TapLeaf", b)
}
func tapBranch(a, b []byte) []byte {
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	return tagged("TapBranch", append(append([]byte{}, a...), b...))
}
func taprootOutputKey(cb, script, output []byte) (byte, []byte, error) {
	if len(cb) < 33 || (len(cb)-33)%32 != 0 || (len(cb)-33)/32 > 128 {
		return 0, nil, errors.New("SIG.TAPROOT_CONTROL")
	}
	ver := cb[0] & 0xfe
	parity := cb[0] & 1
	internal := cb[1:33]
	p, ok := liftX(int32(internal))
	if !ok {
		return 0, nil, errors.New("SIG.TAPROOT_COMMITMENT")
	}
	root := tapLeafHash(ver, script)
	for i := 33; i < len(cb); i += 32 {
		root = tapBranch(root, cb[i:i+32])
	}
	tweak := int32(tagged("TapTweak", append(append([]byte{}, internal...), root...)))
	if tweak.Cmp(secN) >= 0 {
		return 0, nil, errors.New("SIG.TAPROOT_COMMITMENT")
	}
	q := pAdd(p, pMul(point{secGx, secGy, false}, tweak))
	if q.inf || q.x.Cmp(int32(output)) != 0 || byte(q.y.Bit(0)) != parity {
		return 0, nil, errors.New("SIG.TAPROOT_COMMITMENT")
	}
	return ver, root, nil
}

func isTapSuccess(op byte) bool {
	if op == 0x50 || op == 0x62 {
		return true
	}
	if op >= 0x7e && op <= 0x81 {
		return true
	}
	if op >= 0x83 && op <= 0x86 {
		return true
	}
	if op >= 0x89 && op <= 0x8a {
		return true
	}
	if op >= 0x8d && op <= 0x8e {
		return true
	}
	if op >= 0x95 && op <= 0x99 {
		return true
	}
	if op >= 0xbb && op <= 0xfe {
		return true
	}
	return false
}
func isTapSHRINCS(op byte) bool {
	return op == 0xd2 || op == 0xd3 || op == 0xd4
}
func isTapSuccessAfterSHRINCS(op byte) bool {
	return isTapSuccess(op) && !isTapSHRINCS(op)
}

func parseTapScript(s []byte) ([][]byte, error) {
	return parseTapScriptWithSHRINCS(s, true)
}

func parseTapScriptWithSHRINCS(s []byte, shrincsActive bool) ([][]byte, error) {
	ins := [][]byte{}
	for p := 0; p < len(s); {
		op := s[p]
		p++
		ins = append(ins, []byte{op})
		if isTapSuccessAfterSHRINCS(op) || (!shrincsActive && isTapSuccess(op)) {
			return ins, nil
		}
		var n uint64
		switch {
		case op >= 1 && op <= 75:
			n = uint64(op)
		case op == 0x4c:
			if p >= len(s) {
				return nil, errors.New("SIG.TAPSCRIPT_DECODE")
			}
			n = uint64(s[p])
			p++
		case op == 0x4d:
			if p+2 > len(s) {
				return nil, errors.New("SIG.TAPSCRIPT_DECODE")
			}
			n = uint64(binary.LittleEndian.Uint16(s[p:]))
			p += 2
		case op == 0x4e:
			if p+4 > len(s) {
				return nil, errors.New("SIG.TAPSCRIPT_DECODE")
			}
			n = uint64(binary.LittleEndian.Uint32(s[p:]))
			p += 4
		}
		if n > uint64(len(s)-p) {
			return nil, errors.New("SIG.TAPSCRIPT_DECODE")
		}
		if n > 0 {
			ins[len(ins)-1] = append(ins[len(ins)-1], s[p:p+int(n)]...)
			p += int(n)
		}
	}
	return ins, nil
}
func tapSigMsgWithKeyVersion(tx Tx, prev []Prevout, idx int, ht byte, annex []byte, leaf []byte, codesep uint32, keyVersion byte) ([]byte, error) {
	base, e := bip341SigMsg(tx, prev, idx, ht)
	if e != nil {
		return nil, e
	}
	acp := ht&0x80 != 0
	typ := ht & 3
	if ht == 0 {
		typ = 1
	}
	off := 10
	if !acp {
		off += 128
	}
	if typ != 2 && typ != 3 {
		off += 32
	}
	if off >= len(base) {
		return nil, errors.New("invalid sighash layout")
	}
	spend := byte(2)
	if annex != nil {
		spend |= 1
	}
	m := append([]byte{}, base[:off]...)
	m = append(m, spend)
	inputEnd := off + 1
	if acp {
		inputEnd += 36 + 8 + len(compact(uint64(len(prev[idx].Script)))) + len(prev[idx].Script) + 4
	} else {
		inputEnd += 4
	}
	if annex != nil {
		a := compact(uint64(len(annex)))
		a = append(a, annex...)
		m = append(m, base[off+1:inputEnd]...)
		m = append(m, sha(a)...)
		m = append(m, base[inputEnd:]...)
	} else {
		m = append(m, base[off+1:]...)
	}
	m = append(m, leaf...)
	m = append(m, keyVersion)
	m = append(m, b4(codesep)...)
	return m, nil
}

func tapSigMsg(tx Tx, prev []Prevout, idx int, ht byte, annex []byte, leaf []byte, codesep uint32) ([]byte, error) {
	return tapSigMsgWithKeyVersion(tx, prev, idx, ht, annex, leaf, codesep, 0x00)
}

func tapKeySigMsg(tx Tx, prev []Prevout, idx int, ht byte, annex []byte) ([]byte, error) {
	base, e := bip341SigMsg(tx, prev, idx, ht)
	if e != nil {
		return nil, e
	}
	acp := ht&0x80 != 0
	typ := ht & 3
	if ht == 0 {
		typ = 1
	}
	off := 10
	if !acp {
		off += 128
	}
	if typ != 2 && typ != 3 {
		off += 32
	}
	if off >= len(base) {
		return nil, errors.New("invalid sighash layout")
	}
	spend := byte(0)
	if annex != nil {
		spend = 1
	}
	m := append([]byte{}, base[:off]...)
	m = append(m, spend)
	inputEnd := off + 1
	if acp {
		inputEnd += 36 + 8 + len(compact(uint64(len(prev[idx].Script)))) + len(prev[idx].Script) + 4
	} else {
		inputEnd += 4
	}
	if annex != nil {
		a := compact(uint64(len(annex)))
		a = append(a, annex...)
		m = append(m, base[off+1:inputEnd]...)
		m = append(m, sha(a)...)
		m = append(m, base[inputEnd:]...)
	} else {
		m = append(m, base[off+1:]...)
	}
	return m, nil
}
func b4(x uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, x); return b }
func tapNum(b []byte, max int) (int64, error) {
	if len(b) > max {
		return 0, errors.New("SIG.TAPSCRIPT_NUM_SIZE")
	}
	if len(b) == 0 {
		return 0, nil
	}
	var n int64
	for i := len(b) - 1; i >= 0; i-- {
		n = (n << 8) | int64(b[i])
	}
	if b[len(b)-1]&0x80 != 0 {
		n &^= int64(0x80) << uint(8*(len(b)-1))
		n = -n
	}
	return n, nil
}
func tapPushNum(n int64) []byte {
	if n == 0 {
		return nil
	}
	neg := n < 0
	if neg {
		n = -n
	}
	b := []byte{}
	for n > 0 {
		b = append(b, byte(n))
		n >>= 8
	}
	if b[len(b)-1]&0x80 != 0 {
		if neg {
			b = append(b, 0x80)
		} else {
			b = append(b, 0)
		}
	} else if neg {
		b[len(b)-1] |= 0x80
	}
	return b
}

const shrincsTapscriptContext = "bitcoin/tapscript"

func shrincsSignatureLength(indicator byte) int {
	if indicator == 255 {
		return 5777
	}
	d := int(255 - indicator)
	ceil := (min(d, 64) + 7) / 8
	return 1 + 16 + ceil + 2 + 512 + 16*d
}

func tapSHRINCSSigMsg(tx Tx, prev []Prevout, idx int, ht byte, annex, leaf []byte, codesep uint32) ([]byte, error) {
	return tapSigMsgWithKeyVersion(tx, prev, idx, ht, annex, leaf, codesep, 0x03)
}

func tapCheckSHRINCS(sig, key []byte, tx Tx, prev []Prevout, idx int, annex, leaf []byte, codesep uint32, budget *int) (bool, error) {
	if len(key) == 0 {
		return false, errors.New("SIG.TAPSCRIPT_EMPTY_KEY")
	}
	if len(sig) == 0 {
		return false, nil
	}
	if len(key) != 48 {
		return true, nil
	}
	charge := 75
	if sig[0] == 255 {
		charge = 750
	}
	*budget -= charge
	if *budget < 0 {
		return false, errors.New("SIG.TAPSCRIPT_BUDGET")
	}
	sigLen := shrincsSignatureLength(sig[0])
	if len(sig) != sigLen && len(sig) != sigLen+1 {
		return false, errors.New("SIG.TAPSCRIPT_ENCODING")
	}
	ht := byte(0)
	parsedSig := sig
	if len(sig) == sigLen+1 {
		ht = sig[sigLen]
		if ht == 0 {
			return false, errors.New("SIG.TAPSCRIPT_ENCODING")
		}
		if ht != 1 && ht != 2 && ht != 3 && ht != 0x81 && ht != 0x82 && ht != 0x83 {
			return false, errors.New("SIG.TAPROOT_HASHTYPE")
		}
		parsedSig = sig[:sigLen]
	}
	msg, err := tapSHRINCSSigMsg(tx, prev, idx, ht, annex, leaf, codesep)
	if err != nil {
		if err.Error() == "SIGHASH_SINGLE without output" {
			return false, errors.New("SIG.TAPROOT_SINGLE")
		}
		if err.Error() == "invalid taproot hash type" {
			return false, errors.New("SIG.TAPROOT_HASHTYPE")
		}
		return false, errors.New("SIG.TAPSCRIPT_ENCODING")
	}
	if !verifySHRINCSSignature(tagged("TapSighash", msg), parsedSig, shrincsTapscriptContext, key) {
		return false, errors.New("SIG.TAPSCRIPT_SHRINCS")
	}
	return true, nil
}

// shrincsCheckQualifies implements predicate conditions 1–3 for one
// executed check. Condition 4 (successful completion of the leaf) is enforced
// by publishing the accumulated record only at the interpreter's clean-stack end.
func shrincsCheckQualifies(ins [][]byte, pos int, op byte, key, sig []byte, verified, executed bool) bool {
	if !executed || !verified || len(key) != 48 || len(sig) == 0 || pos <= 0 || pos >= len(ins) {
		return false
	}
	if op != 0xd3 && !(op == 0xd2 && pos == len(ins)-1) {
		return false
	}
	prev := ins[pos-1]
	return len(prev) == 49 && prev[0] == 0x30 && bytes.Equal(prev[1:], key) && shrincsPredicateHashType(sig)
}

// shrincsPredicateHashType accepts only SIGHASH_DEFAULT (no suffix) and
// explicit SIGHASH_ALL (0x01), after the verifier has accepted the signature.
func shrincsPredicateHashType(sig []byte) bool {
	if len(sig) == 0 {
		return false
	}
	sz := shrincsSignatureLength(sig[0])
	if len(sig) == sz {
		return true
	}
	return len(sig) == sz+1 && sig[sz] == 0x01
}

func tapEval(script []byte, stack [][]byte, tx Tx, prev []Prevout, idx int, annex []byte, leaf []byte, budget int) error {
	return tapEvalWithSHRINCS(script, stack, tx, prev, idx, annex, leaf, budget, true)
}

func tapEvalWithSHRINCS(script []byte, stack [][]byte, tx Tx, prev []Prevout, idx int, annex []byte, leaf []byte, budget int, shrincsActive bool) error {
	return tapEvalWithSHRINCSRecord(script, stack, tx, prev, idx, annex, leaf, budget, shrincsActive, nil)
}

// tapEvalWithSHRINCSRecord optionally records the ES8 §1 authorizing predicate.
// The record is set only after the entire leaf succeeds.
func tapEvalWithSHRINCSRecord(script []byte, stack [][]byte, tx Tx, prev []Prevout, idx int, annex []byte, leaf []byte, budget int, shrincsActive bool, predicate *bool) error {
	if predicate != nil {
		*predicate = false
	}
	ins, e := parseTapScriptWithSHRINCS(script, shrincsActive)
	if e != nil {
		return e
	}
	if !shrincsActive {
		// Before activation these three opcode bytes are OP_SUCCESS210-212.
		for _, in := range ins {
			if len(in) == 1 && isTapSHRINCS(in[0]) {
				return nil
			}
		}
	}
	// BIP342 checks for OP_SUCCESSx while decoding, before initial-stack
	// resource limits and execution. The three SHRINCS opcodes replace those
	// success opcodes, so they are excluded from the unconditional-success scan.
	hasSHRINCS := false
	for _, in := range ins {
		if len(in) == 1 && isTapSHRINCS(in[0]) {
			hasSHRINCS = true
		}
		if len(in) == 1 && isTapSuccessAfterSHRINCS(in[0]) {
			return nil
		}
	}
	lim := 520
	if hasSHRINCS {
		lim = 6000
	}
	for _, x := range stack {
		if len(x) > lim {
			return errors.New("SIG.TAPSCRIPT_SIZE")
		}
	}
	if len(stack) > 1000 {
		return errors.New("SIG.TAPSCRIPT_STACK")
	}
	alt := [][]byte{}
	cond := []bool{}
	exec := func() bool {
		for _, v := range cond {
			if !v {
				return false
			}
		}
		return true
	}
	codesep := uint32(0xffffffff)
	qualifyingCheck := false

	for pos, in := range ins {
		op := in[0]
		data := in[1:]
		active := exec()
		if op == 0x65 || op == 0x66 {
			return errors.New("SIG.TAPSCRIPT_VERIF")
		}
		if isTapSuccessAfterSHRINCS(op) {
			return nil
		}
		if op == 0x63 || op == 0x64 {
			if active {
				if len(stack) == 0 {
					return errors.New("SIG.TAPSCRIPT_IF_ARGUMENT")
				}
				v := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if len(v) > 1 || (len(v) == 1 && v[0] != 1) {
					return errors.New("SIG.TAPSCRIPT_MINIMALIF")
				}
				truth := castBool(v)
				if op == 0x64 { // OP_NOTIF inverts the condition after MINIMALIF validation.
					truth = !truth
				}
				cond = append(cond, truth)
			} else {
				cond = append(cond, false)
			}
			continue
		}
		if op == 0x67 {
			if len(cond) == 0 {
				return errors.New("SIG.TAPSCRIPT_UNBALANCED")
			}
			if len(cond) > 0 {
				outer := true
				for _, v := range cond[:len(cond)-1] {
					if !v {
						outer = false
					}
				}
				if outer {
					cond[len(cond)-1] = !cond[len(cond)-1]
				}
			}
			continue
		}
		if op == 0x68 {
			if len(cond) == 0 {
				return errors.New("SIG.TAPSCRIPT_UNBALANCED")
			}
			cond = cond[:len(cond)-1]
			continue
		}
		if !active {
			continue
		}
		need := func(n int) bool { return len(stack) >= n }
		popt := func() []byte { x := stack[len(stack)-1]; stack = stack[:len(stack)-1]; return x }
		switch {
		case op == 0:
			stack = append(stack, nil)
		case op >= 1 && op <= 75 || op == 0x4c || op == 0x4d || op == 0x4e:
			if len(data) > lim {
				return errors.New("SIG.TAPSCRIPT_PUSH_SIZE")
			}
			stack = append(stack, append([]byte{}, data...))
		case op == 0x4f:
			stack = append(stack, []byte{0x81})
		case op >= 0x51 && op <= 0x60:
			stack = append(stack, []byte{op - 0x50})
		case op == 0x61: // NOP
		case op == 0x69:
			if !need(1) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			if !castBool(popt()) {
				return errors.New("SIG.TAPSCRIPT_VERIFY")
			}
		case op == 0x6a:
			return errors.New("SIG.TAPSCRIPT_RETURN")
		case op == 0x6b:
			if !need(1) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			alt = append(alt, popt())
		case op == 0x6c:
			if len(alt) == 0 {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			stack = append(stack, alt[len(alt)-1])
			alt = alt[:len(alt)-1]
		case op == 0x6e: // 2DUP
			if !need(2) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			stack = append(stack, append([]byte{}, stack[len(stack)-2]...), append([]byte{}, stack[len(stack)-1]...))
		case op == 0x6f: // 3DUP
			if !need(3) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			stack = append(stack, append([]byte{}, stack[len(stack)-3]...), append([]byte{}, stack[len(stack)-2]...), append([]byte{}, stack[len(stack)-1]...))
		case op == 0x70: // 2OVER
			if !need(4) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			stack = append(stack, append([]byte{}, stack[len(stack)-4]...), append([]byte{}, stack[len(stack)-3]...))
		case op == 0x71: // 2ROT
			if !need(6) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			n := len(stack)
			a, b := stack[n-6], stack[n-5]
			stack = append(stack[:n-6], stack[n-4:]...)
			stack = append(stack, a, b)
		case op == 0x72: // 2SWAP
			if !need(4) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			n := len(stack)
			stack[n-4], stack[n-2] = stack[n-2], stack[n-4]
			stack[n-3], stack[n-1] = stack[n-1], stack[n-3]
		case op == 0x73: // IFDUP
			if !need(1) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			if castBool(stack[len(stack)-1]) {
				stack = append(stack, append([]byte{}, stack[len(stack)-1]...))
			}
		case op == 0x74: // DEPTH
			stack = append(stack, tapPushNum(int64(len(stack))))
		case op == 0x75:
			if !need(1) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			popt()
		case op == 0x6d:
			if !need(2) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			popt()
			popt()
		case op == 0x76: // DUP
			if !need(1) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			stack = append(stack, append([]byte{}, stack[len(stack)-1]...))
		case op == 0x77: // NIP
			if !need(2) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			stack[len(stack)-2] = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
		case op == 0x78: // OVER
			if !need(2) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			stack = append(stack, append([]byte{}, stack[len(stack)-2]...))
		case op == 0x79 || op == 0x7a: // PICK / ROLL
			if !need(1) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			depth, er := tapNum(stack[len(stack)-1], 4)
			if er != nil {
				return er
			}
			stack = stack[:len(stack)-1]
			if depth < 0 || depth >= int64(len(stack)) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			at := len(stack) - 1 - int(depth)
			item := stack[at]
			if op == 0x7a {
				stack = append(stack[:at], stack[at+1:]...)
			}
			stack = append(stack, append([]byte{}, item...))
		case op == 0x7b: // ROT
			if !need(3) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			n := len(stack)
			x := stack[n-3]
			copy(stack[n-3:n-1], stack[n-2:n])
			stack[n-1] = x
		case op == 0x7c: // SWAP
			if !need(2) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			n := len(stack)
			stack[n-1], stack[n-2] = stack[n-2], stack[n-1]
		case op == 0x7d: // TUCK: x1 x2 -> x2 x1 x2
			if !need(2) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			n := len(stack)
			x1 := append([]byte{}, stack[n-2]...)
			x2 := append([]byte{}, stack[n-1]...)
			stack = append(stack[:n-2], x2, x1, append([]byte{}, x2...))
		case op == 0x82: // SIZE
			if !need(1) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			stack = append(stack, tapPushNum(int64(len(stack[len(stack)-1]))))
		case op == 0x87 || op == 0x88:
			if !need(2) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			a, b := popt(), popt()
			same := bytes.Equal(a, b)
			if op == 0x88 {
				if !same {
					return errors.New("SIG.TAPSCRIPT_EQUALVERIFY")
				}
			} else if same {
				stack = append(stack, []byte{1})
			} else {
				stack = append(stack, nil)
			}
		case op == 0x91 || op == 0x92: // NOT / 0NOTEQUAL
			if !need(1) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			v, er := tapNum(popt(), 4)
			if er != nil {
				return er
			}
			truth := v != 0
			if op == 0x91 {
				truth = !truth
			}
			if truth {
				stack = append(stack, []byte{1})
			} else {
				stack = append(stack, nil)
			}
		case op == 0x9c: // NUMEQUAL
			if !need(2) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			a, er := tapNum(popt(), 4)
			if er != nil {
				return er
			}
			b, er := tapNum(popt(), 4)
			if er != nil {
				return er
			}
			if a == b {
				stack = append(stack, []byte{1})
			} else {
				stack = append(stack, nil)
			}
		case op == 0xa8:
			if !need(1) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			h := sha256.Sum256(popt())
			stack = append(stack, h[:])
		case op == 0xab:
			codesep = uint32(pos)
		case op == 0xae || op == 0xaf:
			return errors.New("SIG.TAPSCRIPT_DISABLED")
		case op == 0xd2 || op == 0xd3 || op == 0xd4:
			isAdd := op == 0xd4
			isVerify := op == 0xd3
			needItems := 2
			if isAdd {
				needItems = 3
			}
			if !need(needItems) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			key := popt()
			var n int64
			if isAdd {
				var er error
				n, er = tapNum(popt(), 4)
				if er != nil {
					return er
				}
			}
			sig := popt()
			ok, er := tapCheckSHRINCS(sig, key, tx, prev, idx, annex, leaf, codesep, &budget)
			if er != nil {
				return er
			}
			// The previous parsed instruction must be the exact direct 48-byte
			// push consumed as this check's key; stack rearrangements do not qualify.
			if shrincsCheckQualifies(ins, pos, op, key, sig, ok, active) {
				qualifyingCheck = true
			}
			if isVerify {
				if !ok {
					return errors.New("SIG.TAPSCRIPT_CHECKSHRINCSVERIFY")
				}
			} else if isAdd {
				if ok {
					stack = append(stack, tapPushNum(n+1))
				} else {
					stack = append(stack, tapPushNum(n))
				}
			} else if ok {
				stack = append(stack, []byte{1})
			} else {
				stack = append(stack, nil)
			}
		case op == 0xac || op == 0xad || op == 0xba:
			if !need(2) {
				return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
			}
			var n int64
			var key, sig []byte
			if op == 0xba {
				// BIP342 stack order for CHECKSIGADD is [..., sig, num, pubkey].
				// The public key is the top item, followed by the numeric counter.
				if !need(3) {
					return errors.New("SIG.TAPSCRIPT_UNDERFLOW")
				}
				key = popt()
				var er error
				n, er = tapNum(popt(), 4)
				if er != nil {
					return er
				}
				sig = popt()
			} else {
				key = popt()
				sig = popt()
			}
			if len(key) == 0 {
				return errors.New("SIG.TAPSCRIPT_EMPTY_KEY")
			}
			ok := false
			if len(sig) > 0 {
				budget -= 50
				if budget < 0 {
					return errors.New("SIG.TAPSCRIPT_BUDGET")
				}
				if len(key) != 32 {
					ok = true
				} else {
					ht := byte(0)
					if len(sig) == 65 {
						ht = sig[64]
						if ht == 0 {
							return errors.New("SIG.TAPSCRIPT_ENCODING")
						}
					} else if len(sig) != 64 {
						return errors.New("SIG.TAPSCRIPT_ENCODING")
					}
					msg, er := tapSigMsg(tx, prev, idx, ht, annex, leaf, codesep)
					if er != nil {
						return errors.New("SIG.TAPSCRIPT_ENCODING")
					}
					ok = schnorrVerify(key, sig[:64], tagged("TapSighash", msg))
					if !ok {
						return errors.New("SIG.TAPSCRIPT_CHECKSIG")
					}
				}
			}
			if op == 0xad {
				if !ok {
					return errors.New("SIG.TAPSCRIPT_CHECKSIGVERIFY")
				}
			} else if op == 0xba {
				if ok {
					stack = append(stack, tapPushNum(n+1))
				} else {
					stack = append(stack, tapPushNum(n))
				}
			} else if ok {
				stack = append(stack, []byte{1})
			} else {
				stack = append(stack, nil)
			}
		default:
			return errors.New("PROTO.TAPSCRIPT_OPCODE")
		}
		if len(stack)+len(alt) > 1000 {
			return errors.New("SIG.TAPSCRIPT_STACK")
		}
	}
	if len(cond) != 0 {
		return errors.New("SIG.TAPSCRIPT_UNBALANCED")
	}
	if len(stack) != 1 || !castBool(stack[0]) {
		return errors.New("SIG.TAPSCRIPT")
	}
	if predicate != nil {
		*predicate = qualifyingCheck
	}
	return nil
}

func tapWitnessSize(w [][]byte) int {
	n := len(compact(uint64(len(w))))
	for _, x := range w {
		n += len(compact(uint64(len(x)))) + len(x)
	}
	return n
}
