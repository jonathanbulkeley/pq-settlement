package main

import (
	"bytes"
	"errors"
	"testing"
)

func TestTaprootControlBlockLength(t *testing.T) {
	_, _, e := taprootOutputKey(make([]byte, 34), []byte{0x51}, make([]byte, 32))
	if e == nil || e.Error() != "SIG.TAPROOT_CONTROL" {
		t.Fatalf("got %v", e)
	}
}
func TestTapScriptDecodePushPastEnd(t *testing.T) {
	_, e := parseTapScript([]byte{0x02, 0x01})
	if e == nil || e.Error() != "SIG.TAPSCRIPT_DECODE" {
		t.Fatalf("got %v", e)
	}
}
func TestTapScriptSuccessOpcode(t *testing.T) {
	if e := tapEval([]byte{0xbb}, nil, Tx{}, nil, 0, nil, make([]byte, 32), 50); e != nil {
		t.Fatal(e)
	}
}
func TestTapScriptCleanStackAndDrop(t *testing.T) {
	if e := tapEval([]byte{0x51, 0x75, 0x51}, nil, Tx{}, nil, 0, nil, make([]byte, 32), 50); e != nil {
		t.Fatal(e)
	}
}
func TestTapScriptRejectsUnexecutedVerif(t *testing.T) {
	e := tapEval([]byte{0x00, 0x63, 0x65, 0x68, 0x51}, nil, Tx{}, nil, 0, nil, make([]byte, 32), 50)
	if e == nil || !errors.Is(e, e) {
		t.Fatalf("expected OP_VERIF failure, got %v", e)
	}
}
func TestTapBranchOrderIndependent(t *testing.T) {
	a := bytes.Repeat([]byte{1}, 32)
	b := bytes.Repeat([]byte{2}, 32)
	if !bytes.Equal(tapBranch(a, b), tapBranch(b, a)) {
		t.Fatal("TapBranch must sort children lexicographically")
	}
}

func TestTapScriptSuccessStopsParsing(t *testing.T) {
	if e := tapEval([]byte{0xbb, 0x02, 0x01}, nil, Tx{}, nil, 0, nil, make([]byte, 32), 50); e != nil {
		t.Fatalf("OP_SUCCESS must short-circuit trailing malformed push: %v", e)
	}
}

func TestTapScriptSuccessPrecedesInitialStackLimits(t *testing.T) {
	large := bytes.Repeat([]byte{1}, 521)
	stack := [][]byte{large}
	if err := tapEval([]byte{0xbb}, stack, Tx{}, nil, 0, nil, make([]byte, 32), 50); err != nil {
		t.Fatalf("OP_SUCCESSx must succeed before initial stack limits: %v", err)
	}
}

func TestTapScriptSuccessInUnexecutedBranch(t *testing.T) {
	// The whole script is scanned before execution; the false branch does not
	// prevent OP_SUCCESSx from making the script succeed.
	if err := tapEval([]byte{0x00, 0x63, 0xbb, 0x68}, nil, Tx{}, nil, 0, nil, make([]byte, 32), 50); err != nil {
		t.Fatalf("OP_SUCCESSx in unexecuted branch must succeed: %v", err)
	}
}

func TestTapScriptCheckSigAddStackOrder(t *testing.T) {
	// CHECKSIGADD consumes [..., sig, num, pubkey]. An unknown public-key
	// length with a non-empty signature is treated as successful by BIP342.
	stack := [][]byte{{1}, nil, {2}}
	if err := tapEval([]byte{0xba}, stack, Tx{}, nil, 0, nil, make([]byte, 32), 50); err != nil {
		t.Fatalf("CHECKSIGADD stack order: %v", err)
	}
}

func TestTapScriptCheckSigAddAllowsNegativeCounter(t *testing.T) {
	// BIP342 uses a signed 4-byte CScriptNum; CHECKSIGADD does not impose
	// a non-negative counter restriction.
	stack := [][]byte{{1}, {0x8e}, {2}} // sig, -14, unknown pubkey type
	if err := tapEval([]byte{0xba}, stack, Tx{}, nil, 0, nil, make([]byte, 32), 50); err != nil {
		t.Fatalf("negative CHECKSIGADD counter: %v", err)
	}
}

func TestTapSHRINCSEnabledOpcodeSemantics(t *testing.T) {
	// Unknown non-empty key types succeed without parsing or charging the
	// signature, as specified by the forward-compatible key-type rule.
	for _, op := range []byte{0xd2, 0xd3, 0xd4} {
		var stack [][]byte
		if op == 0xd4 {
			stack = [][]byte{{1}, {7}, {9}} // sig, n, unknown key (top)
		} else if op == 0xd3 {
			stack = [][]byte{{1}, {1}, {9}} // retained true, sig, unknown key
		} else {
			stack = [][]byte{{1}, {9}} // sig, unknown key (top)
		}
		if err := tapEval([]byte{op}, stack, Tx{}, nil, 0, nil, make([]byte, 32), 100); err != nil {
			t.Fatalf("opcode %x with unknown key type: %v", op, err)
		}
	}
}

func TestTapSHRINCSKeyAndEmptySignatureRules(t *testing.T) {
	// An empty public key fails even when the signature is empty.
	if err := tapEval([]byte{0xd2}, [][]byte{nil, nil}, Tx{}, nil, 0, nil, make([]byte, 32), 100); err == nil || err.Error() != "SIG.TAPSCRIPT_EMPTY_KEY" {
		t.Fatalf("empty key: got %v", err)
	}
	// Empty signature is false for CHECKSHRINCS and fails VERIFY.
	if err := tapEval([]byte{0xd2}, [][]byte{nil, {9}}, Tx{}, nil, 0, nil, make([]byte, 32), 100); err == nil || err.Error() != "SIG.TAPSCRIPT" {
		t.Fatalf("empty CHECKSHRINCS result: got %v", err)
	}
	if err := tapEval([]byte{0xd3}, [][]byte{nil, {9}}, Tx{}, nil, 0, nil, make([]byte, 32), 100); err == nil || err.Error() != "SIG.TAPSCRIPT_CHECKSHRINCSVERIFY" {
		t.Fatalf("empty CHECKSHRINCSVERIFY: got %v", err)
	}
	// Empty signature on CHECKSHRINCSADD pushes n unchanged.
	if err := tapEval([]byte{0xd4}, [][]byte{nil, {7}, {9}}, Tx{}, nil, 0, nil, make([]byte, 32), 100); err != nil {
		t.Fatalf("empty CHECKSHRINCSADD counter: %v", err)
	}
}

func TestTapSHRINCSSignatureLengthsAndBudgets(t *testing.T) {
	if got := shrincsSignatureLength(254); got != 548 {
		t.Fatalf("minimum stateful length: %d", got)
	}
	if got := shrincsSignatureLength(0); got != 4619 {
		t.Fatalf("maximum stateful length: %d", got)
	}
	if got := shrincsSignatureLength(255); got != 5777 {
		t.Fatalf("stateless length: %d", got)
	}
	budget := 74
	if _, err := tapCheckSHRINCS(make([]byte, 548), make([]byte, 48), Tx{}, nil, 0, nil, nil, 0xffffffff, &budget); err == nil || err.Error() != "SIG.TAPSCRIPT_BUDGET" {
		t.Fatalf("stateful budget: got %v", err)
	}
	budget = 749
	stateless := make([]byte, 5777)
	stateless[0] = 255
	if _, err := tapCheckSHRINCS(stateless, make([]byte, 48), Tx{}, nil, 0, nil, nil, 0xffffffff, &budget); err == nil || err.Error() != "SIG.TAPSCRIPT_BUDGET" {
		t.Fatalf("stateless budget: got %v", err)
	}
	// Unknown key lengths are not charged and succeed without parsing.
	budget = 0
	if ok, err := tapCheckSHRINCS([]byte{0xff}, make([]byte, 32), Tx{}, nil, 0, nil, nil, 0xffffffff, &budget); err != nil || !ok || budget != 0 {
		t.Fatalf("unknown key type budget/result: ok=%v budget=%d err=%v", ok, budget, err)
	}
}

func TestTapSHRINCSLengthAndHashTypeParsing(t *testing.T) {
	budget := 100
	// Correct stateful size reaches the step-3 verifier stub; malformed sizes
	// and explicit hash type zero are rejected before the stub.
	sig := make([]byte, 548)
	sig[0] = 254
	if _, err := tapCheckSHRINCS(sig, make([]byte, 48), Tx{}, nil, 0, nil, nil, 0xffffffff, &budget); err == nil || err.Error() != "SIG.TAPSCRIPT_ENCODING" {
		t.Fatalf("valid-sized signature should reach message construction but lack tx context: %v", err)
	}
	budget = 100
	if _, err := tapCheckSHRINCS(append(append([]byte{}, sig...), 0), make([]byte, 48), Tx{}, nil, 0, nil, nil, 0xffffffff, &budget); err == nil || err.Error() != "SIG.TAPSCRIPT_ENCODING" {
		t.Fatalf("explicit hash type zero: %v", err)
	}
	budget = 100
	if _, err := tapCheckSHRINCS(sig[:547], make([]byte, 48), Tx{}, nil, 0, nil, nil, 0xffffffff, &budget); err == nil || err.Error() != "SIG.TAPSCRIPT_ENCODING" {
		t.Fatalf("short signature: %v", err)
	}
}

func TestTapSHRINCSMessageUsesKeyVersionThree(t *testing.T) {
	tx := Tx{version: 2, ins: []TxIn{{prev: make([]byte, 32), seq: 0xffffffff}}, outs: []TxOut{{value: 100, script: []byte{0x51}}}}
	prev := []Prevout{{Amount: 1000, Script: []byte{0x51, 0x20}}}
	leaf := bytes.Repeat([]byte{0x42}, 32)
	m, err := tapSHRINCSSigMsg(tx, prev, 0, 0, nil, leaf, 0xffffffff)
	if err != nil {
		t.Fatal(err)
	}
	if len(m) < 5 || m[len(m)-5] != 0x03 {
		t.Fatalf("SHRINCS key_version missing: tail=%x", m[len(m)-5:])
	}
	bip342, err := tapSigMsg(tx, prev, 0, 0, nil, leaf, 0xffffffff)
	if err != nil {
		t.Fatal(err)
	}
	if bip342[len(bip342)-5] != 0x00 {
		t.Fatalf("BIP342 key_version changed: tail=%x", bip342[len(bip342)-5:])
	}
	if bytes.Equal(m, bip342) {
		t.Fatal("SHRINCS and BIP342 signature messages must be domain-separated")
	}
}

func TestTapSHRINCSRaisesElementLimitOnlyWhenOpcodeAppears(t *testing.T) {
	large := bytes.Repeat([]byte{7}, 600)
	// SHRINCS in an unexecuted branch still activates the 6,000-byte limit.
	scriptWith := []byte{0x00, 0x63, 0xd2, 0x68, 0x75, 0x51}
	if err := tapEval(scriptWith, [][]byte{large}, Tx{}, nil, 0, nil, make([]byte, 32), 100); err != nil {
		t.Fatalf("unexecuted SHRINCS must raise initial element limit: %v", err)
	}
	if err := tapEval([]byte{0x75, 0x51}, [][]byte{large}, Tx{}, nil, 0, nil, make([]byte, 32), 100); err == nil || err.Error() != "SIG.TAPSCRIPT_SIZE" {
		t.Fatalf("plain tapscript must retain 520-byte limit: %v", err)
	}
	// A 6,000-byte push is allowed; a 6,001-byte push is not.
	push := func(n int) []byte {
		out := []byte{0x00, 0x63, 0xd2, 0x68, 0x4d, byte(n), byte(n >> 8)}
		out = append(out, bytes.Repeat([]byte{1}, n)...)
		out = append(out, 0x75, 0x51)
		return out
	}
	if err := tapEval(push(6000), nil, Tx{}, nil, 0, nil, make([]byte, 32), 100); err != nil {
		t.Fatalf("6,000-byte push: %v", err)
	}
	if err := tapEval(push(6001), nil, Tx{}, nil, 0, nil, make([]byte, 32), 100); err == nil || err.Error() != "SIG.TAPSCRIPT_PUSH_SIZE" {
		t.Fatalf("6,001-byte push: %v", err)
	}
}

func TestTapSHRINCSUndefinedSuccessStillShortCircuits(t *testing.T) {
	// d2 is now defined, but the next undefined OP_SUCCESSx remains an
	// unconditional success even if it is in an unexecuted branch.
	script := []byte{0x00, 0x63, 0xd2, 0x68, 0xbb}
	if err := tapEval(script, [][]byte{bytes.Repeat([]byte{1}, 7000)}, Tx{}, nil, 0, nil, make([]byte, 32), 0); err != nil {
		t.Fatalf("undefined OP_SUCCESSx must still short-circuit: %v", err)
	}
}

func TestTapSHRINCSOpcodesRemainOPSuccessBeforeActivation(t *testing.T) {
	for _, op := range []byte{0xd2, 0xd3, 0xd4} {
		// An oversized stack and an invalid trailing push are both bypassed
		// because pre-fork BIP342 treats these opcode bytes as OP_SUCCESSx.
		script := []byte{op, 0x4c}
		if err := tapEvalWithSHRINCS(script, [][]byte{bytes.Repeat([]byte{1}, 7000)}, Tx{}, nil, 0, nil, make([]byte, 32), 0, false); err != nil {
			t.Fatalf("pre-fork opcode %x: %v", op, err)
		}
	}
}

func TestTapSHRINCSVerifierStatefulPathAndStatelessStub(t *testing.T) {
	tx := Tx{version: 2, ins: []TxIn{{prev: make([]byte, 32), seq: 0xffffffff}}, outs: []TxOut{{value: 100, script: []byte{0x51}}}}
	prev := []Prevout{{Amount: 1000, Script: []byte{0x51, 0x20}}}
	sig := make([]byte, 548)
	sig[0] = 254
	budget := 100
	ok, err := tapCheckSHRINCS(sig, make([]byte, 48), tx, prev, 0, nil, make([]byte, 32), 0xffffffff, &budget)
	if ok || err == nil || err.Error() != "SIG.TAPSCRIPT_SHRINCS" {
		t.Fatalf("step-3 verifier stub: ok=%v err=%v", ok, err)
	}
	if budget != 25 {
		t.Fatalf("stateful signature should charge 75, remaining budget %d", budget)
	}
	if verifySHRINCSSignature(nil, nil, shrincsTapscriptContext, nil) {
		t.Fatal("verifier must reject an empty signature")
	}
	stateless := make([]byte, 5777)
	stateless[0] = 255
	if verifySHRINCSSignature(nil, stateless, shrincsTapscriptContext, make([]byte, 48)) {
		t.Fatal("indicator 255 must remain rejected until step 3c")
	}
}
