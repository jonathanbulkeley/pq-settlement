package main

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

func p2wshTestEval(script []byte, stack ...[]byte) error {
	_, err := evalWitnessScript(script, stack, Tx{}, []Prevout{{Amount: 1000}}, 0)
	return err
}

func requireP2WSHReason(t *testing.T, want string, err error) {
	t.Helper()
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("want %s, got %v", want, err)
	}
}

func p2wshSpend(script []byte, witness ...[]byte) error {
	h := sha256.Sum256(script)
	spk := append([]byte{0x00, 0x20}, h[:]...)
	wit := append([][]byte{}, witness...)
	wit = append(wit, script)
	tx := Tx{ins: []TxIn{{wit: wit}}}
	return verifyECInput(tx, []Prevout{{Amount: 1000, Script: spk}}, 0)
}

func TestP2WSHRevision86LimitsAndStaticParsing(t *testing.T) {
	requireP2WSHReason(t, "SIG.P2WSH_ITEM_SIZE", p2wshTestEval([]byte{0x51}, bytes.Repeat([]byte{1}, 521)))
	requireP2WSHReason(t, "SIG.P2WSH_SCRIPT_SIZE", p2wshTestEval(make([]byte, 10001)))

	// Direct pushes and all PUSHDATA forms are decoded even in inactive branches.
	for name, script := range map[string][]byte{
		"direct":    {0x02, 0x01},
		"pushdata1": {0x4c},
		"pushdata2": {0x4d, 0x01},
		"pushdata4": {0x4e, 0x01, 0x00, 0x00},
	} {
		t.Run("past_end_unexecuted_"+name, func(t *testing.T) {
			wrapped := append([]byte{0x00, 0x63}, script...)
			requireP2WSHReason(t, "SIG.P2WSH_PUSH_PAST_END", p2wshTestEval(wrapped))
		})
	}
	push521 := append([]byte{0x4d, 0x09, 0x02}, bytes.Repeat([]byte{0x01}, 521)...)
	wrappedPush521 := append([]byte{0x00, 0x63}, push521...)
	requireP2WSHReason(t, "SIG.P2WSH_PUSH_SIZE", p2wshTestEval(wrappedPush521))
	requireP2WSHReason(t, "SIG.P2WSH_OP_COUNT", p2wshTestEval(bytes.Repeat([]byte{0x61}, 202)))
	requireP2WSHReason(t, "SIG.P2WSH_STACK_SIZE", p2wshTestEval(bytes.Repeat([]byte{0x51}, 1001)))
	// CHECKMULTISIG contributes its executed key count to the 201-op limit.
	msStack := [][]byte{{}} // dummy
	for i := 0; i < 20; i++ {
		msStack = append(msStack, []byte{})
	} // signatures
	msStack = append(msStack, []byte{}) // m = 0
	for i := 0; i < 20; i++ {
		msStack = append(msStack, []byte{})
	} // pubkeys
	msStack = append(msStack, []byte{20}) // n = 20
	for i := 0; i < 380; i++ {
		msStack = append(msStack, []byte{})
	}
	dynamicCountScript := append(bytes.Repeat([]byte{0x88}, 190), 0xae)
	requireP2WSHReason(t, "SIG.P2WSH_OP_COUNT", p2wshTestEval(dynamicCountScript, msStack...))
	// OP_VERIF, OP_VERNOTIF and all fifteen disabled opcodes fail even
	// when placed in a branch that would not execute.
	disabled := []byte{0x65, 0x66, 0x7e, 0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x8d, 0x8e, 0x95, 0x96, 0x97, 0x98, 0x99}
	for _, op := range disabled {
		script := []byte{0x00, 0x63, op, 0x68, 0x51}
		requireP2WSHReason(t, "SIG.P2WSH_DISABLED_OPCODE", p2wshTestEval(script))
	}
	requireP2WSHReason(t, "SIG.P2WSH_BAD_OPCODE", p2wshTestEval([]byte{0xd2}))
	requireP2WSHReason(t, "PROTO.P2WSH_OPCODE", p2wshTestEval([]byte{0x61}))
}

func TestP2WSHRevision86ExecutionReasons(t *testing.T) {
	requireP2WSHReason(t, "SIG.P2WSH_IF_ARGUMENT", p2wshTestEval([]byte{0x63, 0x68}))
	requireP2WSHReason(t, "SIG.P2WSH_UNBALANCED_CONDITIONAL", p2wshTestEval([]byte{0x67}))
	requireP2WSHReason(t, "SIG.P2WSH_UNBALANCED_CONDITIONAL", p2wshTestEval([]byte{0x63, 0x51}, []byte{1}))
	requireP2WSHReason(t, "SIG.P2WSH_UNDERFLOW", p2wshTestEval([]byte{0x75}))
	requireP2WSHReason(t, "SIG.P2WSH_EQUALVERIFY", p2wshTestEval([]byte{0x88}, []byte{1}, []byte{2}))
	requireP2WSHReason(t, "SIG.P2WSH_NUM_SIZE", p2wshTestEval([]byte{0xae}, []byte{1, 0, 0, 0, 0}))
	requireP2WSHReason(t, "SIG.P2WSH_PUBKEY_COUNT", p2wshTestEval([]byte{0xae}, []byte{21}))
	requireP2WSHReason(t, "SIG.P2WSH_SIG_COUNT", p2wshTestEval([]byte{0xae}, []byte{}, []byte{1}, []byte{1}, []byte{2}, bytes.Repeat([]byte{2}, 33), []byte{1}))
	requireP2WSHReason(t, "SIG.P2WSH_NULLDUMMY", p2wshTestEval([]byte{0xae}, []byte{1}, []byte{}, []byte{}))
}

func TestP2WSHRevision86WitnessAndCleanStackReasons(t *testing.T) {
	requireP2WSHReason(t, "SIG.P2WSH_WITNESS", verifyECInput(Tx{ins: []TxIn{{}}}, []Prevout{{Script: append([]byte{0, 32}, make([]byte, 32)...)}}, 0))
	script := []byte{0x51}
	wrong := append([]byte{0, 32}, make([]byte, 32)...)
	tx := Tx{ins: []TxIn{{wit: [][]byte{script}}}}
	requireP2WSHReason(t, "SIG.P2WSH_SCRIPT", verifyECInput(tx, []Prevout{{Amount: 1000, Script: wrong}}, 0))
	requireP2WSHReason(t, "SIG.P2WSH", p2wshSpend([]byte{0x00}))
	requireP2WSHReason(t, "SIG.P2WSH", p2wshSpend([]byte{0x51, 0x51}))
}
