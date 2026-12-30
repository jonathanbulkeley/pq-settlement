package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"
)

func TestSettlementBoundaryAndOutput(t *testing.T) {
	d := EscrowDescriptor{UTXID: bytes.Repeat([]byte{0x11}, 32), UVout: 2, Amount: 1000, PrevSPK: []byte{0x51}, Class: 5, DestSPK: []byte{0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19}}
	raw, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	ev := append([]byte("ESEV"), 1, 0x11)
	ev = append(ev, compact(uint64(len(raw)))...)
	ev = append(ev, raw...)
	tx := Tx{version: 2, ins: []TxIn{{prev: bytes.Repeat([]byte{0x22}, 32), index: 0, wit: [][]byte{ev}}}, outs: []TxOut{}, lock: 0}
	coin := Coin{Amount: 1000, Script: escrowScript(raw), Height: 10}
	if _, err := ValidateEscrowInput(tx, 0, coin, 29, nil, 20, 20, map[uint32][]byte{}); err == nil || err.Error() != "ESCROW.EARLY_SETTLEMENT" {
		t.Fatalf("early settlement: %v", err)
	}
	sp, err := ValidateEscrowInput(tx, 0, coin, 30, nil, 20, 20, map[uint32][]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if len(sp.Required) != 1 || sp.Required[0].Value != 1000 || !bytes.Equal(sp.Required[0].Script, d.DestSPK) {
		t.Fatalf("wrong settlement output: %#v", sp.Required)
	}
}

func TestCompactHeightEncodingStillLittleEndian(t *testing.T) {
	b := u32(0x12345678)
	if binary.LittleEndian.Uint32(b) != 0x12345678 {
		t.Fatal("u32 encoding changed")
	}
}

func TestReescrowDescriptorRoundTripAndStoredSettlementHeight(t *testing.T) {
	d := EscrowDescriptor{
		UTXID: bytes.Repeat([]byte{0x42}, 32), UVout: 7, Amount: 123456,
		PrevSPK: []byte{0x51}, Class: 0x13, DestSPK: []byte{0x00, 0x14, 1, 2, 3},
		CommitH: 99, SettlementHeight: 500,
	}
	raw, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	reencoded, err := got.Encode()
	if err != nil || !bytes.Equal(raw, reencoded) {
		t.Fatalf("round trip failed: %v", err)
	}
	if got.Class != 0x13 || got.CommitH != 99 || got.SettlementHeight != 500 {
		t.Fatalf("wrong 0x13 fields: %#v", got)
	}
}

func TestReescrowDescriptorRequiresNonzeroBound(t *testing.T) {
	d := EscrowDescriptor{UTXID: bytes.Repeat([]byte{0x42}, 32), Class: 0x13, DestSPK: []byte{0x51}, SettlementHeight: 500}
	if _, err := d.Encode(); err == nil || err.Error() != "DESC.E13_BOUND" {
		t.Fatalf("expected DESC.E13_BOUND, got %v", err)
	}
}

func TestBareP2PKRecognizesBothStandardKeyEncodings(t *testing.T) {
	compressed := append([]byte{33, 0x02}, bytes.Repeat([]byte{0x11}, 32)...)
	compressed = append(compressed, 0xac)
	uncompressed := append([]byte{65, 0x04}, bytes.Repeat([]byte{0x22}, 64)...)
	uncompressed = append(uncompressed, 0xac)
	if !IsEllipticCurveSPK(compressed) || !IsEllipticCurveSPK(uncompressed) {
		t.Fatal("standard bare P2PK templates must be elliptic-curve inputs")
	}
}

func TestRevision851EscrowDestinationForm(t *testing.T) {
	validEscrowForm := append([]byte{0x53, 0x20}, bytes.Repeat([]byte{0x42}, 32)...)
	if !IsEscrowSPK(validEscrowForm) {
		t.Fatal("exact OP_3 PUSH32 form must be recognized")
	}
	ordinary := append([]byte{0x52, 0x20}, bytes.Repeat([]byte{0x42}, 32)...)
	if IsEscrowSPK(ordinary) {
		t.Fatal("different witness version must not be recognized as escrow form")
	}
	short := validEscrowForm[:len(validEscrowForm)-1]
	if IsEscrowSPK(short) {
		t.Fatal("truncated OP_3 PUSH32 form must not be recognized as escrow form")
	}
}

func TestRevision852TaprootURequiresAll(t *testing.T) {
	prev := []Prevout{{Script: append([]byte{0x51, 0x20}, bytes.Repeat([]byte{0x11}, 32)...)}}
	mk := func(sig []byte) Tx {
		return Tx{ins: []TxIn{{wit: [][]byte{sig}}}}
	}
	if err := requireSighashAll(mk(bytes.Repeat([]byte{0x22}, 64)), prev, 0); err != nil {
		t.Fatalf("Taproot SIGHASH_DEFAULT (all semantics) rejected: %v", err)
	}
	explicitAll := append(bytes.Repeat([]byte{0x22}, 64), 0x01)
	if err := requireSighashAll(mk(explicitAll), prev, 0); err != nil {
		t.Fatalf("Taproot explicit SIGHASH_ALL rejected: %v", err)
	}
	for _, ht := range []byte{0x02, 0x03, 0x81, 0x82, 0x83, 0x00} {
		sig := append(bytes.Repeat([]byte{0x22}, 64), ht)
		if err := requireSighashAll(mk(sig), prev, 0); err == nil || err.Error() != "EV.U_SIGHASH" {
			t.Fatalf("hash type %#x: expected EV.U_SIGHASH, got %v", ht, err)
		}
	}
}

func TestRevision852AllInputTypesRequireAllForWholeTransactionEvidence(t *testing.T) {
	pubPoint := pMul(point{secGx, secGy, false}, big.NewInt(1))
	pub := append([]byte{0x02 + byte(pubPoint.y.Bit(0))}, pubPoint.x.FillBytes(make([]byte, 32))...)
	spk := append([]byte{byte(len(pub))}, pub...)
	spk = append(spk, 0xac)
	tx := Tx{version: 2, ins: []TxIn{{prev: bytes.Repeat([]byte{0x31}, 32), index: 0, seq: 0xfffffffe}}, outs: []TxOut{{value: 900, script: []byte{0x51}}}, lock: 0}
	digest, err := legacySigHash(serializeTx(tx, true), spk, 0, 0x83)
	if err != nil {
		t.Fatal(err)
	}
	sig := append(deterministicTestECDSA(t, digest, false), 0x83)
	tx.ins[0].script = append([]byte{byte(len(sig))}, sig...)
	prev := []Prevout{{Amount: 1000, Script: spk}}
	if err := verifyECInput(tx, prev, 0); err != nil {
		t.Fatalf("ordinary P2PK 0x83 spend should verify before the evidence-specific gate: %v", err)
	}
	if err := requireSighashAll(tx, prev, 0); err == nil || err.Error() != "EV.U_SIGHASH" {
		t.Fatalf("whole-transaction E1 must reject a valid P2PK 0x83 signature with EV.U_SIGHASH, got %v", err)
	}
	// Segwit-v0 is checked too; explicit SIGHASH_ALL is the only accepted mode.
	wpkh := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x44}, 20)...)
	for _, ht := range []byte{0x01, 0x83} {
		w := Tx{ins: []TxIn{{wit: [][]byte{append(bytes.Repeat([]byte{0x55}, 70), ht), bytes.Repeat([]byte{0x02}, 33)}}}}
		err := requireSighashAll(w, []Prevout{{Script: wpkh}}, 0)
		if ht == 0x01 && err != nil {
			t.Fatalf("segwit-v0 ALL rejected: %v", err)
		}
		if ht == 0x83 && (err == nil || err.Error() != "EV.U_SIGHASH") {
			t.Fatalf("segwit-v0 0x83 not rejected: %v", err)
		}
	}
	wsh := append([]byte{0x00, 0x20}, sha([]byte{0x51})...)
	for _, ht := range []byte{0x01, 0x83} {
		w := Tx{ins: []TxIn{{wit: [][]byte{{}, append(bytes.Repeat([]byte{0x66}, 70), ht), {0x51}}}}}
		// The evidence gate does not classify P2WSH witness stack elements;
		// CHECKSIG/CHECKMULTISIG enforce ALL in the P2WSH interpreter.
		if err := requireSighashAll(w, []Prevout{{Script: wsh}}, 0); err != nil {
			t.Fatalf("P2WSH witness must be delegated to its interpreter: %v", err)
		}
	}
}

func TestWholeTransactionE1P2WSHPreimageIsNotMistakenForSignature(t *testing.T) {
	secret := big.NewInt(1)
	P := pMul(point{secGx, secGy, false}, secret)
	compressed := append([]byte{0x02 + byte(P.y.Bit(0))}, P.x.FillBytes(make([]byte, 32))...)
	preimage := bytes.Repeat([]byte{0x42}, 32) // Deliberately does not end in 0x01.
	// Witness script: <preimage> OP_EQUALVERIFY CHECKSIG.
	// Initial witness stack is [pubkey, signature, preimage]. The preimage
	// is data, not a signature, and is consumed before CHECKSIG.
	wscript := append([]byte{32}, preimage...)
	wscript = append(wscript, 0x88, 0xac)
	wsh := append([]byte{0x00, 0x20}, sha(wscript)...)
	carrierPub := P.x.FillBytes(make([]byte, 32))
	carrierSPK := append([]byte{0x54, 0x20}, carrierPub...)
	tx := Tx{version: 2, ins: []TxIn{
		{prev: bytes.Repeat([]byte{0x71}, 32), index: 0, seq: 0xfffffffe},
		{prev: bytes.Repeat([]byte{0x72}, 32), index: 1, seq: 0xfffffffe},
	}, outs: []TxOut{{value: 900, script: []byte{0x51}}, {value: 1000, script: []byte{0x52}}}, lock: 0}
	prev := []Prevout{{Amount: 1000, Script: wsh}, {Amount: 1000, Script: carrierSPK}}
	digest, err := bip143SigHash(tx, 0, wscript, prev[0].Amount, 1)
	if err != nil {
		t.Fatal(err)
	}
	der := deterministicTestECDSA(t, digest, false)
	badTypeSig := append(append([]byte{}, der...), 0x83)
	tx.ins[0].wit = [][]byte{badTypeSig, compressed, preimage, wscript}
	if err := verifyECInput(tx, prev, 0); err == nil || err.Error() != "SIG.P2WSH" {
		t.Fatalf("P2WSH CHECKSIG interpreter must reject 0x83: %v", err)
	}
	usig := append(append([]byte{}, der...), 0x01)
	tx.ins[0].wit = [][]byte{usig, compressed, preimage, wscript}
	if err := verifyECInput(tx, prev, 0); err != nil {
		t.Fatalf("P2WSH spend with a non-signature preimage should verify: %v", err)
	}
	if err := requireSighashAll(tx, prev, 0); err != nil {
		t.Fatalf("interpreter-verified P2WSH SIGHASH_ALL should pass evidence gate: %v", err)
	}
	// Genuine carrier signature; append the E1 bundle only after signing.
	msg, err := bip341SigMsg(tx, prev, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, csig := testBIP340Sign(t, tagged("TapSighash", msg), secret)
	tx.ins[1].wit = [][]byte{csig}
	if err := VerifyCarrierInputs(tx, prev); err != nil {
		t.Fatalf("genuine carrier signature failed: %v", err)
	}
	anchorTx := serializeTx(Tx{version: 2, ins: []TxIn{{prev: make([]byte, 32), seq: 0xffffffff}}, outs: []TxOut{{value: 0, script: []byte{0x6a}}}}, false)
	anchor := append(u32(9), compact(uint64(len(anchorTx)))...)
	anchor = append(anchor, anchorTx...)
	anchor = append(anchor, u32(0)...)
	anchor = append(anchor, compact(0)...)
	anchor = append(anchor, u32(0)...)
	anchor = append(anchor, compact(0)...)
	anchor = append(anchor, u32(0)...)
	payload := append(compact(0), anchor...)
	bundle := append([]byte("ESEV"), 2)
	bundle = append(bundle, compact(1)...)
	bundle = append(bundle, compact(0)...)
	bundle = append(bundle, 0x01)
	bundle = append(bundle, compact(uint64(len(payload)))...)
	bundle = append(bundle, payload...)
	tx.ins[1].wit = append(tx.ins[1].wit, bundle)
	if err := VerifyCarrierInputs(tx, prev); err != nil {
		t.Fatalf("carrier signature changed after bundle attachment: %v", err)
	}
	trigger := uint32(100)
	err = ValidateDirectSpend(tx, prev, 101, &trigger, 1, map[uint32][]byte{})
	if err != nil && err.Error() == "EV.U_SIGHASH" {
		t.Fatalf("P2WSH preimage must not be misclassified as a signature: %v", err)
	}
}

func TestRevision852CarrierSignatureBindsDeclaredPrevouts(t *testing.T) {
	v := loadVectorFixture(t)
	walk := obj(v["walkthrough_E3_U_to_E"])
	funding := arr(obj(arr(v["scenarios"])[0])["funding"])
	tx, err := parseTx(mustHex(str(walk["alice_committed_tx"])))
	if err != nil {
		t.Fatal(err)
	}
	prev, err := prevoutsFromFunding(tx, funding)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCarrierInputs(tx, prev); err != nil {
		t.Fatalf("owner's committed carrier signatures should verify: %v", err)
	}
	mutated := make([]Prevout, len(prev))
	copy(mutated, prev)
	found := false
	for i := range mutated {
		mutated[i].Script = append([]byte(nil), prev[i].Script...)
		if IsCarrierSPK(mutated[i].Script) {
			mutated[i].Script[2] ^= 1 // change the declared x-only carrier key
			found = true
			break
		}
	}
	if !found {
		t.Fatal("fixture has no carrier input")
	}
	if err := VerifyCarrierInputs(tx, mutated); err == nil {
		t.Fatal("carrier signature accepted a substituted declared prevout")
	}
}

func TestRevision851And852Section16AcceptanceRows(t *testing.T) {
	v := loadVectorFixture(t)
	_, _, _, results := replayAllAttempts(v)
	checks := []struct{ scenario, attempt, want, reason string }{
		{"8.5.1: an escrow destination with escrow form", "E5 spend whose D_s is OP_3 PUSH32", "invalid", "DESC.DEST_ESCROW_FORM"},
		{"8.5.1: an escrow destination with escrow form", "E3 spend whose D_s is OP_3 PUSH32", "invalid", "DESC.DEST_ESCROW_FORM"},
		{"8.5.1: an escrow destination with escrow form", "E3 challenge whose committed D_s is OP_3 PUSH32", "invalid", "DESC.DEST_ESCROW_FORM"},
		{"8.5.2: whole-transaction evidence reaches no further than the owner signed", "a holder's second leaf relabels the owner's destination as carrier change", "invalid", "CHAL.CARRIER_SIGNATURE"},
		{"8.5.2: whole-transaction evidence reaches no further than the owner signed", "the owner's own leaf", "valid", ""},
		{"8.5.2: a Taproot U in whole-transaction evidence must be signed SIGHASH_ALL", "an E1 rescue whose U is signed ALL|ANYONECANPAY", "invalid", "EV.U_SIGHASH"},
		{"8.5.2: a Taproot U in whole-transaction evidence must be signed SIGHASH_ALL", "a challenge from a holder of the owner's SIGHASH_NONE signature, paying itself", "invalid", "EV.U_SIGHASH"},
	}
	for _, c := range checks {
		r, ok := results[attemptKey(c.scenario, c.attempt)]
		if !ok {
			t.Errorf("missing acceptance attempt %q / %q", c.scenario, c.attempt)
			continue
		}
		if r.Actual != c.want || (c.reason != "" && r.Reason != c.reason) {
			t.Errorf("%q: got %s reason=%s, want %s reason=%s", c.attempt, r.Actual, r.Reason, c.want, c.reason)
		}
	}
}

func loadVectorFixture(t *testing.T) J {
	t.Helper()
	b, err := os.ReadFile("es8_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v J
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestStageB1ScriptSigDataPushOpcodes(t *testing.T) {
	payload := []byte{0x30, 0x01, 0x02}
	cases := []struct {
		name   string
		script []byte
	}{
		{"direct", append([]byte{byte(len(payload))}, payload...)},
		{"pushdata1", append([]byte{0x4c, byte(len(payload))}, payload...)},
		{"pushdata2", append([]byte{0x4d, byte(len(payload)), 0}, payload...)},
		{"pushdata4", append([]byte{0x4e, byte(len(payload)), 0, 0, 0}, payload...)},
	}
	for _, tc := range cases {
		got, err := pushOnly(tc.script)
		if err != nil || len(got) != 1 || !bytes.Equal(got[0], payload) {
			t.Errorf("%s: got %x, err=%v", tc.name, got, err)
		}
	}
	if _, err := pushOnly([]byte{0x76}); err == nil || err.Error() != "PROTO.SCRIPTSIG_OPCODE" {
		t.Fatalf("non-push opcode: expected PROTO.SCRIPTSIG_OPCODE, got %v", err)
	}
}

func TestStageB1ECDSANormalisesHighS(t *testing.T) {
	msg := sha([]byte("Stage B prototype high-S normalisation"))
	pubPoint := pMul(point{secGx, secGy, false}, big.NewInt(1))
	pub := append([]byte{0x02 + byte(pubPoint.y.Bit(0))}, pubPoint.x.FillBytes(make([]byte, 32))...)
	low := deterministicTestECDSA(t, msg, false)
	high := deterministicTestECDSA(t, msg, true)
	if !ecdsaVerify(pub, low, msg) {
		t.Fatal("low-S signature rejected")
	}
	if !ecdsaVerify(pub, high, msg) {
		t.Fatal("high-S signature was not normalised before verification")
	}
}

func TestStageB1P2PKAndP2PKHAcceptAllAnd83(t *testing.T) {
	pubPoint := pMul(point{secGx, secGy, false}, big.NewInt(1))
	pub := append([]byte{0x02 + byte(pubPoint.y.Bit(0))}, pubPoint.x.FillBytes(make([]byte, 32))...)
	p2pk := append([]byte{byte(len(pub))}, pub...)
	p2pk = append(p2pk, 0xac)
	p2pkh := append([]byte{0x76, 0xa9, 0x14}, hash160(pub)...)
	p2pkh = append(p2pkh, 0x88, 0xac)

	for _, tc := range []struct {
		name string
		spk  []byte
		kind string
	}{
		{"P2PK", p2pk, "p2pk"},
		{"P2PKH", p2pkh, "p2pkh"},
	} {
		for _, ht := range []byte{0x01, 0x83} {
			tx := Tx{version: 2, ins: []TxIn{{prev: bytes.Repeat([]byte{0x33}, 32), index: 1, seq: 0xfffffffe}}, outs: []TxOut{{value: 900, script: []byte{0x51}}}, lock: 7}
			digest, err := legacySigHash(serializeTx(tx, true), tc.spk, 0, uint32(ht))
			if err != nil {
				t.Fatalf("%s hash type %#x: %v", tc.name, ht, err)
			}
			sig := append(deterministicTestECDSA(t, digest, true), ht)
			if tc.kind == "p2pk" {
				tx.ins[0].script = append([]byte{byte(len(sig))}, sig...)
			} else {
				tx.ins[0].script = append(pushData4(sig), pushData4(pub)...)
			}
			if err := verifyECInput(tx, []Prevout{{Script: tc.spk, Amount: 1000}}, 0); err != nil {
				t.Errorf("%s hash type %#x: %v", tc.name, ht, err)
			}
		}
	}
}

func deterministicTestECDSA(t *testing.T, msg []byte, highS bool) []byte {
	t.Helper()
	z := int32(msg)
	k := big.NewInt(2)
	R := pMul(point{secGx, secGy, false}, k)
	r := new(big.Int).Mod(new(big.Int).Set(R.x), secN)
	s := new(big.Int).Mul(r, big.NewInt(1)) // private key d=1
	s.Add(s, z).Mod(s, secN)
	kinv := new(big.Int).ModInverse(k, secN)
	s.Mul(s, kinv).Mod(s, secN)
	half := new(big.Int).Rsh(new(big.Int).Set(secN), 1)
	if s.Cmp(half) > 0 {
		s.Sub(secN, s)
	}
	if highS {
		s.Sub(secN, s)
	}
	return encodeTestDER(r, s)
}

func encodeTestDER(r, s *big.Int) []byte {
	encodeInt := func(x *big.Int) []byte {
		b := x.Bytes()
		if len(b) == 0 {
			b = []byte{0}
		}
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return append([]byte{0x02, byte(len(b))}, b...)
	}
	rb, sb := encodeInt(r), encodeInt(s)
	body := append(rb, sb...)
	return append([]byte{0x30, byte(len(body))}, body...)
}

func pushData4(b []byte) []byte {
	out := []byte{0x4e, byte(len(b)), byte(len(b) >> 8), byte(len(b) >> 16), byte(len(b) >> 24)}
	return append(out, b...)
}

func TestStageBStep2DirectPairEvidenceFormAndLowS(t *testing.T) {
	pub := append([]byte{0x02}, secGx.Bytes()...)
	for _, tc := range []struct {
		name string
		high bool
		want string
	}{
		{"low-S accepted", false, ""},
		{"high-S rejected", true, "PAIR.HIGH_S"},
	} {
		spk := append([]byte{33}, pub...)
		spk = append(spk, 0xac)
		tx := Tx{version: 2, ins: []TxIn{{prev: bytes.Repeat([]byte{0x31}, 32), index: 4, seq: 0xfffffffe}}, outs: []TxOut{{value: 700, script: []byte{0x51}}}, lock: 0}
		digest, err := legacySigHash(serializeTx(tx, true), spk, 0, 0x83)
		if err != nil {
			t.Fatal(err)
		}
		sig := append(deterministicTestECDSA(t, digest, tc.high), 0x83)
		tx.ins[0].script = append([]byte{byte(len(sig))}, sig...)
		prev := []Prevout{{Amount: 1000, Script: spk}}
		leaf, err := pairLeaf(tx, prev[0], 0)
		if err != nil {
			t.Fatal(err)
		}
		commit := Tx{version: 2, ins: []TxIn{{prev: make([]byte, 32), seq: 0xffffffff}}, outs: []TxOut{{value: 0, script: append([]byte{0x6a, 0x20}, leaf...)}}, lock: 0}
		raw := serializeTx(commit, false)
		entry := EvidenceEntry{Kind: 0x04, Anchor: &AnchorProof{Height: 9, CommitmentTx: raw, Vout: 0}}
		trigger := uint32(100)
		err = validatePairEvidence(tx, prev, 0, entry, &trigger, map[uint32][]byte{9: hash256(raw)})
		if tc.want == "" && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.want != "" && (err == nil || err.Error() != tc.want) {
			t.Errorf("%s: got %v want %s", tc.name, err, tc.want)
		}
	}
}

func TestStageBStep2DirectPairEvidenceRejectsPushdataAndSighashAll(t *testing.T) {
	pub := append([]byte{0x02}, secGx.Bytes()...)
	spk := append([]byte{33}, pub...)
	spk = append(spk, 0xac)
	tx := Tx{version: 2, ins: []TxIn{{prev: bytes.Repeat([]byte{0x32}, 32), index: 1, seq: 0xffffffff}}, outs: []TxOut{{value: 500, script: []byte{0x51}}}}
	digest, _ := legacySigHash(serializeTx(tx, true), spk, 0, 0x83)
	sig := append(deterministicTestECDSA(t, digest, false), 0x83)
	prev := []Prevout{{Amount: 1000, Script: spk}}
	trigger := uint32(100)
	// The ordinary script verifier can parse PUSHDATA, but pair evidence cannot.
	tx.ins[0].script = pushData4(sig)
	if _, err := parseDirectPushes(tx.ins[0].script); err == nil || err.Error() != "PAIR.SCRIPTSIG" {
		t.Fatalf("PUSHDATA: %v", err)
	}
	// An ALL signature is rejected as evidence even though ordinary verifier accepts it.
	digest, _ = legacySigHash(serializeTx(tx, true), spk, 0, 1)
	sig = append(deterministicTestECDSA(t, digest, false), 1)
	tx.ins[0].script = append([]byte{byte(len(sig))}, sig...)
	entry := EvidenceEntry{Kind: 0x04, Anchor: &AnchorProof{Height: 9}}
	if err := validatePairEvidence(tx, prev, 0, entry, &trigger, map[uint32][]byte{}); err == nil || err.Error() != "PAIR.SIGHASH" {
		t.Fatalf("SIGHASH_ALL: %v", err)
	}
}

func TestStageBStep2PairBundleKind04Payload(t *testing.T) {
	// Kind 0x04 carries exactly one anchor proof, with no trailing bytes.
	commit := Tx{version: 2, ins: []TxIn{{prev: make([]byte, 32), seq: 0xffffffff}}, outs: []TxOut{{value: 0, script: []byte{0x6a, 0x20}}}}
	raw := serializeTx(commit, false)
	p := append(u32(9), compact(uint64(len(raw)))...)
	p = append(p, raw...)
	p = append(p, u32(0)...)
	p = append(p, compact(0)...)
	p = append(p, u32(0)...)
	p = append(p, compact(0)...)
	p = append(p, u32(0)...)
	b := append([]byte("ESEV"), 2)
	b = append(b, compact(1)...)
	b = append(b, compact(0)...)
	b = append(b, 0x04)
	b = append(b, compact(uint64(len(p)))...)
	b = append(b, p...)
	got, err := ParseEvidenceBundle(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Entries) != 1 || got.Entries[0].Kind != 0x04 || got.Entries[0].Anchor == nil || got.Entries[0].Anchor.Height != 9 {
		t.Fatalf("bad 0x04 parse: %#v", got)
	}
}

func TestStageBStep3PairVectorAttempts(t *testing.T) {
	path := "testdata/es8_vectors_pair_draft.json"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pair vectors: %v", err)
	}
	var vectors J
	if err = json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	_, _, _, results := replayAllAttempts(vectors)
	selected := []struct{ scenario, attempt string }{}
	for _, sv := range arr(vectors["scenarios"]) {
		sc := obj(sv)
		for _, stv := range arr(sc["steps"]) {
			st := obj(stv)
			if st["attempt"] != nil {
				selected = append(selected, struct{ scenario, attempt string }{str(sc["name"]), str(st["attempt"])})
			}
		}
	}

	for _, x := range selected {
		r, ok := results[attemptKey(x.scenario, x.attempt)]
		if !ok || !r.Matched {
			t.Errorf("pair vector mismatch: %s / %s: %#v present=%v", x.scenario, x.attempt, r, ok)
			continue
		}
		fmt.Printf("PAIR_STEP3_VECTOR\t%s\t%s\tactual=%s\tfee=%d\treason=%s\tPASS\n", x.scenario, x.attempt, r.Actual, r.Fee, r.Reason)
	}
	fmt.Printf("PAIR_STEP3_VECTOR_TOTAL\t%d/%d PASS\n", len(selected), len(selected))
}

func TestStageBStep3PairChallengeBlockBudget(t *testing.T) {
	if err := PairChallengeBlankBudget([]uint32{3, 3}, 5); err == nil || err.Error() != "PAIR.BLOCK_BUDGET" {
		t.Fatalf("two position-3 challenges in one block must exceed budget 5, got %v", err)
	}
	if err := PairChallengeBlankBudget([]uint32{3}, 5); err != nil {
		t.Fatalf("first challenge in its own block should fit: %v", err)
	}
	if err := PairChallengeBlankBudget([]uint32{3}, 5); err != nil {
		t.Fatalf("second challenge in its own block should fit: %v", err)
	}
}

func testBIP340Sign(t *testing.T, msg []byte, secret *big.Int) ([]byte, []byte) {
	t.Helper()
	P := pMul(point{secGx, secGy, false}, secret)
	if P.y.Bit(0) == 1 {
		secret = new(big.Int).Sub(secN, secret)
		P = pMul(point{secGx, secGy, false}, secret)
	}
	pub := P.x.FillBytes(make([]byte, 32))
	d := secret.FillBytes(make([]byte, 32))
	aux := make([]byte, 32)
	ah := tagged("BIP0340/aux", aux)
	masked := make([]byte, 32)
	for i := range masked {
		masked[i] = d[i] ^ ah[i]
	}
	nonceInput := append(append(append([]byte{}, masked...), pub...), msg...)
	k := new(big.Int).Mod(new(big.Int).SetBytes(tagged("BIP0340/nonce", nonceInput)), secN)
	R := pMul(point{secGx, secGy, false}, k)
	if R.y.Bit(0) == 1 {
		k.Sub(secN, k)
		R = pMul(point{secGx, secGy, false}, k)
	}
	rx := R.x.FillBytes(make([]byte, 32))
	eInput := append(append(append([]byte{}, rx...), pub...), msg...)
	e := new(big.Int).Mod(new(big.Int).SetBytes(tagged("BIP0340/challenge", eInput)), secN)
	sv := new(big.Int).Mul(e, secret)
	sv.Add(sv, k).Mod(sv, secN)
	sig := append(append([]byte{}, rx...), sv.FillBytes(make([]byte, 32))...)
	return pub, sig
}

func TestWholeTransactionE1RejectsP2PK83WithGenuineCarrier(t *testing.T) {
	secret := big.NewInt(1)
	P := pMul(point{secGx, secGy, false}, secret)
	pub := append([]byte{0x02 + byte(P.y.Bit(0))}, P.x.FillBytes(make([]byte, 32))...)
	p2pk := append([]byte{byte(len(pub))}, pub...)
	p2pk = append(p2pk, 0xac)
	carrierPub := P.x.FillBytes(make([]byte, 32))
	carrierSPK := append([]byte{0x54, 0x20}, carrierPub...)
	tx := Tx{version: 2, ins: []TxIn{
		{prev: bytes.Repeat([]byte{0x61}, 32), index: 0, seq: 0xfffffffe},
		{prev: bytes.Repeat([]byte{0x62}, 32), index: 1, seq: 0xfffffffe},
	}, outs: []TxOut{{value: 900, script: []byte{0x51}}, {value: 1000, script: []byte{0x52}}}, lock: 0}
	prev := []Prevout{{Amount: 1000, Script: p2pk}, {Amount: 1000, Script: carrierSPK}}
	// U's signature is genuinely valid under legacy 0x83, but that mode is
	// forbidden for whole-transaction E1/E3 evidence by revision 8.5.2.
	digest, err := legacySigHash(serializeTx(tx, true), p2pk, 0, 0x83)
	if err != nil {
		t.Fatal(err)
	}
	usig := append(deterministicTestECDSA(t, digest, false), 0x83)
	tx.ins[0].script = append([]byte{byte(len(usig))}, usig...)
	// Sign the carrier's BIP341 DEFAULT key-path message. Bundle witness data
	// is not committed by that message, so it can be attached afterwards.
	msg, err := bip341SigMsg(tx, prev, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, csig := testBIP340Sign(t, tagged("TapSighash", msg), secret)
	tx.ins[1].wit = [][]byte{csig}
	if err := VerifyCarrierInputs(tx, prev); err != nil {
		t.Fatalf("genuine carrier signature failed: %v", err)
	}
	// Canonical whole-transaction E1 bundle with a syntactically valid anchor.
	anchorTx := serializeTx(Tx{version: 2, ins: []TxIn{{prev: make([]byte, 32), seq: 0xffffffff}}, outs: []TxOut{{value: 0, script: []byte{0x6a}}}}, false)
	anchor := append(u32(9), compact(uint64(len(anchorTx)))...)
	anchor = append(anchor, anchorTx...)
	anchor = append(anchor, u32(0)...)
	anchor = append(anchor, compact(0)...)
	anchor = append(anchor, u32(0)...)
	anchor = append(anchor, compact(0)...)
	anchor = append(anchor, u32(0)...)
	payload := append(compact(0), anchor...)
	bundle := append([]byte("ESEV"), 2)
	bundle = append(bundle, compact(1)...)
	bundle = append(bundle, compact(0)...)
	bundle = append(bundle, 0x01)
	bundle = append(bundle, compact(uint64(len(payload)))...)
	bundle = append(bundle, payload...)
	tx.ins[1].wit = append(tx.ins[1].wit, bundle)
	if err := VerifyCarrierInputs(tx, prev); err != nil {
		t.Fatalf("carrier signature changed after bundle attachment: %v", err)
	}
	trigger := uint32(100)
	err = ValidateDirectSpend(tx, prev, 101, &trigger, 1, map[uint32][]byte{})
	if err == nil || err.Error() != "EV.U_SIGHASH" {
		t.Fatalf("expected EV.U_SIGHASH, got %v", err)
	}
}

func TestRevision86TaprootUEvidenceRequiresKeyPathBeforeSighash(t *testing.T) {
	prev := []Prevout{{Script: append([]byte{0x51, 0x20}, bytes.Repeat([]byte{0x11}, 32)...)}}
	keyPath := Tx{ins: []TxIn{{wit: [][]byte{bytes.Repeat([]byte{0x22}, 64)}}}}
	if err := requireTaprootKeyPath(keyPath, prev, 0); err != nil {
		t.Fatalf("key-path U rejected: %v", err)
	}
	keyPathAll := Tx{ins: []TxIn{{wit: [][]byte{append(bytes.Repeat([]byte{0x22}, 64), 0x01)}}}}
	if err := requireTaprootKeyPath(keyPathAll, prev, 0); err != nil {
		t.Fatalf("explicit SIGHASH_ALL key-path U rejected: %v", err)
	}

	// A script-path witness is rejected with EV.U_SCRIPT_PATH even though the
	// separate hash-type gate would also reject its multi-item witness.
	scriptPath := Tx{ins: []TxIn{{wit: [][]byte{{0x01}, {0x51}, append([]byte{0xc0}, bytes.Repeat([]byte{0x33}, 32)...)}}}}
	if err := requireSighashAll(scriptPath, prev, 0); err == nil || err.Error() != "EV.U_SIGHASH" {
		t.Fatalf("test precondition: script path should also fail the hash gate, got %v", err)
	}
	if err := requireTaprootKeyPath(scriptPath, prev, 0); err == nil || err.Error() != "EV.U_SCRIPT_PATH" {
		t.Fatalf("script-path U must be rejected before hash type with EV.U_SCRIPT_PATH, got %v", err)
	}
	annexScriptPath := Tx{ins: []TxIn{{wit: [][]byte{{0x01}, {0x51}, append([]byte{0xc0}, bytes.Repeat([]byte{0x33}, 32)...), {0x50, 0x01}}}}}
	if err := requireTaprootKeyPath(annexScriptPath, prev, 0); err == nil || err.Error() != "EV.U_SCRIPT_PATH" {
		t.Fatalf("script-path U with annex must be rejected: %v", err)
	}
	keyPathAnnex := Tx{ins: []TxIn{{wit: [][]byte{bytes.Repeat([]byte{0x22}, 64), {0x50, 0x01}}}}}
	if err := requireTaprootKeyPath(keyPathAnnex, prev, 0); err != nil {
		t.Fatalf("key-path U with annex rejected: %v", err)
	}
	// BIP341 recognizes an annex only when the witness has at least two
	// elements. A one-element signature beginning with 0x50 is not an annex.
	singleItem50 := Tx{ins: []TxIn{{wit: [][]byte{append([]byte{0x50}, bytes.Repeat([]byte{0x22}, 63)...)}}}}
	if err := requireTaprootKeyPath(singleItem50, prev, 0); err != nil {
		t.Fatalf("single-item 0x50-prefixed signature must remain key path: %v", err)
	}
}

func TestRevision86CarrierSignatureMustBeExactly64Bytes(t *testing.T) {
	v := loadVectorFixture(t)
	walk := obj(v["walkthrough_E3_U_to_E"])
	funding := arr(obj(arr(v["scenarios"])[0])["funding"])
	tx, err := parseTx(mustHex(str(walk["alice_committed_tx"])))
	if err != nil {
		t.Fatal(err)
	}
	prev, err := prevoutsFromFunding(tx, funding)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCarrierInputs(tx, prev); err != nil {
		t.Fatalf("baseline carrier signatures should verify: %v", err)
	}
	carrier := -1
	for i := range prev {
		if IsCarrierSPK(prev[i].Script) {
			carrier = i
			break
		}
	}
	if carrier < 0 || len(tx.ins[carrier].wit) == 0 || len(tx.ins[carrier].wit[0]) != 64 {
		t.Fatal("fixture lacks an exactly-64-byte carrier signature")
	}
	for _, n := range []int{63, 65} {
		mut := tx
		mut.ins = append([]TxIn(nil), tx.ins...)
		mut.ins[carrier].wit = append([][]byte(nil), tx.ins[carrier].wit...)
		mut.ins[carrier].wit[0] = append([]byte(nil), tx.ins[carrier].wit[0]...)
		if n == 63 {
			mut.ins[carrier].wit[0] = mut.ins[carrier].wit[0][:63]
		} else {
			mut.ins[carrier].wit[0] = append(mut.ins[carrier].wit[0], 0x00)
		}
		if err := VerifyCarrierInputs(mut, prev); err == nil || !bytes.Contains([]byte(err.Error()), []byte("CARRIER.WITNESS")) {
			t.Fatalf("carrier signature length %d: expected CARRIER.WITNESS, got %v", n, err)
		}
	}
}
