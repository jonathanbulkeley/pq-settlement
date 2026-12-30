package main

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func predicateHashcoverInput(t *testing.T, want string) (Tx, []Prevout, hashcoverEntry) {
	t.Helper()
	f, err := os.Open("testdata/hashcover_pq_script_assets.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	var doc struct {
		Tests []hashcoverEntry `json:"tests"`
	}
	if err := json.NewDecoder(gz).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	var chosen *hashcoverEntry
	for i := range doc.Tests {
		if doc.Tests[i].Success != nil && doc.Tests[i].Comment == want {
			chosen = &doc.Tests[i]
			break
		}
	}
	if chosen == nil {
		t.Fatalf("Hashcover success case not found: %q", want)
	}
	raw, err := hex.DecodeString(chosen.Tx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := parseTx(raw)
	if err != nil {
		t.Fatal(err)
	}
	prev := make([]Prevout, len(chosen.Prevouts))
	for i, item := range chosen.Prevouts {
		b, er := hex.DecodeString(item)
		if er != nil {
			t.Fatal(er)
		}
		if len(b) < 9 {
			t.Fatal("short prevout")
		}
		p := 8
		n, er := readCompact(b, &p)
		if er != nil || n > uint64(len(b)-p) {
			t.Fatalf("bad prevout: %v", er)
		}
		amount := uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 | uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
		prev[i] = Prevout{Amount: amount, Script: append([]byte{}, b[p:p+int(n)]...)}
	}
	idx := chosen.Index
	tx.ins[idx].script, err = hex.DecodeString(chosen.Success.ScriptSig)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range chosen.Success.Witness {
		b, er := hex.DecodeString(item)
		if er != nil {
			t.Fatal(er)
		}
		tx.ins[idx].wit = append(tx.ins[idx].wit, b)
	}
	return tx, prev, *chosen
}

func TestAuthorizingSHRINCSPredicateConditions(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 48)
	sig := make([]byte, 548)
	sig[0] = 0xfe
	direct := append([]byte{0x30}, key...)
	ins := [][]byte{{0x51}, direct, {0xd3}}
	cases := []struct {
		name                     string
		ins                      [][]byte
		pos                      int
		op                       byte
		key, sig                 []byte
		verified, executed, want bool
	}{
		{"CHECKSHRINCSVERIFY direct key DEFAULT qualifies", ins, 2, 0xd3, key, sig, true, true, true},
		{"CHECKSHRINCSVERIFY qualifies before later instructions", [][]byte{direct, {0xd3}, {0x51}}, 1, 0xd3, key, sig, true, true, true},
		{"CHECKSHRINCS final instruction qualifies", [][]byte{direct, {0xd2}}, 1, 0xd2, key, sig, true, true, true},
		{"CHECKSHRINCS not final does not qualify", [][]byte{direct, {0xd2}, {0x51}}, 1, 0xd2, key, sig, true, true, false},
		{"CHECKSHRINCSADD never qualifies", [][]byte{direct, {0xd4}}, 1, 0xd4, key, sig, true, true, false},
		{"skipped conditional branch does not qualify", ins, 2, 0xd3, key, sig, true, false, false},
		{"PUSHDATA1 key does not qualify", [][]byte{{0x4c, 48}, {0xd3}}, 1, 0xd3, key, sig, true, true, false},
		{"PUSHDATA2 key does not qualify", [][]byte{{0x4d, 48, 0}, {0xd3}}, 1, 0xd3, key, sig, true, true, false},
		{"PUSHDATA4 key does not qualify", [][]byte{{0x4e, 48, 0, 0, 0}, {0xd3}}, 1, 0xd3, key, sig, true, true, false},
		{"0x30 inside another push payload is not an instruction", [][]byte{{0x31, 0x30}, {0xd3}}, 1, 0xd3, key, sig, true, true, false},
		{"wrong key payload does not qualify", ins, 2, 0xd3, bytes.Repeat([]byte{0x43}, 48), sig, true, true, false},
		{"empty signature does not qualify", ins, 2, 0xd3, key, nil, true, true, false},
		{"failed verification does not qualify", ins, 2, 0xd3, key, sig, false, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shrincsCheckQualifies(tc.ins, tc.pos, tc.op, tc.key, tc.sig, tc.verified, tc.executed)
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	all := append(append([]byte{}, sig...), 0x01)
	if !shrincsPredicateHashType(all) {
		t.Fatal("explicit SIGHASH_ALL should qualify")
	}
	single := append(append([]byte{}, sig...), 0x03)
	if shrincsPredicateHashType(single) {
		t.Fatal("SIGHASH_SINGLE must not qualify")
	}
}

func TestAuthorizingSHRINCSHashcoverClassification(t *testing.T) {
	cases := []struct {
		comment string
		wantEC  bool
	}{
		{"checkshrincs/single: stateful signature, SIGHASH_DEFAULT", false},
		{"checkshrincs/single: explicit SIGHASH_ALL (S + 1 bytes)", false},
		{"checkshrincs/single: explicit SIGHASH_SINGLE", true},
		{"checkshrincs/verify: OP_CHECKSHRINCSVERIFY, valid signature", false},
	}
	for _, tc := range cases {
		t.Run(tc.comment, func(t *testing.T) {
			tx, prev, _ := predicateHashcoverInput(t, tc.comment)
			isEC, err := isEllipticCurveInput(tx, prev, 0, true)
			if err != nil {
				t.Fatalf("valid Hashcover witness rejected: %v", err)
			}
			if isEC != tc.wantEC {
				t.Fatalf("isEC=%v, want %v", isEC, tc.wantEC)
			}
			bundle, bundleErr := CheckBundlePlacement(tx, prev, true)
			if tc.wantEC {
				if bundleErr == nil || bundleErr.Error() != "EV.MISSING_BUNDLE" {
					t.Fatalf("EC input should require bundle coverage, got bundle=%v err=%v", bundle, bundleErr)
				}
			} else if bundleErr != nil || bundle != nil {
				t.Fatalf("E0 input must not require bundle coverage, got bundle=%v err=%v", bundle, bundleErr)
			}
		})
	}
}

func TestAuthorizingSHRINCSLeafMustSucceed(t *testing.T) {
	tx, prev, _ := predicateHashcoverInput(t, "checkshrincs/single: stateful signature, SIGHASH_DEFAULT")
	// The sighash does not commit the initial stack. Add an unused stack item:
	// the SHRINCS signature still verifies, but the leaf fails clean-stack.
	in := &tx.ins[0]
	in.wit = append([][]byte{{0x01}}, in.wit...)
	isEC, err := isEllipticCurveInput(tx, prev, 0, true)
	if err == nil || err.Error() != "SIG.TAPSCRIPT" {
		t.Fatalf("leaf with extra final stack item: isEC=%v err=%v", isEC, err)
	}
}
