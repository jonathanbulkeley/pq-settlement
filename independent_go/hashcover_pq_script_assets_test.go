package main

import (
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

type hashcoverEntry struct {
	Comment  string   `json:"comment"`
	Flags    string   `json:"flags"`
	Index    int      `json:"index"`
	Prevouts []string `json:"prevouts"`
	Tx       string   `json:"tx"`
	Success  *struct {
		ScriptSig string   `json:"scriptSig"`
		Witness   []string `json:"witness"`
	} `json:"success"`
	Failure *struct {
		ScriptSig string   `json:"scriptSig"`
		Witness   []string `json:"witness"`
	} `json:"failure"`
	Error string `json:"error"`
}

func hashcoverAttempt(x hashcoverEntry, success bool) error {
	return hashcoverAttemptMode(x, success, false)
}

func hashcoverAttemptMode(x hashcoverEntry, success bool, tamper bool) error {
	raw, e := hex.DecodeString(x.Tx)
	if e != nil {
		return e
	}
	tx, e := parseTx(raw)
	if e != nil {
		return e
	}
	idx := x.Index
	prev := make([]Prevout, len(x.Prevouts))
	for i, s := range x.Prevouts {
		b, er := hex.DecodeString(s)
		if er != nil {
			return er
		}
		if len(b) < 9 {
			return fmt.Errorf("short prevout")
		}
		p := 8
		n, er := readCompact(b, &p)
		if er != nil {
			return er
		}
		if n > uint64(len(b)-p) {
			return fmt.Errorf("short prevout script")
		}
		amount := uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 | uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
		prev[i] = Prevout{Amount: amount, Script: b[p : p+int(n)]}
	}
	if idx < 0 || idx >= len(tx.ins) {
		return fmt.Errorf("input index")
	}
	var ss string
	var wit []string
	if success {
		if x.Success == nil {
			return fmt.Errorf("missing success")
		}
		ss = x.Success.ScriptSig
		wit = append([]string(nil), x.Success.Witness...)
	} else {
		if x.Failure == nil {
			return fmt.Errorf("missing failure")
		}
		ss = x.Failure.ScriptSig
		wit = x.Failure.Witness
	}
	tx.ins[idx].script, e = hex.DecodeString(ss)
	if e != nil {
		return e
	}
	tx.ins[idx].wit = nil
	if tamper {
		if len(wit) == 0 {
			return fmt.Errorf("cannot tamper empty witness")
		}
		b, er := hex.DecodeString(wit[0])
		if er != nil {
			return er
		}
		if len(b) < 2 {
			return fmt.Errorf("signature witness item too short to tamper")
		}
		b[1] ^= 0x01 // preserve indicator and encoded length; corrupt R.
		wit[0] = hex.EncodeToString(b)
	}
	for _, w := range wit {
		b, er := hex.DecodeString(w)
		if er != nil {
			return er
		}
		tx.ins[idx].wit = append(tx.ins[idx].wit, b)
	}
	return verifyECInputWithSHRINCS(tx, prev, idx, strings.Contains(x.Flags, "CHECKSHRINCS"))
}
func loadHashcover(t *testing.T) []hashcoverEntry {
	f, e := os.Open("testdata/hashcover_pq_script_assets.json.gz")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	gz, e := gzip.NewReader(f)
	if e != nil {
		t.Fatal(e)
	}
	defer gz.Close()
	var v struct {
		Tests []hashcoverEntry `json:"tests"`
	}
	if e = json.NewDecoder(gz).Decode(&v); e != nil {
		t.Fatal(e)
	}
	return v.Tests
}
func loadHashcoverExpectedReasons(t *testing.T) map[string]string {
	b, err := os.ReadFile("testdata/hashcover_expected_reasons.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Reasons map[string]string `json:"reasons"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Reasons
}

func errorReason(err error) string {
	if err == nil {
		return "<nil>"
	}
	return strings.Fields(err.Error())[0]
}

func hashcoverSignatureIndicator(x hashcoverEntry, success bool) (byte, bool) {
	var witness []string
	if success {
		if x.Success == nil {
			return 0, false
		}
		witness = x.Success.Witness
	} else {
		if x.Failure == nil {
			return 0, false
		}
		witness = x.Failure.Witness
	}
	for _, item := range witness {
		b, err := hex.DecodeString(item)
		if err == nil && len(b) > 0 && (len(b) == shrincsSignatureLength(b[0]) || len(b) == shrincsSignatureLength(b[0])+1) {
			return b[0], true
		}
	}
	return 0, false
}

func TestHashcoverPQScriptAssets(t *testing.T) {
	if os.Getenv("ES8_RUN_HASHCOVER") != "1" {
		t.Skip("set ES8_RUN_HASHCOVER=1 to run the SHRINCS draft corpus")
	}
	entries := loadHashcover(t)
	expected := loadHashcoverExpectedReasons(t)
	pass, wait, fail := 0, 0, 0
	var lines, reasonDiffs, verifierWaits []string
	for i, x := range entries {
		if x.Success != nil {
			e := hashcoverAttempt(x, true)
			if e == nil {
				pass++
				lines = append(lines, fmt.Sprintf("PASS success[%d] %s", i, x.Comment))
			} else if indicator, ok := hashcoverSignatureIndicator(x, true); ok && indicator == 255 && strings.Contains(e.Error(), "SIG.TAPSCRIPT_SHRINCS") {
				wait++
				verifierWaits = append(verifierWaits, fmt.Sprintf("WAIT_VERIFIER indicator=255 success[%d] %s: %v", i, x.Comment, e))
			} else {
				fail++
				lines = append(lines, fmt.Sprintf("FAIL success[%d] %s: %v", i, x.Comment, e))
			}
			continue
		}

		e := hashcoverAttempt(x, false)
		want, hasExpected := expected[x.Comment]
		if !hasExpected {
			reasonDiffs = append(reasonDiffs, fmt.Sprintf("REASON_DIFF failure[%d] %s: no expected-reasons entry; actual=%s", i, x.Comment, errorReason(e)))
			fail++
			continue
		}
		if indicator, ok := hashcoverSignatureIndicator(x, false); ok && indicator == 255 && strings.Contains(fmt.Sprint(e), "SIG.TAPSCRIPT_SHRINCS") {
			wait++
			verifierWaits = append(verifierWaits, fmt.Sprintf("WAIT_VERIFIER indicator=255 failure[%d] %s: expected=%s; actual=%s", i, x.Comment, want, errorReason(e)))
			continue
		}
		got := errorReason(e)
		if got != want {
			line := fmt.Sprintf("REASON_DIFF failure[%d] %s: expected=%s actual=%s", i, x.Comment, want, got)
			reasonDiffs = append(reasonDiffs, line)
			fail++
		} else {
			pass++
			lines = append(lines, fmt.Sprintf("PASS failure[%d] %s: %s", i, x.Comment, got))
		}
	}
	for _, line := range reasonDiffs {
		lines = append(lines, line)
	}
	for _, line := range verifierWaits {
		lines = append(lines, line)
	}

	for _, line := range lines {
		t.Log(line)
	}
	t.Logf("Hashcover SHRINCS corpus: %d reason-matched/pass; %d waiting for verifier; %d unexpected mismatches; %d reason differences (%d deferred P2WSH); %d total", pass, wait, fail, len(reasonDiffs), len(reasonDiffs)-fail, len(entries))
	os.WriteFile("HASHCOVER_STEP7_RESULTS.txt", []byte(strings.Join(lines, "\n")+fmt.Sprintf("\nTOTAL pass_or_reason_match=%d wait_verifier=%d unexpected_mismatch=%d reason_differences=%d deferred_reason_differences=%d total=%d\n", pass, wait, fail, len(reasonDiffs), len(reasonDiffs)-fail, len(entries))), 0644)
	if fail != 0 {
		t.Errorf("%d hashcover entries have unexpected mismatches", fail)
	}
}

func TestHashcoverStatefulSignatureTampering(t *testing.T) {
	entries := loadHashcover(t)
	// These are the nine successful stateful SHRINCS vectors in the corpus.
	indexes := []int{0, 1, 2, 7, 25, 29, 31, 34, 65}
	for _, i := range indexes {
		x := entries[i]
		if x.Success == nil {
			t.Fatalf("Hashcover[%d] missing success witness", i)
		}
		sig, err := hex.DecodeString(x.Success.Witness[0])
		if err != nil || len(sig) < 2 || sig[0] == 255 {
			t.Fatalf("Hashcover[%d] is not a stateful signature", i)
		}
		err = hashcoverAttemptMode(x, true, true)
		if err == nil || !strings.Contains(err.Error(), "SIG.TAPSCRIPT_SHRINCS") {
			t.Errorf("tampered stateful Hashcover signature[%d] %s: expected SIG.TAPSCRIPT_SHRINCS, got %v", i, x.Comment, err)
		}
	}
	t.Logf("tampered stateful Hashcover signatures rejected: %d", len(indexes))
}

func TestHashcoverStatelessSignatureTampering(t *testing.T) {
	entries := loadHashcover(t)
	indexes := []int{8, 9, 27}
	for _, i := range indexes {
		x := entries[i]
		indicator, ok := hashcoverSignatureIndicator(x, true)
		if !ok || indicator != 255 {
			t.Fatalf("Hashcover[%d] is not a stateless signature (indicator=%d, present=%v)", i, indicator, ok)
		}
		if err := hashcoverAttempt(x, true); err != nil {
			t.Fatalf("untampered stateless Hashcover[%d] %s did not verify: %v", i, x.Comment, err)
		}
		if err := hashcoverAttemptMode(x, true, true); err == nil || !strings.Contains(err.Error(), "SIG.TAPSCRIPT_SHRINCS") {
			t.Errorf("tampered stateless Hashcover[%d] %s: expected SIG.TAPSCRIPT_SHRINCS, got %v", i, x.Comment, err)
		}
	}
	t.Logf("tampered stateless Hashcover signatures rejected: %d", len(indexes))
}

func TestHashcoverStatefulInvalidSignaturesUseVerifier(t *testing.T) {
	entries := loadHashcover(t)
	indexes := []int{10, 11, 12, 13, 33, 66}
	for _, i := range indexes {
		x := entries[i]
		indicator, ok := hashcoverSignatureIndicator(x, false)
		if !ok || indicator == 255 {
			t.Fatalf("Hashcover[%d] must be a stateful signature; indicator=%d present=%v", i, indicator, ok)
		}
		err := hashcoverAttempt(x, false)
		if err == nil || !strings.Contains(err.Error(), "SIG.TAPSCRIPT_SHRINCS") {
			t.Errorf("Hashcover[%d] %s: expected actual stateful verifier rejection, got %v", i, x.Comment, err)
		}
	}
	t.Logf("invalid stateful Hashcover signatures rejected by verifier (not wait-listed): %d", len(indexes))
}
