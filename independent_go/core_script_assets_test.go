package main

import (
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"testing"
)

type coreAssetEntry struct {
	Tx       string   `json:"tx"`
	Prevouts []string `json:"prevouts"`
	Index    int      `json:"index"`
	Success  struct {
		ScriptSig string   `json:"scriptSig"`
		Witness   []string `json:"witness"`
	} `json:"success"`
	Failure *struct {
		ScriptSig string   `json:"scriptSig"`
		Witness   []string `json:"witness"`
	} `json:"failure"`
	Final   bool   `json:"final"`
	Comment string `json:"comment"`
}

func coreAssetAttempt(x coreAssetEntry, success bool) error {
	raw, err := hex.DecodeString(x.Tx)
	if err != nil {
		return err
	}
	tx, err := parseTx(raw)
	if err != nil {
		return err
	}
	prev := make([]Prevout, len(x.Prevouts))
	for i, s := range x.Prevouts {
		b, e := hex.DecodeString(s)
		if e != nil {
			return e
		}
		if len(b) < 9 {
			return fmt.Errorf("short prevout")
		}
		p := 8
		n, e := readCompact(b, &p)
		if e != nil {
			return e
		}
		if n > uint64(len(b)-p) {
			return fmt.Errorf("short prev script")
		}
		amount := uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 | uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
		prev[i] = Prevout{Amount: amount, Script: b[p : p+int(n)]}
	}
	if x.Index < 0 || x.Index >= len(tx.ins) {
		return fmt.Errorf("input index")
	}
	var ss string
	var witness []string
	if success {
		ss = x.Success.ScriptSig
		witness = x.Success.Witness
	} else {
		if x.Failure == nil {
			return fmt.Errorf("missing failure witness")
		}
		ss = x.Failure.ScriptSig
		witness = x.Failure.Witness
	}
	tx.ins[x.Index].script, err = hex.DecodeString(ss)
	if err != nil {
		return err
	}
	tx.ins[x.Index].wit = nil
	for _, s := range witness {
		b, e := hex.DecodeString(s)
		if e != nil {
			return e
		}
		tx.ins[x.Index].wit = append(tx.ins[x.Index].wit, b)
	}
	return verifyECInputWithSHRINCS(tx, prev, x.Index, false)
}
func loadCoreAssetEntries(t *testing.T) []coreAssetEntry {
	f, e := os.Open("testdata/core_script_assets_taproot.json.gz")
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
		Tests []coreAssetEntry `json:"tests"`
	}
	if e = json.NewDecoder(gz).Decode(&v); e != nil {
		t.Fatal(e)
	}
	return v.Tests
}
func coreRange(n int) (int, int) {
	start, _ := strconv.Atoi(os.Getenv("CORE_START"))
	limit, _ := strconv.Atoi(os.Getenv("CORE_LIMIT"))
	if start < 0 {
		start = 0
	}
	if start > n {
		start = n
	}
	end := n
	if limit > 0 && start+limit < end {
		end = start + limit
	}
	return start, end
}
func TestCoreScriptAssets(t *testing.T) {
	if os.Getenv("ES8_RUN_CORE_ASSETS") != "1" {
		t.Skip("set ES8_RUN_CORE_ASSETS=1 to run the full Core Taproot corpus")
	}
	entries := loadCoreAssetEntries(t)
	start, end := coreRange(len(entries))
	successPass, successMismatch, finalFailPass, finalFailMismatch := 0, 0, 0, 0
	for i := start; i < end; i++ {
		x := entries[i]
		if e := coreAssetAttempt(x, true); e == nil {
			successPass++
		} else {
			successMismatch++
			t.Errorf("success[%d] %s: %v", i, x.Comment, e)
		}
		if x.Final && x.Failure != nil {
			if e := coreAssetAttempt(x, false); e != nil {
				finalFailPass++
			} else {
				finalFailMismatch++
				t.Errorf("final failure[%d] %s unexpectedly verified", i, x.Comment)
			}
		}
	}
	t.Logf("Core Taproot [%d:%d]: success %d/%d; final failure rejected %d/%d", start, end, successPass, successPass+successMismatch, finalFailPass, finalFailPass+finalFailMismatch)
	if start == 0 && end == len(entries) {
		if successPass != 1119 || successMismatch != 0 {
			t.Errorf("success target: %d/1119", successPass)
		}
		if finalFailPass != 359 || finalFailMismatch != 0 {
			t.Errorf("final failure target: %d/359", finalFailPass)
		}
	}
}
