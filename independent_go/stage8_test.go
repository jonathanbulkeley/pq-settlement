package main

import (
	"bytes"
	"encoding/binary"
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
