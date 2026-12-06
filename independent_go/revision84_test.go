package main

import (
	"errors"
	"testing"
)

func TestRevision84UnnamedEscrowOutputGlobalRule(t *testing.T) {
	spk := append([]byte{0x53, 0x20}, make([]byte, 32)...)
	tx := Tx{outs: []TxOut{{value: 0, script: spk}}}
	if err := validateEscrowOutputNames(tx, nil); err == nil || err.Error() != "ALLOC.UNNAMED_ESCROW_OUTPUT" {
		t.Fatalf("unnamed escrow output: got %v", err)
	}
	bundle := &EvidenceBundle{Entries: []EvidenceEntry{{Kind: 0x03, OutIndex: 0}}}
	if err := validateEscrowOutputNames(tx, bundle); err != nil {
		t.Fatalf("named escrow output: %v", err)
	}
}

func TestRevision84TriggerOverflowMeansNoTrigger(t *testing.T) {
	var c ChainState
	if err := c.init(nil, nil, ^uint32(0)-3); err != nil {
		t.Fatal(err)
	}
	if err := c.Empty(4); err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(SimBlock{Height: 4, Canary: true}); err != nil {
		t.Fatal(err)
	}
	if c.Trigger != nil {
		t.Fatalf("overflowing canary+d produced trigger %d", *c.Trigger)
	}
}

func TestRevision84EmbeddedTransactionReasonMapping(t *testing.T) {
	cases := []struct{ in, want string }{
		{"truncated tx", "ENC.TRUNCATED"},
		{"short tx", "ENC.TRUNCATED"},
		{"truncated compact", "ENC.TRUNCATED"},
		{"trailing tx bytes", "ENC.TRAILING"},
		{"noncanonical compact", "ENC.NONCANONICAL"},
	}
	for _, tc := range cases {
		got := embeddedTxReason(errors.New(tc.in))
		if got == nil || got.Error() != tc.want {
			t.Errorf("%q: got %v, want %s", tc.in, got, tc.want)
		}
	}
}
