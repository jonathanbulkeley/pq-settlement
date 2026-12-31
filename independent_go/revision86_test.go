package main

import "testing"

func TestRevision86CanaryOffsetMustBePositive(t *testing.T) {
	var c ChainState
	if err := c.init(nil, nil, 0); err == nil {
		t.Fatal("canary-derived trigger accepted d=0")
	}
	if err := c.init(nil, nil, 1); err != nil {
		t.Fatalf("canary-derived trigger rejected d=1: %v", err)
	}
	// With a fixed T, d is unused and ignored.
	if err := c.init(nil, uint32(100), 0); err != nil {
		t.Fatalf("fixed-height trigger rejected unused d=0: %v", err)
	}
}
