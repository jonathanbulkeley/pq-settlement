package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// §6 evidence grammar. Payload slices are retained verbatim as well as decoded,
// so callers can bind their exact bytes into subsequent validation.
type EvidenceEntry struct {
	InputIndex    uint64
	Kind          byte
	Payload       []byte
	OutIndex      uint32
	Destination   []byte
	CommitH       uint32
	Change        []uint64
	Anchor        *AnchorProof
	Descriptor    []byte
	CommittedTx   []byte
	OwnDescriptor []byte
	OtherPrevouts []Prevout
}
type EvidenceBundle struct {
	Version byte
	Entries []EvidenceEntry
}
type EscrowEvidence struct {
	Version       byte
	Kind          byte
	Descriptor    []byte
	CommittedTx   []byte
	OwnDescriptor []byte
	OtherPrevouts []Prevout
	Change        []uint64
	Anchor        *AnchorProof
	PairIndex     uint32
	PairVersion   uint32
	PairLockTime  uint32
	PairSequence  uint32
	PairScriptSig []byte
	PairWitness   [][]byte
	PairOutValue  uint64
	PairOutScript []byte
}

type evReader struct {
	b []byte
	p int
}

func (r *evReader) take(n uint64) ([]byte, error) {
	if n > uint64(len(r.b)-r.p) {
		return nil, errors.New("ENC.TRUNCATED")
	}
	x := append([]byte{}, r.b[r.p:r.p+int(n)]...)
	r.p += int(n)
	return x, nil
}
func (r *evReader) compact() (uint64, error) {
	n, e := readCompact(r.b, &r.p)
	if e != nil {
		if bytes.Contains([]byte(e.Error()), []byte("noncanonical")) {
			return 0, errors.New("ENC.NONCANONICAL")
		}
		return 0, errors.New("ENC.TRUNCATED")
	}
	return n, nil
}
func (r *evReader) varbytes() ([]byte, error) {
	n, e := r.compact()
	if e != nil {
		return nil, e
	}
	return r.take(n)
}
func (r *evReader) u32() (uint32, error) {
	b, e := r.take(4)
	if e != nil {
		return 0, e
	}
	return binary.LittleEndian.Uint32(b), nil
}
func (r *evReader) u64() (uint64, error) {
	b, e := r.take(8)
	if e != nil {
		return 0, e
	}
	return binary.LittleEndian.Uint64(b), nil
}
func (r *evReader) changeList() ([]uint64, error) {
	n, e := r.compact()
	if e != nil {
		return nil, e
	}
	if n > 100000 {
		return nil, errors.New("ENC.TRUNCATED")
	}
	out := make([]uint64, 0, n)
	for i := uint64(0); i < n; i++ {
		x, e := r.compact()
		if e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, nil
}
func (r *evReader) anchorRemainder() (*AnchorProof, error) {
	if r.p >= len(r.b) {
		return nil, errors.New("ENC.TRUNCATED")
	}
	a, e := ParseAnchorProof(r.b[r.p:])
	if e != nil {
		if bytes.Contains([]byte(e.Error()), []byte("noncanonical")) {
			return nil, errors.New("ENC.NONCANONICAL")
		}
		if bytes.Contains([]byte(e.Error()), []byte("truncated")) {
			return nil, errors.New("ENC.TRUNCATED")
		}
		return nil, e
	}
	r.p = len(r.b)
	return &a, nil
}
func finishReader(r *evReader) error {
	if r.p != len(r.b) {
		return errors.New("ENC.TRAILING")
	}
	return nil
}

func parseBundleEntryPayload(kind byte, payload []byte) (EvidenceEntry, error) {
	e := EvidenceEntry{Kind: kind, Payload: append([]byte{}, payload...)}
	r := &evReader{b: payload}
	switch kind {
	case 0x00: // E5: out_index || D_s
		x, er := r.u32()
		if er != nil {
			return e, er
		}
		e.OutIndex = x
		e.Destination, er = r.varbytes()
		if er != nil {
			return e, er
		}
	case 0x01: // E1: change list || anchor proof
		var er error
		e.Change, er = r.changeList()
		if er != nil {
			return e, er
		}
		e.Anchor, er = r.anchorRemainder()
		if er != nil {
			return e, er
		}
	case 0x04: // per-pair E1: anchor proof only
		var er error
		e.Anchor, er = r.anchorRemainder()
		if er != nil {
			return e, er
		}
	case 0x03: // E3: out_index || D_s || commit_h || change list || anchor proof
		var er error
		e.OutIndex, er = r.u32()
		if er != nil {
			return e, er
		}
		e.Destination, er = r.varbytes()
		if er != nil {
			return e, er
		}
		e.CommitH, er = r.u32()
		if er != nil {
			return e, er
		}
		e.Change, er = r.changeList()
		if er != nil {
			return e, er
		}
		e.Anchor, er = r.anchorRemainder()
		if er != nil {
			return e, er
		}
	case 0x02:
		return e, errors.New("EV.KIND") // reserved PACT
	default:
		return e, errors.New("EV.KIND")
	}
	if er := finishReader(r); er != nil {
		return e, er
	}
	return e, nil
}

func ParseEvidenceBundle(b []byte) (EvidenceBundle, error) {
	var out EvidenceBundle
	if len(b) < 4 || string(b[:4]) != "ESEV" {
		return out, errors.New("EV.TAG")
	}
	r := &evReader{b: b, p: 4}
	v, e := r.take(1)
	if e != nil {
		return out, e
	}
	out.Version = v[0]
	if out.Version != 2 {
		return out, errors.New("EV.BUNDLE_VERSION")
	}
	n, e := r.compact()
	if e != nil {
		return out, e
	}
	if n > 100000 {
		return out, errors.New("ENC.TRUNCATED")
	}
	var last uint64
	for i := uint64(0); i < n; i++ {
		idx, er := r.compact()
		if er != nil {
			return out, er
		}
		if i > 0 && idx <= last {
			return out, errors.New("EV.ENTRY_ORDER")
		}
		last = idx
		k, er := r.take(1)
		if er != nil {
			return out, er
		}
		p, er := r.varbytes()
		if er != nil {
			return out, er
		}
		ent, er := parseBundleEntryPayload(k[0], p)
		if er != nil {
			return out, er
		}
		ent.InputIndex = idx
		out.Entries = append(out.Entries, ent)
	}
	if e = finishReader(r); e != nil {
		return out, e
	}
	return out, nil
}

func parseEscrowPayload(kind byte, payload []byte) (EscrowEvidence, error) {
	var out EscrowEvidence
	out.Kind = kind
	r := &evReader{b: payload}
	switch kind {
	case 0x10:
		var e error
		out.Descriptor, e = r.varbytes()
		if e != nil {
			return out, e
		}
		out.CommittedTx, e = r.varbytes()
		if e != nil {
			return out, e
		}
		out.OwnDescriptor, e = r.varbytes()
		if e != nil {
			return out, e
		}
		n, e := r.compact()
		if e != nil {
			return out, e
		}
		if n > 100000 {
			return out, errors.New("ENC.TRUNCATED")
		}
		for i := uint64(0); i < n; i++ {
			amt, er := r.u64()
			if er != nil {
				return out, er
			}
			spk, er := r.varbytes()
			if er != nil {
				return out, er
			}
			out.OtherPrevouts = append(out.OtherPrevouts, Prevout{Amount: amt, Script: spk})
		}
		out.Change, e = r.changeList()
		if e != nil {
			return out, e
		}
		out.Anchor, e = r.anchorRemainder()
		if e != nil {
			return out, e
		}
	case 0x11:
		d, e := r.varbytes()
		if e != nil {
			return out, e
		}
		out.Descriptor = d
	case 0x12:
		var e error
		out.Descriptor, e = r.varbytes()
		if e != nil {
			return out, e
		}
		out.PairIndex, e = r.u32()
		if e != nil {
			return out, e
		}
		out.PairVersion, e = r.u32()
		if e != nil {
			return out, e
		}
		out.PairLockTime, e = r.u32()
		if e != nil {
			return out, e
		}
		out.PairSequence, e = r.u32()
		if e != nil {
			return out, e
		}
		out.PairScriptSig, e = r.varbytes()
		if e != nil {
			return out, e
		}
		n, er := r.compact()
		if er != nil {
			return out, er
		}
		if n > 1000 {
			return out, errors.New("ENC.TRUNCATED")
		}
		for j := uint64(0); j < n; j++ {
			x, er := r.varbytes()
			if er != nil {
				return out, er
			}
			out.PairWitness = append(out.PairWitness, x)
		}
		out.PairOutValue, e = r.u64()
		if e != nil {
			return out, e
		}
		out.PairOutScript, e = r.varbytes()
		if e != nil {
			return out, e
		}
		out.Anchor, e = r.anchorRemainder()
		if e != nil {
			return out, e
		}
	default:
		return out, errors.New("EV.KIND")
	}
	if e := finishReader(r); e != nil {
		return out, e
	}
	return out, nil
}
func ParseEscrowEvidence(b []byte) (EscrowEvidence, error) {
	var out EscrowEvidence
	if len(b) < 4 || string(b[:4]) != "ESEV" {
		return out, errors.New("EV.TAG")
	}
	r := &evReader{b: b, p: 4}
	v, e := r.take(1)
	if e != nil {
		return out, e
	}
	out.Version = v[0]
	if out.Version != 1 {
		return out, errors.New("EV.ESCROW_VERSION")
	}
	k, e := r.take(1)
	if e != nil {
		return out, e
	}
	p, e := r.take(uint64(len(b) - r.p))
	if e != nil {
		return out, e
	}
	return parseEscrowPayload(k[0], p)
}

func IsEscrowSPK(spk []byte) bool { return len(spk) == 34 && spk[0] == 0x53 && spk[1] == 0x20 }
func IsEllipticCurveSPK(spk []byte) bool {
	if IsCarrierSPK(spk) || IsEscrowSPK(spk) {
		return false
	}
	if len(spk) == 25 && bytes.Equal(spk[:3], []byte{0x76, 0xa9, 0x14}) && spk[23] == 0x88 && spk[24] == 0xac {
		return true
	}
	if (len(spk) == 35 && spk[0] == 33 && spk[34] == 0xac) || (len(spk) == 67 && spk[0] == 65 && spk[66] == 0xac) {
		return true
	}
	if len(spk) == 22 && spk[0] == 0 && spk[1] == 20 {
		return true
	}
	if len(spk) == 34 && spk[0] == 0 && spk[1] == 32 {
		return true
	}
	if len(spk) == 34 && spk[0] == 0x51 && spk[1] == 32 {
		return true
	}
	return false
}

// CheckBundlePlacement applies the grammar's input coverage and unique-carrier rules.
// Signature verification is deliberately a separate call to VerifyCarrierInputs.
func CheckBundlePlacement(tx Tx, prev []Prevout, trigger bool) (*EvidenceBundle, error) {
	if len(prev) != len(tx.ins) {
		return nil, errors.New("LEAF.PREVOUT_COUNT")
	}
	carriers := CarrierIndices(prev)
	low := -1
	if len(carriers) > 0 {
		low = carriers[0]
	}
	var bundle *EvidenceBundle
	for i := range tx.ins {
		// Witness cardinality and bundle placement apply only to carrier inputs.
		// Elliptic-curve inputs legitimately have multi-item witnesses.
		if !IsCarrierSPK(prev[i].Script) {
			continue
		}
		w := tx.ins[i].wit
		has := false
		if len(w) < 1 || len(w) > 2 {
			return nil, errors.New("CARRIER.WITNESS")
		}
		// §6 (revision 8.7): the bundle's size is the witness item length,
		// excluding its witness-serialization length prefix. Check before parsing
		// the tag or any bundle fields, wherever a bundle item is presented.
		if len(w) == 2 && len(w[1]) > 6000 {
			return nil, errors.New("EV.BUNDLE_SIZE")
		}
		if low == i && len(w) == 2 {
			has = true
		}
		if i != low && len(w) > 1 {
			return nil, errors.New("EV.NOT_LOWEST_CARRIER")
		}
		if has {
			b, e := ParseEvidenceBundle(w[1])
			if e != nil {
				return nil, e
			}
			bundle = &b
		}
	}
	ec, classifyErr := ellipticCurveInputIndices(tx, prev, true)
	if classifyErr != nil {
		return nil, classifyErr
	}
	if !trigger || len(ec) == 0 {
		if bundle != nil {
			return nil, errors.New("EV.BUNDLE_NOT_ALLOWED")
		}
		return nil, nil
	}
	if bundle == nil {
		return nil, errors.New("EV.MISSING_BUNDLE")
	}
	if len(bundle.Entries) != len(ec) {
		return nil, errors.New("EV.ENTRY_COVERAGE")
	}
	for i, x := range ec {
		if bundle.Entries[i].InputIndex != x {
			return nil, errors.New("EV.ENTRY_COVERAGE")
		}
	}
	return bundle, nil
}

// A parser-only smoke suite. It tests valid framing and each important rejection class.
func stage4GrammarChecks() (int, int) {
	pass, fail := 0, 0
	ck := func(ok bool) {
		if ok {
			pass++
		} else {
			fail++
		}
	}
	// E5 payload: out_index=2, one-byte destination script.
	p := append(u32(2), compact(1)...)
	p = append(p, 0x51)
	b := append([]byte("ESEV"), 2)
	b = append(b, compact(1)...)
	b = append(b, compact(0)...)
	b = append(b, 0x00)
	b = append(b, compact(uint64(len(p)))...)
	b = append(b, p...)
	x, e := ParseEvidenceBundle(b)
	ck(e == nil && x.Version == 2 && len(x.Entries) == 1 && x.Entries[0].OutIndex == 2 && bytes.Equal(x.Entries[0].Destination, []byte{0x51}))
	_, e = ParseEvidenceBundle([]byte("NOPE"))
	ck(e != nil && e.Error() == "EV.TAG")
	bad := append([]byte{}, b...)
	bad[4] = 9
	_, e = ParseEvidenceBundle(bad)
	ck(e != nil && e.Error() == "EV.BUNDLE_VERSION")
	// Non-canonical count (fd 01 00) after tag and version.
	bad = append([]byte("ESEV"), 2, 0xfd, 1, 0)
	_, e = ParseEvidenceBundle(bad)
	ck(e != nil && e.Error() == "ENC.NONCANONICAL")
	// Trailing byte after a valid E5 payload.
	bad = append([]byte{}, b...)
	bad = append(bad, 0)
	_, e = ParseEvidenceBundle(bad)
	ck(e != nil && e.Error() == "ENC.TRAILING")
	// Escrow settlement evidence descriptor framing.
	ep := append(compact(2), 0xaa, 0xbb)
	eb := append([]byte("ESEV"), 1, 0x11)
	eb = append(eb, ep...)
	se, er := ParseEscrowEvidence(eb)
	ck(er == nil && se.Kind == 0x11 && bytes.Equal(se.Descriptor, []byte{0xaa, 0xbb}))
	_, er = ParseEscrowEvidence([]byte("ESEV\x02\x11"))
	ck(er != nil && er.Error() == "EV.ESCROW_VERSION")
	_, er = ParseEscrowEvidence([]byte("ESEV\x01\xff"))
	ck(er != nil && er.Error() == "EV.KIND")
	// Minimal direct anchor proof: height, commitment tx, vout, empty inner and outer paths.
	atx := Tx{version: 2, ins: []TxIn{{prev: make([]byte, 32), index: 0, seq: 0xffffffff}}, outs: []TxOut{{value: 0, script: append([]byte{0x6a, 0x20}, make([]byte, 32)...)}}, lock: 0}
	araw := serializeTx(atx, false)
	ap := append(u32(9), compact(uint64(len(araw)))...)
	ap = append(ap, araw...)
	ap = append(ap, u32(0)...)
	ap = append(ap, compact(0)...)
	ap = append(ap, u32(0)...)
	ap = append(ap, compact(0)...)
	ap = append(ap, u32(0)...)
	// E1 and E3 payloads both terminate in an anchor proof.
	e1p := append(compact(0), ap...)
	e1b := append([]byte("ESEV"), 2, 1)
	e1b = append(e1b, compact(0)...)
	e1b = append(e1b, 1)
	e1b = append(e1b, compact(uint64(len(e1p)))...)
	e1b = append(e1b, e1p...)
	e1, e1err := ParseEvidenceBundle(e1b)
	ck(e1err == nil && len(e1.Entries) == 1 && e1.Entries[0].Anchor != nil)
	e3p := append(u32(1), compact(1)...)
	e3p = append(e3p, 0x51)
	e3p = append(e3p, u32(100)...)
	e3p = append(e3p, compact(0)...)
	e3p = append(e3p, ap...)
	e3b := append([]byte("ESEV"), 2, 1)
	e3b = append(e3b, compact(0)...)
	e3b = append(e3b, 3)
	e3b = append(e3b, compact(uint64(len(e3p)))...)
	e3b = append(e3b, e3p...)
	e3, e3err := ParseEvidenceBundle(e3b)
	ck(e3err == nil && len(e3.Entries) == 1 && e3.Entries[0].CommitH == 100 && e3.Entries[0].Anchor != nil)
	// Challenge escrow evidence framing: three varbytes, empty prevout list, change list, anchor.
	cp := append(compact(1), 0xaa)
	cp = append(cp, compact(2)...)
	cp = append(cp, 0xbb, 0xcc)
	cp = append(cp, compact(0)...)
	cp = append(cp, compact(0)...)
	cp = append(cp, compact(0)...)
	cp = append(cp, ap...)
	cb := append([]byte("ESEV"), 1, 0x10)
	cb = append(cb, cp...)
	ce, cerr := ParseEscrowEvidence(cb)
	ck(cerr == nil && ce.Kind == 0x10 && ce.Anchor != nil)
	// Lowest carrier is the only permitted bundle location; ECC coverage is exact.
	prev := []Prevout{{Amount: 1, Script: append([]byte{0, 20}, make([]byte, 20)...)}, {Amount: 2, Script: append([]byte{0x54, 0x20}, make([]byte, 32)...)}}
	tx := Tx{ins: []TxIn{{}, {wit: [][]byte{make([]byte, 64), b}}}}
	placed, perr := CheckBundlePlacement(tx, prev, true)
	ck(perr == nil && placed != nil && len(placed.Entries) == 1)
	_, perr = CheckBundlePlacement(tx, prev, false)
	ck(perr != nil && perr.Error() == "EV.BUNDLE_NOT_ALLOWED")
	return pass, fail
}

var _ = fmt.Sprintf
