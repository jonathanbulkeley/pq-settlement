package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

type EscrowDescriptor struct {
	UTXID            []byte // internal byte order
	UVout            uint32
	Amount           uint64
	PrevSPK          []byte
	Class            byte
	DestSPK          []byte
	CommitH          uint32
	SettlementHeight uint32 // class 0x13 only
}

func (d EscrowDescriptor) Encode() ([]byte, error) {
	if len(d.UTXID) != 32 {
		return nil, errors.New("descriptor txid length")
	}
	if d.Class != 3 && d.Class != 5 && d.Class != 0x13 {
		return nil, errors.New("DESC.CLASS")
	}
	if d.Class == 3 && d.CommitH == 0 {
		return nil, errors.New("DESC.E3_BOUND")
	}
	if d.Class == 5 && d.CommitH != 0 {
		return nil, errors.New("DESC.E5_BOUND")
	}
	if d.Class == 0x13 && d.CommitH == 0 {
		return nil, errors.New("DESC.E13_BOUND")
	}
	b := append([]byte{}, d.UTXID...)
	b = append(b, u32(uint64(d.UVout))...)
	b = append(b, u64(d.Amount)...)
	b = append(b, compact(uint64(len(d.PrevSPK)))...)
	b = append(b, d.PrevSPK...)
	b = append(b, d.Class)
	b = append(b, compact(uint64(len(d.DestSPK)))...)
	b = append(b, d.DestSPK...)
	b = append(b, u32(uint64(d.CommitH))...)
	if d.Class == 0x13 {
		b = append(b, u32(uint64(d.SettlementHeight))...)
	}
	return b, nil
}
func DecodeDescriptor(b []byte) (EscrowDescriptor, error) {
	var d EscrowDescriptor
	p := 0
	takeN := func(n int) ([]byte, error) {
		if n < 0 || p+n > len(b) {
			return nil, errors.New("ENC.TRUNCATED")
		}
		x := append([]byte{}, b[p:p+n]...)
		p += n
		return x, nil
	}
	x, e := takeN(32)
	if e != nil {
		return d, e
	}
	d.UTXID = x
	x, e = takeN(4)
	if e != nil {
		return d, e
	}
	d.UVout = binary.LittleEndian.Uint32(x)
	x, e = takeN(8)
	if e != nil {
		return d, e
	}
	d.Amount = binary.LittleEndian.Uint64(x)
	readDescriptorCompact := func() (uint64, error) {
		n, er := readCompact(b, &p)
		if er != nil {
			if bytes.Contains([]byte(er.Error()), []byte("noncanonical")) {
				return 0, errors.New("ENC.NONCANONICAL")
			}
			return 0, errors.New("ENC.TRUNCATED")
		}
		return n, nil
	}
	n, e := readDescriptorCompact()
	if e != nil {
		return d, e
	}
	if n > uint64(len(b)-p) {
		return d, errors.New("ENC.TRUNCATED")
	}
	x, e = takeN(int(n))
	if e != nil {
		return d, e
	}
	d.PrevSPK = x
	x, e = takeN(1)
	if e != nil {
		return d, e
	}
	d.Class = x[0]
	n, e = readDescriptorCompact()
	if e != nil {
		return d, e
	}
	if n > uint64(len(b)-p) {
		return d, errors.New("ENC.TRUNCATED")
	}
	x, e = takeN(int(n))
	if e != nil {
		return d, e
	}
	d.DestSPK = x
	x, e = takeN(4)
	if e != nil {
		return d, e
	}
	d.CommitH = binary.LittleEndian.Uint32(x)
	if d.Class == 0x13 {
		x, e = takeN(4)
		if e != nil {
			return d, e
		}
		d.SettlementHeight = binary.LittleEndian.Uint32(x)
	}
	if p != len(b) {
		return d, errors.New("ENC.TRAILING")
	}
	if d.Class != 3 && d.Class != 5 && d.Class != 0x13 {
		return d, errors.New("DESC.CLASS")
	}
	if d.Class == 3 && d.CommitH == 0 {
		return d, errors.New("DESC.E3_BOUND")
	}
	if d.Class == 5 && d.CommitH != 0 {
		return d, errors.New("DESC.E5_BOUND")
	}
	if d.Class == 0x13 && d.CommitH == 0 {
		return d, errors.New("DESC.E13_BOUND")
	}
	return d, nil
}
func escrowScript(desc []byte) []byte {
	h := tagged("ES/escrow", desc)
	return append(append([]byte{0x53, 0x20}, h...), []byte{}...)
}
func IsCarrierSPK(spk []byte) bool { return len(spk) == 34 && spk[0] == 0x54 && spk[1] == 0x20 }
func CarrierIndices(prev []Prevout) []int {
	out := []int{}
	for i, p := range prev {
		if IsCarrierSPK(p.Script) {
			out = append(out, i)
		}
	}
	return out
}

// Carrier signatures are BIP340 over the BIP341 DEFAULT key-path message.
func VerifyCarrierInputs(tx Tx, prev []Prevout) error {
	if len(prev) != len(tx.ins) {
		return errors.New("LEAF.PREVOUT_COUNT")
	}
	for i, p := range prev {
		if !IsCarrierSPK(p.Script) {
			continue
		}
		wit := tx.ins[i].wit
		if len(wit) != 1 && len(wit) != 2 {
			return fmt.Errorf("CARRIER.WITNESS input=%d", i)
		}
		if len(wit[0]) != 64 {
			return fmt.Errorf("CARRIER.WITNESS input=%d signature length", i)
		}
		msg, e := bip341SigMsg(tx, prev, i, 0)
		if e != nil {
			return e
		}
		digest := tagged("TapSighash", msg)
		if !schnorrVerify(p.Script[2:], wit[0], digest) {
			return fmt.Errorf("CARRIER.SIGNATURE input=%d", i)
		}
	}
	return nil
}

// Remove only the second witness item of the lowest-index carrier. No other byte changes.
func CommittedForm(tx Tx, prev []Prevout) ([]byte, error) {
	if len(prev) != len(tx.ins) {
		return nil, errors.New("LEAF.PREVOUT_COUNT")
	}
	carriers := CarrierIndices(prev)
	if len(carriers) == 0 {
		return serializeTx(tx, true), nil
	}
	low := carriers[0]
	removeBundle := false
	for _, i := range carriers {
		w := tx.ins[i].wit
		if len(w) != 1 && len(w) != 2 {
			return nil, errors.New("CARRIER.WITNESS")
		}
		if len(w) == 2 {
			if i != low {
				return nil, errors.New("EV.NOT_LOWEST_CARRIER")
			}
			removeBundle = true
		}
	}
	clone := tx
	clone.ins = append([]TxIn{}, tx.ins...)
	for i := range clone.ins {
		clone.ins[i].wit = append([][]byte{}, tx.ins[i].wit...)
	}
	if removeBundle {
		clone.ins[low].wit = clone.ins[low].wit[:1]
	}
	return serializeTx(clone, true), nil
}

type AnchorProof struct {
	Height        uint32
	CommitmentTx  []byte
	Vout          uint32
	Inner         [][]byte
	InnerPosition uint32
	Branch        [][]byte
	Position      uint32
}

func ParseAnchorProof(b []byte) (AnchorProof, error) {
	var a AnchorProof
	p := 0
	takeN := func(n uint64) ([]byte, error) {
		if n > uint64(len(b)-p) {
			return nil, errors.New("ENC.TRUNCATED")
		}
		x := append([]byte{}, b[p:p+int(n)]...)
		p += int(n)
		return x, nil
	}
	x, e := takeN(4)
	if e != nil {
		return a, e
	}
	a.Height = binary.LittleEndian.Uint32(x)
	n, e := readCompact(b, &p)
	if e != nil {
		return a, e
	}
	x, e = takeN(n)
	if e != nil {
		return a, e
	}
	a.CommitmentTx = x
	x, e = takeN(4)
	if e != nil {
		return a, e
	}
	a.Vout = binary.LittleEndian.Uint32(x)
	n, e = readCompact(b, &p)
	if e != nil {
		return a, e
	}
	if n > 100000 {
		return a, errors.New("anchor path too long")
	}
	for i := uint64(0); i < n; i++ {
		x, e = takeN(32)
		if e != nil {
			return a, e
		}
		a.Inner = append(a.Inner, x)
	}
	x, e = takeN(4)
	if e != nil {
		return a, e
	}
	a.InnerPosition = binary.LittleEndian.Uint32(x)
	n, e = readCompact(b, &p)
	if e != nil {
		return a, e
	}
	if n > 100000 {
		return a, errors.New("anchor path too long")
	}
	for i := uint64(0); i < n; i++ {
		x, e = takeN(32)
		if e != nil {
			return a, e
		}
		a.Branch = append(a.Branch, x)
	}
	x, e = takeN(4)
	if e != nil {
		return a, e
	}
	a.Position = binary.LittleEndian.Uint32(x)
	if p != len(b) {
		return a, errors.New("ENC.TRAILING")
	}
	return a, nil
}

// headers maps active-chain heights to their internal-order Bitcoin merkle roots.
func VerifyAnchorProof(leaf []byte, a AnchorProof, headers map[uint32][]byte) error {
	tx, e := parseTx(a.CommitmentTx)
	if e != nil {
		return embeddedTxReason(e)
	}
	if tx.witness {
		return errors.New("ANCHOR.WITNESS")
	}
	if !bytes.Equal(serializeTx(tx, false), a.CommitmentTx) {
		return errors.New("ANCHOR.WITNESS")
	}
	if int(a.Vout) >= len(tx.outs) {
		return errors.New("ANCHOR.LEAF_MISMATCH")
	}
	spk := tx.outs[a.Vout].script
	if len(spk) != 34 || spk[0] != 0x6a || spk[1] != 0x20 {
		return errors.New("ANCHOR.LEAF_MISMATCH")
	}
	root, used := climb(leaf, a.Inner, uint64(a.InnerPosition))
	if !used {
		return errors.New("ANCHOR.INNER_POSITION")
	}
	if !bytes.Equal(root, spk[2:]) {
		return errors.New("ANCHOR.LEAF_MISMATCH")
	}
	header, ok := headers[a.Height]
	if !ok {
		return errors.New("ANCHOR.NO_HEADER")
	}
	txid := hash256(a.CommitmentTx)
	outer, used := climbOuter(txid, a.Branch, uint64(a.Position))
	if !used {
		return errors.New("ANCHOR.OUTER_POSITION")
	}
	if !bytes.Equal(outer, header) {
		return errors.New("ANCHOR.MERKLE")
	}
	return nil
}

func prevoutsFromFunding(tx Tx, funding []interface{}) ([]Prevout, error) {
	out := make([]Prevout, len(tx.ins))
	for i, in := range tx.ins {
		found := false
		for _, fv := range funding {
			f := obj(fv)
			txid, e := hexDecode(str(f["txid"]))
			if e != nil || len(txid) != 32 {
				continue
			}
			for l, r := 0, len(txid)-1; l < r; l, r = l+1, r-1 {
				txid[l], txid[r] = txid[r], txid[l]
			}
			if bytes.Equal(txid, in.prev) && uint32(num(f["vout"])) == in.index {
				out[i] = Prevout{num(f["amount"]), mustHex(str(f["spk"]))}
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("missing fixture prevout for input %d", i)
		}
	}
	return out, nil
}
func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }
