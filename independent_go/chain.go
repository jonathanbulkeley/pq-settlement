package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
)

type Outpoint struct {
	TxID string
	Vout uint32
}
type Coin struct {
	Amount uint64
	Script []byte
	Height uint32
}
type SimBlock struct {
	Height     uint32
	Txs        [][]byte
	CommitTxs  [][]byte
	Canary     bool
	MerkleRoot []byte
}
type ChainState struct {
	Funding      map[Outpoint]Coin
	Blocks       []SimBlock
	UTXO         map[Outpoint]Coin
	Headers      map[uint32][]byte
	CanaryHeight *uint32
	Trigger      *uint32
	FixedT       *uint32
	D            uint32
}

func outpointKey(txid []byte, vout uint32) Outpoint { return Outpoint{hex.EncodeToString(txid), vout} }
func displayTxID(raw []byte) (string, error) {
	tx, e := parseTx(raw)
	if e != nil {
		return "", e
	}
	h := hash256(serializeTx(tx, false))
	for i, j := 0, len(h)-1; i < j; i, j = i+1, j-1 {
		h[i], h[j] = h[j], h[i]
	}
	return hex.EncodeToString(h), nil
}
func bitcoinMerkleRoot(ids [][]byte) []byte {
	if len(ids) == 0 {
		return make([]byte, 32)
	}
	layer := make([][]byte, len(ids))
	for i, x := range ids {
		layer[i] = append([]byte{}, x...)
	}
	for len(layer) > 1 {
		next := make([][]byte, 0, (len(layer)+1)/2)
		for i := 0; i < len(layer); i += 2 {
			j := i + 1
			if j == len(layer) {
				j = i
			}
			b := append(append([]byte{}, layer[i]...), layer[j]...)
			next = append(next, hash256(b))
		}
		layer = next
	}
	return layer[0]
}
func (c *ChainState) init(funding []interface{}, fixedT interface{}, d uint32) error {
	// §7 (revision 8.6): canary-derived triggers require a positive offset.
	// A fixed-height T makes d unused, so any d value is ignored.
	if fixedT == nil && d < 1 {
		return errors.New("canary-derived trigger requires d >= 1")
	}
	c.Funding = map[Outpoint]Coin{}
	c.Blocks = nil
	c.D = d
	c.CanaryHeight = nil
	c.Trigger = nil
	c.FixedT = nil
	if fixedT != nil {
		x := uint32(num(fixedT))
		c.FixedT = &x
	}
	for _, v := range funding {
		f := obj(v)
		txid, e := hex.DecodeString(str(f["txid"]))
		if e != nil || len(txid) != 32 {
			return errors.New("bad funding txid")
		}
		for i, j := 0, len(txid)-1; i < j; i, j = i+1, j-1 {
			txid[i], txid[j] = txid[j], txid[i]
		}
		k := outpointKey(txid, uint32(num(f["vout"])))
		c.Funding[k] = Coin{num(f["amount"]), mustHex(str(f["spk"])), 0}
	}
	return c.rebuild()
}
func (c *ChainState) rebuild() error {
	c.UTXO = map[Outpoint]Coin{}
	for k, v := range c.Funding {
		c.UTXO[k] = v
	}
	c.Headers = map[uint32][]byte{}
	c.CanaryHeight = nil
	c.Trigger = nil
	for _, b := range c.Blocks {
		if e := c.applyBlock(b, false); e != nil {
			return e
		}
	}
	return c.refreshTrigger()
}
func (c *ChainState) refreshTrigger() error {
	c.Trigger = nil
	if c.FixedT != nil {
		x := *c.FixedT
		c.Trigger = &x
		return nil
	}
	if c.CanaryHeight != nil {
		// §7 (8.4): heights are plain integers. An unrepresentable
		// first-canary-height + d means there is no trigger, not an error.
		t := uint64(*c.CanaryHeight) + uint64(c.D)
		if t <= uint64(^uint32(0)) {
			x := uint32(t)
			c.Trigger = &x
		}
	}
	return nil
}

func (c *ChainState) applyBlock(b SimBlock, record bool) error {
	ids := [][]byte{}
	for _, raw := range b.CommitTxs {
		tx, e := parseTx(raw)
		if e != nil {
			return e
		}
		if tx.witness {
			return errors.New("ANCHOR.WITNESS")
		}
		ids = append(ids, hash256(serializeTx(tx, false)))
	}
	for _, raw := range b.Txs {
		tx, e := parseTx(raw)
		if e != nil {
			return e
		}
		ids = append(ids, hash256(serializeTx(tx, false)))
	}
	// v2.5 block-wide work cap: sum the positions of all kind-0x12
	// challenges in this block before applying any transaction.
	var pairPositions []uint32
	for _, raw := range b.Txs {
		tx, er := parseTx(raw)
		if er != nil {
			return er
		}
		for i, in := range tx.ins {
			coin, ok := c.UTXO[outpointKey(in.prev, in.index)]
			if !ok || !IsEscrowSPK(coin.Script) || len(in.wit) != 1 {
				continue
			}
			ev, er := ParseEscrowEvidence(in.wit[0])
			if er == nil && ev.Kind == 0x12 {
				pairPositions = append(pairPositions, ev.PairIndex)
			}
			_ = i
		}
	}
	if er := PairChallengeBlankBudget(pairPositions, 80000); er != nil {
		return er
	}
	root := bitcoinMerkleRoot(ids)
	b.MerkleRoot = root
	c.Headers[b.Height] = append([]byte{}, root...)
	if b.Canary && c.CanaryHeight == nil {
		h := b.Height
		c.CanaryHeight = &h
	}
	if e := c.refreshTrigger(); e != nil {
		return e
	}
	// Vector blocks are stipulated valid. Apply in listed order; attempts are never applied.
	for _, raw := range b.Txs {
		tx, e := parseTx(raw)
		if e != nil {
			return e
		}
		for _, in := range tx.ins {
			delete(c.UTXO, outpointKey(in.prev, in.index))
		}
		tid := hash256(serializeTx(tx, false))
		for i, o := range tx.outs {
			c.UTXO[outpointKey(tid, uint32(i))] = Coin{o.value, append([]byte{}, o.script...), b.Height}
		}
	}
	if record {
		c.Blocks = append(c.Blocks, b)
	}
	return nil
}
func (c *ChainState) Connect(b SimBlock) error {
	if len(c.Blocks) > 0 && b.Height != c.Blocks[len(c.Blocks)-1].Height+1 {
		return fmt.Errorf("non-contiguous block height %d", b.Height)
	}
	if len(c.Blocks) == 0 && b.Height != 0 {
		return fmt.Errorf("chain must start at height 0")
	}
	return c.applyBlock(b, true)
}
func (c *ChainState) Empty(n uint64) error {
	for i := uint64(0); i < n; i++ {
		h := uint32(0)
		if len(c.Blocks) > 0 {
			h = c.Blocks[len(c.Blocks)-1].Height + 1
		}
		if e := c.Connect(SimBlock{Height: h}); e != nil {
			return e
		}
	}
	return nil
}
func (c *ChainState) Reorg(disconnect uint64, connect []SimBlock, heightAfter uint32) error {
	if disconnect > uint64(len(c.Blocks)) {
		return errors.New("reorg disconnect beyond tip")
	}
	c.Blocks = append([]SimBlock{}, c.Blocks[:len(c.Blocks)-int(disconnect)]...)
	if len(connect) > 0 {
		start := heightAfter - uint32(len(connect)) + 1
		for i := range connect {
			connect[i].Height = start + uint32(i)
			c.Blocks = append(c.Blocks, connect[i])
		}
	}
	if len(c.Blocks) > 0 && c.Blocks[len(c.Blocks)-1].Height != heightAfter {
		return errors.New("reorg height_after mismatch")
	}
	return c.rebuild()
}
func (c *ChainState) AttemptPrevouts(raw []byte) ([]Prevout, error) {
	tx, e := parseTx(raw)
	if e != nil {
		return nil, e
	}
	out := make([]Prevout, len(tx.ins))
	for i, in := range tx.ins {
		coin, ok := c.UTXO[outpointKey(in.prev, in.index)]
		if !ok {
			return nil, errors.New("TX.MISSING_INPUT")
		}
		out[i] = Prevout{coin.Amount, append([]byte{}, coin.Script...)}
	}
	return out, nil
}
func blockFromJSON(v interface{}, height uint32) (SimBlock, error) {
	x := obj(v)
	b := SimBlock{Height: height, Canary: x["canary"] == true}
	for _, s := range arr(x["txs"]) {
		raw, e := hex.DecodeString(str(s))
		if e != nil {
			return b, e
		}
		b.Txs = append(b.Txs, raw)
	}
	for _, s := range arr(x["commit_txs"]) {
		raw, e := hex.DecodeString(str(s))
		if e != nil {
			return b, e
		}
		b.CommitTxs = append(b.CommitTxs, raw)
	}
	return b, nil
}
func replayChainSkeleton(scenario J) (ChainState, int, error) {
	var c ChainState
	params := obj(scenario["params"])
	if e := c.init(arr(scenario["funding"]), params["T"], uint32(num(params["d"]))); e != nil {
		return c, 0, e
	}
	attempts := 0
	for _, sv := range arr(scenario["steps"]) {
		st := obj(sv)
		if n, ok := st["empty_blocks"]; ok {
			if e := c.Empty(num(n)); e != nil {
				return c, attempts, e
			}
			continue
		}
		if st["block"] != nil {
			h := uint32(num(st["height"]))
			b, e := blockFromJSON(st["block"], h)
			if e != nil {
				return c, attempts, e
			}
			if e = c.Connect(b); e != nil {
				return c, attempts, e
			}
			continue
		}
		if st["reorg"] != nil {
			r := obj(st["reorg"])
			conn := []SimBlock{}
			for _, bv := range arr(r["connect"]) {
				b, e := blockFromJSON(bv, 0)
				if e != nil {
					return c, attempts, e
				}
				conn = append(conn, b)
			}
			if e := c.Reorg(num(r["disconnect"]), conn, uint32(num(st["height_after"]))); e != nil {
				return c, attempts, e
			}
			continue
		}
		if st["attempt"] != nil {
			attempts++
			raw, e := hex.DecodeString(str(st["tx"]))
			if e != nil {
				return c, attempts, e
			}
			if len(c.Blocks) > 0 && uint32(num(st["height"])) != c.Blocks[len(c.Blocks)-1].Height+1 {
				return c, attempts, errors.New("attempt is not at tip+1")
			}
			gotID, e := displayTxID(raw)
			if e != nil {
				return c, attempts, e
			}
			if gotID != str(st["txid"]) {
				return c, attempts, errors.New("attempt txid mismatch")
			}
			if _, e = c.AttemptPrevouts(raw); e != nil { // missing/spent is a real state-machine result; transaction validation remains later.
				if e.Error() != "TX.MISSING_INPUT" {
					return c, attempts, e
				}
			}
			continue
		}
	}
	return c, attempts, nil
}
func triggerLabel(c ChainState) string {
	if c.Trigger == nil {
		return "none"
	}
	return fmt.Sprint(*c.Trigger)
}

func chainSmokeChecks(v J) (int, int) {
	pass, fail := 0, 0
	ck := func(x bool) {
		if x {
			pass++
		} else {
			fail++
		}
	}
	all := arr(v["scenarios"])
	totalAttempts := 0
	expectedAttempts := 0
	for _, sv := range all {
		for _, step := range arr(obj(sv)["steps"]) {
			if obj(step)["attempt"] != nil {
				expectedAttempts++
			}
		}
	}
	allOK := len(all) > 0
	for _, sv := range all {
		c, n, e := replayChainSkeleton(obj(sv))
		totalAttempts += n
		if e != nil {
			allOK = false
			fmt.Printf("CHAIN_REPLAY\t%s\tERROR\t%s\n", str(obj(sv)["name"]), e)
		} else {
			fmt.Printf("CHAIN_REPLAY\t%s\tOK\tblocks=%d attempts=%d trigger=%s\n", str(obj(sv)["name"]), len(c.Blocks), n, triggerLabel(c))
		}
	}
	ck(allOK && totalAttempts == expectedAttempts)
	var canaryReorgOK bool
	for _, sv := range all {
		if str(obj(sv)["name"]) == "reorg: canary moves the trigger" {
			c, _, e := replayChainSkeleton(obj(sv))
			canaryReorgOK = e == nil && c.Trigger != nil && *c.Trigger == 106
		}
	}
	ck(canaryReorgOK)
	// The fixed T takes precedence over d, even before a canary exists.
	sc := obj(all[0])
	params := obj(sc["params"])
	var fixed ChainState
	e := fixed.init(arr(sc["funding"]), params["T"], uint32(num(params["d"])))
	ck(e == nil && fixed.Trigger != nil && *fixed.Trigger == 100)
	// A dynamic trigger appears only after the active chain's first canary.
	var dynamic ChainState
	e = dynamic.init(nil, nil, 5)
	if e == nil {
		e = dynamic.Empty(3)
	}
	ck(e == nil && dynamic.Trigger == nil)
	if e == nil {
		e = dynamic.Connect(SimBlock{Height: 3, Canary: true})
	}
	ck(e == nil && dynamic.Trigger != nil && *dynamic.Trigger == 8)
	return pass, fail
}

var _ = bytes.Equal
