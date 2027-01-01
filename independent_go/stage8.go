package main

import (
	"bytes"
	"errors"
	"fmt"
)

type RequiredOutput struct {
	Value  uint64
	Script []byte
}
type EscrowSpend struct {
	InputIndex int
	Coin       Coin
	Descriptor EscrowDescriptor
	Evidence   EscrowEvidence
	Required   []RequiredOutput
}
type DirectSpendInfo struct {
	NamedEscrowOutputs map[uint32]bool
	NonEscrowFunding   uint64
}

func sameU(a, b EscrowDescriptor) bool {
	return bytes.Equal(a.UTXID, b.UTXID) && a.UVout == b.UVout && a.Amount == b.Amount && bytes.Equal(a.PrevSPK, b.PrevSPK)
}
func sumOutputs(tx Tx, skip map[uint64]bool) (uint64, error) {
	var n uint64
	for i, o := range tx.outs {
		if skip[uint64(i)] {
			continue
		}
		if ^uint64(0)-n < o.value {
			return 0, errors.New("ALLOC.ES4")
		}
		n += o.value
	}
	return n, nil
}

// ValidateChallenge implements §8. It returns the outputs fixed by this E input.
func ValidateChallenge(escrow EscrowDescriptor, escrowCoin Coin, ev EscrowEvidence, height uint32, trigger *uint32, k, w uint64, headers map[uint32][]byte) ([]RequiredOutput, error) {
	if ev.Kind != 0x10 {
		return nil, errors.New("EV.KIND")
	}
	committed, e := parseTx(ev.CommittedTx)
	if e != nil {
		return nil, embeddedTxReason(e)
	}
	if !bytes.Equal(serializeTx(committed, true), ev.CommittedTx) {
		return nil, errors.New("ENC.TRAILING")
	}
	// Locate U exactly once; every other committed input must have a supplied carrier prevout.
	uidx := -1
	for i, in := range committed.ins {
		if bytes.Equal(in.prev, escrow.UTXID) && in.index == escrow.UVout {
			if uidx != -1 {
				return nil, errors.New("CHAL.SPENDS_U")
			}
			uidx = i
		}
	}
	if uidx < 0 {
		return nil, errors.New("CHAL.SPENDS_U")
	}
	if len(ev.OtherPrevouts) != len(committed.ins)-1 {
		return nil, errors.New("CHAL.PREVOUT_COUNT")
	}
	prev := make([]Prevout, len(committed.ins))
	prev[uidx] = Prevout{escrow.Amount, append([]byte{}, escrow.PrevSPK...)}
	oi := 0
	for i := range committed.ins {
		if i == uidx {
			continue
		}
		p := ev.OtherPrevouts[oi]
		oi++
		if !IsCarrierSPK(p.Script) {
			return nil, errors.New("CHAL.OTHER_EC_INPUT")
		}
		prev[i] = p
		if len(committed.ins[i].wit) != 1 {
			return nil, errors.New("CHAL.HAS_BUNDLE")
		}
	}
	// No carrier bundle is allowed in the committed transaction. The U input keeps its original script/witness.
	if IsCarrierSPK(prev[uidx].Script) {
		return nil, errors.New("CHAL.SPENDS_U")
	}
	if e := verifyECInput(committed, prev, uidx); e != nil {
		return nil, e
	}
	// ES8 §8 requires the Taproot key-path check before the hash-type gate.
	if e := requireTaprootKeyPath(committed, prev, uidx); e != nil {
		return nil, e
	}
	if e := requireSighashAll(committed, prev, uidx); e != nil {
		return nil, e
	}
	if e := validateChangeList(committed, prev, ev.Change); e != nil {
		return nil, e
	}
	leaf, e := buildLeaf(committed, prev, ev.Change)
	if e != nil {
		return nil, e
	}
	if ev.Anchor == nil {
		return nil, errors.New("ENC.TRUNCATED")
	}
	if e = VerifyAnchorProof(leaf, *ev.Anchor, headers); e != nil {
		return nil, e
	}
	// Revision 8.5.2: only after the leaf is anchored, authenticate every
	// committed carrier signature against the prevout declared in that leaf.
	if e = VerifyCarrierInputs(committed, prev); e != nil {
		return nil, errors.New("CHAL.CARRIER_SIGNATURE")
	}
	isE3 := trigger == nil || ev.Anchor.Height >= *trigger
	var own EscrowDescriptor
	var escrowOut = -1
	change := map[uint64]bool{}
	for _, x := range ev.Change {
		change[x] = true
	}
	if !isE3 {
		if len(ev.OwnDescriptor) != 0 {
			return nil, errors.New("CHAL.E1_ESCROW")
		}
		for i, o := range committed.outs {
			if IsEscrowSPK(o.script) {
				return nil, errors.New("CHAL.E1_ESCROW")
			}
			_ = i
		}
	} else {
		var de error
		own, de = DecodeDescriptor(ev.OwnDescriptor)
		if de != nil {
			return nil, de
		}
		if own.Class != 3 {
			return nil, errors.New("CHAL.E3_DESCRIPTOR")
		}
		// §8 E3 step 1: remove carrier-change outputs, then authenticate CD
		// against the sole remaining escrow-form output.
		for i, o := range committed.outs {
			if change[uint64(i)] {
				continue
			}
			if IsEscrowSPK(o.script) {
				if escrowOut != -1 {
					return nil, errors.New("CHAL.E3_DESCRIPTOR")
				}
				escrowOut = i
				if !bytes.Equal(o.script, escrowScript(ev.OwnDescriptor)) {
					return nil, errors.New("CHAL.E3_DESCRIPTOR")
				}
			}
		}
		if escrowOut < 0 {
			return nil, errors.New("CHAL.E3_DESCRIPTOR")
		}
		// Revision 8.5.1: CD's destination is the destination of the resulting re-escrow.
		if IsEscrowSPK(own.DestSPK) {
			return nil, errors.New("DESC.DEST_ESCROW_FORM")
		}
		// §8 E3 steps 2–3 follow descriptor authentication and the 8.5.1 check.
		if ev.Anchor.Height > own.CommitH {
			return nil, errors.New("CHAL.E3_ABOVE_BOUND")
		}
		if !sameU(own, escrow) {
			return nil, errors.New("CHAL.E3_U_MISMATCH")
		}
		if committed.outs[escrowOut].value != escrow.Amount {
			return nil, errors.New("CHAL.E3_ESCROW_VALUE")
		}
		if escrow.Class == 3 || escrow.Class == 0x13 {
			if own.CommitH >= escrow.CommitH {
				return nil, errors.New("CHAL.E3_NOT_OLDER")
			}
		} else if escrow.Class == 5 {
			if uint64(escrowCoin.Height) < k || uint64(own.CommitH) > uint64(escrowCoin.Height)-k {
				return nil, errors.New("CHAL.E3_NOT_K_OLDER")
			}
		}
	}
	// E3 replaces the committed class-0x03 escrow with a class-0x13 re-escrow.
	var reescrowDesc []byte
	if isE3 {
		s64 := uint64(escrowCoin.Height) + w
		if escrow.Class == 0x13 {
			s64 = uint64(escrow.SettlementHeight)
		}
		if s64 > 0xffffffff {
			return nil, errors.New("ALLOC.REESCROW_HEIGHT_RANGE")
		}
		rd := EscrowDescriptor{UTXID: append([]byte{}, escrow.UTXID...), UVout: escrow.UVout, Amount: escrow.Amount, PrevSPK: append([]byte{}, escrow.PrevSPK...), Class: 0x13, DestSPK: append([]byte{}, own.DestSPK...), CommitH: own.CommitH, SettlementHeight: uint32(s64)}
		var er error
		reescrowDesc, er = rd.Encode()
		if er != nil {
			return nil, er
		}
	}
	required := []RequiredOutput{}
	var requiredValue uint64
	for i, o := range committed.outs {
		if change[uint64(i)] {
			continue
		}
		ro := RequiredOutput{o.value, append([]byte{}, o.script...)}
		if i == escrowOut {
			ro.Script = escrowScript(reescrowDesc)
		}
		required = append(required, ro)
		if ^uint64(0)-requiredValue < ro.Value {
			return nil, errors.New("CHAL.OUTPUTS_EXCEED")
		}
		requiredValue += ro.Value
	}
	if requiredValue > escrow.Amount {
		return nil, errors.New("CHAL.OUTPUTS_EXCEED")
	}
	return required, nil
}

// ValidateEscrowInput checks the descriptor and settlement/challenge timing.
func ValidateEscrowInput(tx Tx, idx int, coin Coin, height uint32, trigger *uint32, k, w uint64, headers map[uint32][]byte) (EscrowSpend, error) {
	var out EscrowSpend
	out.InputIndex = idx
	out.Coin = coin
	if idx < 0 || idx >= len(tx.ins) || !IsEscrowSPK(coin.Script) {
		return out, errors.New("TX.MISSING_INPUT")
	}
	wit := tx.ins[idx].wit
	if len(wit) != 1 {
		return out, errors.New("ESCROW.WITNESS")
	}
	ev, e := ParseEscrowEvidence(wit[0])
	if e != nil {
		return out, e
	}
	if ev.Kind != 0x10 && ev.Kind != 0x11 && ev.Kind != 0x12 {
		return out, errors.New("EV.KIND")
	}
	d, e := DecodeDescriptor(ev.Descriptor)
	if e != nil {
		return out, e
	}
	if !bytes.Equal(escrowScript(ev.Descriptor), coin.Script) || d.Amount != coin.Amount {
		return out, errors.New("ESCROW.DESCRIPTOR")
	}
	out.Descriptor = d
	out.Evidence = ev
	if ev.Kind == 0x11 {
		settleHeight := uint64(coin.Height) + uint64(w)
		if d.Class == 0x13 {
			settleHeight = uint64(d.SettlementHeight)
		}
		if uint64(height) < settleHeight {
			return out, errors.New("ESCROW.EARLY_SETTLEMENT")
		}
		out.Required = []RequiredOutput{{coin.Amount, append([]byte{}, d.DestSPK...)}}
		return out, nil
	}
	settleHeight := uint64(coin.Height) + uint64(w)
	if d.Class == 0x13 {
		settleHeight = uint64(d.SettlementHeight)
	}
	if uint64(height) >= settleHeight {
		return out, errors.New("ESCROW.LATE_CHALLENGE")
	}
	var req []RequiredOutput
	if ev.Kind == 0x12 {
		req, e = ValidatePairChallenge(d, ev, trigger, headers)
	} else {
		req, e = ValidateChallenge(d, coin, ev, height, trigger, k, w, headers)
	}
	if e != nil {
		return out, e
	}
	out.Required = req
	return out, nil
}

func (c *ChainState) AttemptCoins(raw []byte) ([]Coin, error) {
	tx, e := parseTx(raw)
	if e != nil {
		return nil, e
	}
	out := make([]Coin, len(tx.ins))
	seen := map[Outpoint]bool{}
	for i, in := range tx.ins {
		k := outpointKey(in.prev, in.index)
		if seen[k] {
			return nil, errors.New("TX.DUPLICATE_INPUT")
		}
		seen[k] = true
		coin, ok := c.UTXO[k]
		if !ok {
			return nil, errors.New("TX.MISSING_INPUT")
		}
		out[i] = coin
	}
	return out, nil
}

// validateEscrowOutputNames enforces §4 (8.4) across every transaction kind.
func validateEscrowOutputNames(tx Tx, bundle *EvidenceBundle) error {
	named := map[uint32]bool{}
	if bundle != nil {
		for _, entry := range bundle.Entries {
			if entry.Kind == 0x00 || entry.Kind == 0x03 {
				named[entry.OutIndex] = true
			}
		}
	}
	for i, output := range tx.outs {
		if IsEscrowSPK(output.script) && !named[uint32(i)] {
			return errors.New("ALLOC.UNNAMED_ESCROW_OUTPUT")
		}
	}
	return nil
}

func ValidateES8Transaction(tx Tx, prev []Prevout, coins []Coin, height uint32, trigger *uint32, k, w uint64, headers map[uint32][]byte) (uint64, error) {
	if len(prev) != len(tx.ins) || len(coins) != len(tx.ins) {
		return 0, errors.New("LEAF.PREVOUT_COUNT")
	}
	if e := VerifyCarrierInputs(tx, prev); e != nil {
		if bytes.Contains([]byte(e.Error()), []byte("CARRIER.WITNESS")) {
			return 0, errors.New("CARRIER.WITNESS")
		}
		return 0, errors.New("CARRIER.SIGNATURE")
	}
	// Enforce bundle absence before trigger and in transactions without EC inputs too.
	if _, e := CheckBundlePlacement(tx, prev, trigger != nil && height >= *trigger); e != nil {
		return 0, e
	}
	// Validate any direct EC spends and remember their named escrow outputs.
	directInfo := DirectSpendInfo{NamedEscrowOutputs: map[uint32]bool{}}
	ecIndices, classifyErr := ellipticCurveInputIndices(tx, prev, true)
	if classifyErr != nil {
		return 0, classifyErr
	}
	ecSet := make(map[int]bool, len(ecIndices))
	for _, i := range ecIndices {
		ecSet[int(i)] = true
	}
	hasEC := len(ecIndices) != 0
	if hasEC {
		if e := ValidateDirectSpend(tx, prev, height, trigger, k, headers); e != nil {
			return 0, e
		}
		if trigger != nil && height >= *trigger {
			b, e := CheckBundlePlacement(tx, prev, true)
			if e != nil {
				return 0, e
			}
			if b != nil {
				for _, en := range b.Entries {
					if en.Kind == 0x00 || en.Kind == 0x03 {
						directInfo.NamedEscrowOutputs[en.OutIndex] = true
					}
				}
			}
		}
	}
	// §4 (8.4): every escrow-form output in every transaction must be named
	// by an E3/E5 entry in this transaction's bundle. Transactions without a
	// bundle (pre-trigger, challenge/settlement, carrier-only) cannot create one.
	bundle, be := CheckBundlePlacement(tx, prev, trigger != nil && height >= *trigger)
	if be != nil {
		return 0, be
	}
	// Validate each E input and collect its evidence-fixed outputs.
	spends := []EscrowSpend{}
	for i, p := range prev {
		if IsEscrowSPK(p.Script) {
			sp, e := ValidateEscrowInput(tx, i, coins[i], height, trigger, k, w, headers)
			if e != nil {
				return 0, e
			}
			spends = append(spends, sp)
		}
	}
	// Remove transaction-created escrow outputs first (the output each direct E3/E5 entry names).
	removed := map[uint64]bool{}
	for ix := range directInfo.NamedEscrowOutputs {
		if uint64(ix) >= uint64(len(tx.outs)) {
			return 0, errors.New("ALLOC.ESCROW_OUTPUT_MISMATCH")
		}
		removed[uint64(ix)] = true
	}
	// A direct per-pair input funds only its output at the same position.
	// That output is excluded from §9 matching; the pair input contributes no
	// funding to any other output, so its surplus becomes fee.
	if bundle != nil {
		for _, en := range bundle.Entries {
			if en.Kind == 0x04 {
				ix := en.InputIndex
				if ix >= uint64(len(tx.outs)) {
					return 0, errors.New("PAIR.NO_OUTPUT")
				}
				removed[ix] = true
			}
		}
	}
	// Deterministic lowest-index exact matching for every required output, in escrow-input order.
	for _, sp := range spends {
		for _, req := range sp.Required {
			found := -1
			for i, o := range tx.outs {
				if removed[uint64(i)] {
					continue
				}
				if o.value == req.Value && bytes.Equal(o.script, req.Script) {
					found = i
					break
				}
			}
			if found < 0 {
				return 0, errors.New("ALLOC.MISSING_OUTPUT")
			}
			removed[uint64(found)] = true
		}
	}
	// Escrow-form outputs are allowed only when named by a direct entry or
	// consumed as the exact class-0x13 pair required by an E3 challenge.
	named := map[uint32]bool{}
	if bundle != nil {
		for _, en := range bundle.Entries {
			if en.Kind == 0x00 || en.Kind == 0x03 {
				named[en.OutIndex] = true
			}
		}
	}
	for i, o := range tx.outs {
		if IsEscrowSPK(o.script) && !named[uint32(i)] && !removed[uint64(i)] {
			return 0, errors.New("ALLOC.UNNAMED_ESCROW_OUTPUT")
		}
	}
	// Unmatched outputs may be funded only by non-escrowed inputs. E3/E5 direct inputs and E inputs are escrowed.
	var nonEscrow uint64
	for i, p := range prev {
		if IsEscrowSPK(p.Script) {
			continue
		}
		if hasEC && ecSet[i] && trigger != nil && height >= *trigger {
			b, _ := CheckBundlePlacement(tx, prev, true)
			isEscrowed := false
			if b != nil {
				for _, en := range b.Entries {
					if int(en.InputIndex) == i && (en.Kind == 0x00 || en.Kind == 0x03 || en.Kind == 0x04) {
						isEscrowed = true
					}
				}
			}
			if isEscrowed {
				continue
			}
		}
		if ^uint64(0)-nonEscrow < p.Amount {
			return 0, errors.New("ALLOC.ES4")
		}
		nonEscrow += p.Amount
	}
	var unmatched uint64
	for i, o := range tx.outs {
		if removed[uint64(i)] {
			continue
		}
		if ^uint64(0)-unmatched < o.value {
			return 0, errors.New("ALLOC.ES4")
		}
		unmatched += o.value
	}
	if unmatched > nonEscrow {
		return 0, errors.New("ALLOC.ES4")
	}
	var inTotal, outTotal uint64
	for _, p := range prev {
		if ^uint64(0)-inTotal < p.Amount {
			return 0, errors.New("ALLOC.ES4")
		}
		inTotal += p.Amount
	}
	for _, o := range tx.outs {
		if ^uint64(0)-outTotal < o.value {
			return 0, errors.New("ALLOC.ES4")
		}
		outTotal += o.value
	}
	if outTotal > inTotal {
		return 0, errors.New("ALLOC.ES4")
	}
	fee := inTotal - outTotal
	// Keep this diagnostic tied to actual computed transaction values.
	_ = fmt.Sprintf("fee=%d", fee)
	return fee, nil
}

type AttemptResult struct {
	Actual  string
	Fee     uint64
	Reason  string
	Matched bool
}

func attemptKey(scenario, label string) string { return scenario + "\x00" + label }
func replayAllAttempts(v J) (int, int, int, map[string]AttemptResult) {
	total, pass, fail := 0, 0, 0
	results := map[string]AttemptResult{}
	for _, sv := range arr(v["scenarios"]) {
		s := obj(sv)
		params := obj(s["params"])
		var c ChainState
		if e := c.init(arr(s["funding"]), params["T"], uint32(num(params["d"]))); e != nil {
			fmt.Printf("ATTEMPT_RESULT\t%s\tSCENARIO_INIT_ERROR\t%s\n", str(s["name"]), e)
			continue
		}
		for _, stv := range arr(s["steps"]) {
			st := obj(stv)
			if n, ok := st["empty_blocks"]; ok {
				if e := c.Empty(num(n)); e != nil {
					fmt.Printf("ATTEMPT_RESULT\t%s\tCHAIN_ERROR\t%s\n", str(s["name"]), e)
				}
				continue
			}
			if st["block"] != nil {
				b, e := blockFromJSON(st["block"], uint32(num(st["height"])))
				if e == nil {
					e = c.Connect(b)
				}
				if e != nil {
					fmt.Printf("ATTEMPT_RESULT\t%s\tCHAIN_ERROR\t%s\n", str(s["name"]), e)
				}
				continue
			}
			if st["reorg"] != nil {
				r := obj(st["reorg"])
				bs := []SimBlock{}
				for _, bv := range arr(r["connect"]) {
					b, e := blockFromJSON(bv, 0)
					if e == nil {
						bs = append(bs, b)
					}
				}
				if e := c.Reorg(num(r["disconnect"]), bs, uint32(num(st["height_after"]))); e != nil {
					fmt.Printf("ATTEMPT_RESULT\t%s\tREORG_ERROR\t%s\n", str(s["name"]), e)
				}
				continue
			}
			if st["attempt"] == nil {
				continue
			}
			total++
			label := str(st["attempt"])
			raw, e := hexDecode(str(st["tx"]))
			var actual string
			var reason string
			var fee uint64
			if e != nil {
				actual = "invalid"
				reason = "ENC.TRUNCATED"
			} else {
				tx, pe := parseTx(raw)
				if pe != nil {
					actual = "invalid"
					reason = "ENC.TRUNCATED"
				} else {
					coins, ce := c.AttemptCoins(raw)
					if ce != nil {
						actual = "invalid"
						reason = ce.Error()
					} else {
						prev := make([]Prevout, len(coins))
						for i, coin := range coins {
							prev[i] = Prevout{coin.Amount, coin.Script}
						}
						fee, pe = ValidateES8Transaction(tx, prev, coins, uint32(num(st["height"])), c.Trigger, uint64(num(params["k"])), uint64(num(params["W"])), c.Headers)
						if pe != nil {
							actual = "invalid"
							reason = pe.Error()
						} else {
							actual = "valid"
							reason = "—"
						}
					}
				}
			}
			expect := str(st["expect"])
			wantFee := num(st["fee"])
			wantReason := str(st["reason"])
			ok := actual == expect
			if ok && actual == "valid" {
				ok = fee == wantFee
			}
			if ok && actual == "invalid" && boolVal(st["single_violation"]) {
				ok = reason == wantReason
			}
			results[attemptKey(str(s["name"]), label)] = AttemptResult{Actual: actual, Fee: fee, Reason: reason, Matched: ok}
			if ok {
				pass++
			} else {
				fail++
			}
			status := "FAIL"
			if ok {
				status = "PASS"
			}
			af := "—"
			if actual == "valid" {
				af = fmt.Sprint(fee)
			}
			rf := "—"
			if actual == "invalid" {
				rf = reason
			}
			fmt.Printf("ATTEMPT_RESULT\t%s\t%s\texpected=%s\tactual=%s\texpected_fee=%s\tactual_fee=%s\texpected_reason=%s\tactual_reason=%s\t%s\n", str(s["name"]), label, expect, actual, feeText(st["fee"]), af, wantReason, rf, status)
		}
	}
	return total, pass, fail, results
}
func feeText(v interface{}) string {
	if v == nil {
		return "—"
	}
	return fmt.Sprint(num(v))
}

func stateBeforeAttempt(scenario J, label string) (ChainState, J, error) {
	params := obj(scenario["params"])
	var c ChainState
	if e := c.init(arr(scenario["funding"]), params["T"], uint32(num(params["d"]))); e != nil {
		return c, nil, e
	}
	for _, stv := range arr(scenario["steps"]) {
		st := obj(stv)
		if st["attempt"] != nil && str(st["attempt"]) == label {
			return c, st, nil
		}
		if n, ok := st["empty_blocks"]; ok {
			if e := c.Empty(num(n)); e != nil {
				return c, nil, e
			}
			continue
		}
		if st["block"] != nil {
			b, e := blockFromJSON(st["block"], uint32(num(st["height"])))
			if e == nil {
				e = c.Connect(b)
			}
			if e != nil {
				return c, nil, e
			}
			continue
		}
		if st["reorg"] != nil {
			r := obj(st["reorg"])
			bs := []SimBlock{}
			for _, bv := range arr(r["connect"]) {
				b, e := blockFromJSON(bv, 0)
				if e == nil {
					bs = append(bs, b)
				}
			}
			if e := c.Reorg(num(r["disconnect"]), bs, uint32(num(st["height_after"]))); e != nil {
				return c, nil, e
			}
		}
	}
	return c, nil, errors.New("attempt not found")
}

func validateVectorTx(c ChainState, st J, params J) (uint64, error) {
	raw, e := hexDecode(str(st["tx"]))
	if e != nil {
		return 0, e
	}
	tx, e := parseTx(raw)
	if e != nil {
		return 0, e
	}
	coins, e := c.AttemptCoins(raw)
	if e != nil {
		return 0, e
	}
	prev := make([]Prevout, len(coins))
	for i, coin := range coins {
		prev[i] = Prevout{coin.Amount, coin.Script}
	}
	return ValidateES8Transaction(tx, prev, coins, uint32(num(st["height"])), c.Trigger, uint64(num(params["k"])), uint64(num(params["W"])), c.Headers)
}

func sameCompactList(got []uint64, want interface{}) bool {
	a := arr(want)
	if len(got) != len(a) {
		return false
	}
	for i, x := range got {
		if x != num(a[i]) {
			return false
		}
	}
	return true
}

func walkthroughAudit(v J) (int, int) {
	pass, fail := 0, 0
	ck := func(name string, ok bool, detail string) {
		status := "FAIL"
		if ok {
			status = "PASS"
			pass++
		} else {
			fail++
		}
		fmt.Printf("WALKTHROUGH\t%s\t%s\t%s\n", name, status, detail)
	}
	var scenario J
	for _, sv := range arr(v["scenarios"]) {
		if str(obj(sv)["name"]) == "e3_race_and_e1_rescue" {
			scenario = obj(sv)
		}
	}
	if scenario == nil {
		ck("E3/E1 scenario located", false, "missing scenario")
		return pass, fail
	}
	e3, e1, params := obj(v["walkthrough_E3_U_to_E"]), obj(v["walkthrough_E1_rescue_with_fee"]), obj(scenario["params"])

	// Bob's direct E3 spend: rebuild the descriptor from the real UTXO and compare the serialized vector descriptor.
	cb, bst, be := stateBeforeAttempt(scenario, "thief E3 spend of U, creating E")
	var bobFee uint64
	var bobErr error
	if be == nil {
		bobFee, bobErr = validateVectorTx(cb, bst, params)
	}
	bobRaw := mustHex(str(e3["bob_e3_spend"]))
	bobMatch := be == nil && bytes.Equal(bobRaw, mustHex(str(bst["tx"])))
	bobDescriptorMatch := false
	if be == nil {
		tx, _ := parseTx(bobRaw)
		coins, ce := cb.AttemptCoins(bobRaw)
		if ce == nil {
			prev := make([]Prevout, len(coins))
			for i, c := range coins {
				prev[i] = Prevout{c.Amount, c.Script}
			}
			bundle, er := CheckBundlePlacement(tx, prev, true)
			if er == nil && bundle != nil {
				for _, ent := range bundle.Entries {
					if ent.Kind == 3 {
						in := tx.ins[ent.InputIndex]
						d := EscrowDescriptor{UTXID: in.prev, UVout: in.index, Amount: prev[ent.InputIndex].Amount, PrevSPK: prev[ent.InputIndex].Script, Class: 3, DestSPK: ent.Destination, CommitH: ent.CommitH}
						enc, ee := d.Encode()
						expected := mustHex(str(obj(e3["descriptor_of_E"])["serialized"]))
						if ee == nil && bytes.Equal(enc, expected) && ent.CommitH == uint32(num(e3["bob_declared_bound"])) {
							bobDescriptorMatch = true
						}
					}
				}
			}
		}
	}
	ck("E3 Bob direct spend and descriptor", be == nil && bobErr == nil && bobMatch && bobDescriptorMatch && bobFee == 500, fmt.Sprintf("fee=%d error=%v tx_match=%v descriptor_match=%v", bobFee, bobErr, bobMatch, bobDescriptorMatch))

	// Alice's E3 challenge verifies her exact committed form, change list, anchor height and bound.
	ce, cst, cex := stateBeforeAttempt(scenario, "owner E3 challenge of E (lower bound), paying the 0x13 re-escrow")
	var aliceFee uint64
	var aliceErr error
	if cex == nil {
		aliceFee, aliceErr = validateVectorTx(ce, cst, params)
	}
	// Reproduce the revision 8.5 evidence result byte-for-byte: the challenge
	// must carry the original descriptor and committed descriptor, require the
	// exact 0x13 pair, and the supplied settlement must spend that re-escrow.
	aliceEvidenceMatch := walkthroughReescrowMatches(mustHex(str(e3["alice_challenge"])), mustHex(str(obj(e3["descriptor_of_E"])["serialized"])), mustHex(str(obj(e3["alice_re_escrow_descriptor"])["serialized"])), uint32(num(obj(e3["alice_re_escrow_descriptor"])["settlement_height"]))) && walkthroughSettlementMatches(mustHex(str(e3["re_escrow_settlement"])), mustHex(str(e3["alice_challenge"])), mustHex(str(obj(e3["alice_re_escrow_descriptor"])["serialized"])))
	ck("E3 Alice challenge, leaf and priority", cex == nil && aliceErr == nil && aliceEvidenceMatch && aliceFee == 0, fmt.Sprintf("fee=%d error=%v evidence_match=%v", aliceFee, aliceErr, aliceEvidenceMatch))

	// E1 rescue: pre-trigger committed transaction and declared change list are recovered byte-for-byte.
	cr, rst, re := stateBeforeAttempt(scenario, "rescue (E1) challenge of the same E; conflicts with the owner's E3 challenge")
	var rescueFee uint64
	var rescueErr error
	if re == nil {
		rescueFee, rescueErr = validateVectorTx(cr, rst, params)
	}
	rescueRaw := mustHex(str(e1["rescue_challenge"]))
	rescueEqual := re == nil && bytes.Equal(rescueRaw, mustHex(str(rst["tx"])))
	rescueEvidenceMatch := false
	if re == nil {
		tx, _ := parseTx(rescueRaw)
		for _, in := range tx.ins {
			coin, exists := cr.UTXO[outpointKey(in.prev, in.index)]
			if exists && IsEscrowSPK(coin.Script) && len(in.wit) == 1 {
				ev, er := ParseEscrowEvidence(in.wit[0])
				if er == nil && ev.Anchor != nil {
					rescueEvidenceMatch = bytes.Equal(ev.CommittedTx, mustHex(str(e1["rescue_committed_before_T"]))) && sameCompactList(ev.Change, e1["rescue_change_list"]) && ev.Anchor.Height == uint32(num(e1["anchor_height"])) && len(ev.OwnDescriptor) == 0 && bytes.Equal(ev.Descriptor, mustHex(str(obj(e3["descriptor_of_E"])["serialized"])))
				}
			}
		}
	}
	ck("E1 rescue challenge, outputs and fee", re == nil && rescueErr == nil && rescueEqual && rescueEvidenceMatch && rescueFee == num(e1["fee_from_E"]), fmt.Sprintf("fee=%d error=%v evidence_match=%v", rescueFee, rescueErr, rescueEvidenceMatch))
	p85, f85 := walkthrough85Audit(v)
	pass += p85
	fail += f85
	return pass, fail
}

func PreForkConsensus(tx Tx, prev []Prevout) error {
	if len(prev) != len(tx.ins) {
		return errors.New("TX.MISSING_INPUT")
	}
	for i, p := range prev {
		if IsCarrierSPK(p.Script) || IsEscrowSPK(p.Script) {
			continue
		}
		if IsEllipticCurveSPK(p.Script) {
			if e := verifyECInputWithSHRINCS(tx, prev, i, false); e != nil {
				return e
			}
			continue
		}
		return errors.New("PROTO.OUTPUT_TYPE")
	}
	return nil
}

func preForkAudit(v J) (int, int) {
	checked, pass := 0, 0
	for _, sv := range arr(v["scenarios"]) {
		s := obj(sv)
		for _, stv := range arr(s["steps"]) {
			st := obj(stv)
			if st["attempt"] == nil || st["pre_fork_rules"] == nil {
				continue
			}
			checked++
			actual := "accepted"
			c, _, e := stateBeforeAttempt(s, str(st["attempt"]))
			if e != nil {
				actual = "rejected"
			} else {
				raw, er := hexDecode(str(st["tx"]))
				if er != nil {
					actual = "rejected"
				} else {
					tx, er := parseTx(raw)
					if er != nil {
						actual = "rejected"
					} else {
						coins, er := c.AttemptCoins(raw)
						if er != nil {
							actual = "rejected"
						} else {
							prev := make([]Prevout, len(coins))
							for i, coin := range coins {
								prev[i] = Prevout{coin.Amount, coin.Script}
							}
							if PreForkConsensus(tx, prev) != nil {
								actual = "rejected"
							}
						}
					}
				}
			}
			ok := actual == str(st["pre_fork_rules"])
			if ok {
				pass++
			}
			status := "FAIL"
			if ok {
				status = "PASS"
			}
			fmt.Printf("PREFORK\t%s\t%s\texpected=%s\tactual=%s\t%s\n", str(s["name"]), str(st["attempt"]), str(st["pre_fork_rules"]), actual, status)
		}
	}
	return checked, pass
}

// walkthroughEvidence extracts the escrow evidence item from a one-escrow-input
// walkthrough transaction. It rejects ambiguous transactions rather than
// silently selecting the first evidence-looking witness.
func walkthroughEvidence(raw []byte) (Tx, EscrowEvidence, error) {
	tx, err := parseTx(raw)
	if err != nil {
		return Tx{}, EscrowEvidence{}, err
	}
	if !bytes.Equal(serializeTx(tx, true), raw) {
		return Tx{}, EscrowEvidence{}, errors.New("ENC.NONCANONICAL")
	}
	var found *EscrowEvidence
	for _, in := range tx.ins {
		for _, item := range in.wit {
			ev, e := ParseEscrowEvidence(item)
			if e == nil {
				if found != nil {
					return Tx{}, EscrowEvidence{}, errors.New("walkthrough: multiple escrow evidence items")
				}
				copy := ev
				found = &copy
			}
		}
	}
	if found == nil {
		return Tx{}, EscrowEvidence{}, errors.New("walkthrough: escrow evidence missing")
	}
	return tx, *found, nil
}

func walkthroughOutputsMatch(challenge Tx, committedRaw []byte, change []uint64, replaceIndex int, replacement []byte) bool {
	committed, err := parseTx(committedRaw)
	if err != nil {
		return false
	}
	changed := map[uint64]bool{}
	for _, i := range change {
		if changed[i] || i >= uint64(len(committed.outs)) {
			return false
		}
		changed[i] = true
	}
	used := make([]bool, len(challenge.outs))
	for i, o := range committed.outs {
		if changed[uint64(i)] {
			continue
		}
		wantScript := o.script
		if i == replaceIndex {
			wantScript = replacement
		}
		found := -1
		for j, got := range challenge.outs {
			if !used[j] && got.value == o.value && bytes.Equal(got.script, wantScript) {
				found = j
				break
			}
		}
		if found < 0 {
			return false
		}
		used[found] = true
	}
	return true
}

func expectedReescrow(priorRaw, ownRaw []byte, settlement uint32) ([]byte, error) {
	prior, err := DecodeDescriptor(priorRaw)
	if err != nil {
		return nil, err
	}
	own, err := DecodeDescriptor(ownRaw)
	if err != nil {
		return nil, err
	}
	if own.Class != 3 || !sameU(prior, own) {
		return nil, errors.New("CHAL.E3_DESCRIPTOR")
	}
	d := EscrowDescriptor{UTXID: append([]byte{}, prior.UTXID...), UVout: prior.UVout, Amount: prior.Amount,
		PrevSPK: append([]byte{}, prior.PrevSPK...), Class: 0x13, DestSPK: append([]byte{}, own.DestSPK...),
		CommitH: own.CommitH, SettlementHeight: settlement}
	return d.Encode()
}

func walkthroughReescrowMatches(challengeRaw, priorRaw, expectedRD []byte, settlement uint32) bool {
	challenge, ev, err := walkthroughEvidence(challengeRaw)
	if err != nil {
		return false
	}
	if ev.Kind != 0x10 || !bytes.Equal(ev.Descriptor, priorRaw) || len(ev.OwnDescriptor) == 0 {
		return false
	}
	rd, err := expectedReescrow(ev.Descriptor, ev.OwnDescriptor, settlement)
	if err != nil || !bytes.Equal(rd, expectedRD) {
		return false
	}
	committed, err := parseTx(ev.CommittedTx)
	if err != nil {
		return false
	}
	ownSPK := escrowScript(ev.OwnDescriptor)
	escrowIndex := -1
	for i, o := range committed.outs {
		if IsEscrowSPK(o.script) {
			if escrowIndex >= 0 || !bytes.Equal(o.script, ownSPK) {
				return false
			}
			escrowIndex = i
			if o.value != numFromDescriptor(priorRaw) {
				return false
			}
		}
	}
	if escrowIndex < 0 {
		return false
	}
	return walkthroughOutputsMatch(challenge, ev.CommittedTx, ev.Change, escrowIndex, escrowScript(rd))
}

func numFromDescriptor(raw []byte) uint64 {
	d, e := DecodeDescriptor(raw)
	if e != nil {
		return ^uint64(0)
	}
	return d.Amount
}

func walkthroughE1Matches(challengeRaw, priorRaw []byte) bool {
	challenge, ev, err := walkthroughEvidence(challengeRaw)
	if err != nil {
		return false
	}
	if ev.Kind != 0x10 || !bytes.Equal(ev.Descriptor, priorRaw) || len(ev.OwnDescriptor) != 0 {
		return false
	}
	committed, err := parseTx(ev.CommittedTx)
	if err != nil {
		return false
	}
	for _, o := range committed.outs {
		if IsEscrowSPK(o.script) {
			return false
		}
	}
	return walkthroughOutputsMatch(challenge, ev.CommittedTx, ev.Change, -1, nil)
}

func walkthroughSettlementMatches(settlementRaw, challengeRaw, rdRaw []byte) bool {
	settle, ev, err := walkthroughEvidence(settlementRaw)
	if err != nil {
		return false
	}
	if ev.Kind != 0x11 || !bytes.Equal(ev.Descriptor, rdRaw) || len(settle.ins) != 1 {
		return false
	}
	challenge, err := parseTx(challengeRaw)
	if err != nil || len(challenge.outs) == 0 {
		return false
	}
	wantID := hash256(serializeTx(challenge, false))
	if !bytes.Equal(settle.ins[0].prev, wantID) {
		return false
	}
	d, err := DecodeDescriptor(rdRaw)
	if err != nil {
		return false
	}
	for _, o := range settle.outs {
		if o.value == d.Amount && bytes.Equal(o.script, d.DestSPK) {
			return true
		}
	}
	return false
}

func walkthrough85Audit(v J) (int, int) {
	pass, fail := 0, 0
	ck := func(name string, ok bool, detail string) {
		status := "FAIL"
		if ok {
			status = "PASS"
			pass++
		} else {
			fail++
		}
		fmt.Printf("WALKTHROUGH\t%s\t%s\t%s\n", name, status, detail)
	}
	alice := obj(v["walkthrough_E3_U_to_E"])
	prior := mustHex(str(obj(alice["descriptor_of_E"])["serialized"]))
	aliceRD := mustHex(str(obj(alice["alice_re_escrow_descriptor"])["serialized"]))
	aliceChallenge := mustHex(str(alice["alice_challenge"]))
	_, aliceEv, aliceEvErr := walkthroughEvidence(aliceChallenge)
	aliceCommitted := mustHex(str(alice["alice_committed_tx"]))
	aliceChange := sameCompactList(aliceEv.Change, alice["alice_change_list"])
	aliceAnchor := aliceEv.Anchor != nil && aliceEv.Anchor.Height == uint32(num(alice["alice_anchor_height"]))
	aliceMatch := aliceEvErr == nil && bytes.Equal(aliceEv.CommittedTx, aliceCommitted) && aliceChange && aliceAnchor && aliceEv.Anchor != nil && walkthroughReescrowMatches(aliceChallenge, prior, aliceRD, uint32(num(obj(alice["alice_re_escrow_descriptor"])["settlement_height"])))
	aliceSettle := walkthroughSettlementMatches(mustHex(str(alice["re_escrow_settlement"])), aliceChallenge, aliceRD)
	ck("E3 Alice 0x13 descriptor, required output and settlement", aliceMatch && aliceSettle, fmt.Sprintf("descriptor_output_match=%v settlement_match=%v", aliceMatch, aliceSettle))

	self := obj(v["walkthrough_85_self_challenge"])
	eDesc := mustHex(str(obj(self["descriptor_of_E"])["serialized"]))
	eObj, eErr := DecodeDescriptor(eDesc)
	eTx, eParse := parseTx(mustHex(str(self["thief_e5_spend"])))
	eOutput := false
	eRoundTrip, eRoundTripErr := eObj.Encode()
	if eErr == nil && eParse == nil && eRoundTripErr == nil && bytes.Equal(eRoundTrip, eDesc) && eObj.Class == 5 {
		for _, o := range eTx.outs {
			if o.value == eObj.Amount && bytes.Equal(o.script, escrowScript(eDesc)) {
				eOutput = true
			}
		}
	}
	ck("8.5 self-challenge initial E5 escrow descriptor", eErr == nil && eParse == nil && eOutput, fmt.Sprintf("class=0x%02x escrow_output_match=%v", eObj.Class, eOutput))

	rd1 := mustHex(str(obj(self["re_escrow_1"])["serialized"]))
	rd2 := mustHex(str(obj(self["re_escrow_2"])["serialized"]))
	s1 := uint32(num(obj(self["re_escrow_1"])["settlement_height"]))
	s2 := uint32(num(obj(self["re_escrow_2"])["settlement_height"]))
	first := walkthroughReescrowMatches(mustHex(str(self["thief_self_challenge"])), eDesc, rd1, s1)
	ck("8.5 thief self-challenge creates first 0x13", first, fmt.Sprintf("descriptor_output_match=%v settlement_height=%d", first, s1))
	second := walkthroughReescrowMatches(mustHex(str(self["thief_second_challenge"])), rd1, rd2, s2)
	d1, de1 := DecodeDescriptor(rd1)
	d2, de2 := DecodeDescriptor(rd2)
	if de1 != nil || de2 != nil || d1.SettlementHeight != d2.SettlementHeight || d2.CommitH >= d1.CommitH || !sameU(d1, d2) {
		second = false
	}
	ck("8.5 lower-bound second challenge preserves settlement height", second, fmt.Sprintf("descriptor_output_match=%v settlement_1=%d settlement_2=%d", second, d1.SettlementHeight, d2.SettlementHeight))
	rescue := walkthroughE1Matches(mustHex(str(self["owner_rescue_challenge"])), rd2)
	ck("8.5 owner E1 rescue is final", rescue, fmt.Sprintf("committed_outputs_match=%v", rescue))
	return pass, fail
}

// pairChallengeSignatureHash reconstructs the legacy SIGHASH_SINGLE|ANYONECANPAY
// digest from the challenge's pair fields, without constructing a broadcast tx.
func pairChallengeSignatureHash(d EscrowDescriptor, ev EscrowEvidence, pubScript []byte) ([]byte, error) {
	i := int(ev.PairIndex)
	if i < 0 || i > 19998 {
		return nil, errors.New("PAIR.INDEX_RANGE")
	}
	if i >= 20000 {
		return nil, errors.New("PAIR.INDEX_RANGE")
	}
	inputs := make([]TxIn, i+1)
	for j := range inputs {
		inputs[j] = TxIn{prev: make([]byte, 32), index: 0xffffffff, seq: 0xffffffff}
	}
	inputs[i] = TxIn{prev: append([]byte{}, d.UTXID...), index: d.UVout, script: nil, seq: ev.PairSequence}
	outputs := make([]TxOut, i+1)
	for j := 0; j < i; j++ {
		outputs[j] = TxOut{value: ^uint64(0), script: nil}
	}
	outputs[i] = TxOut{value: ev.PairOutValue, script: append([]byte{}, ev.PairOutScript...)}
	tx := Tx{version: ev.PairVersion, ins: inputs, outs: outputs, lock: ev.PairLockTime}
	raw := serializeTx(tx, false)
	return legacySigHash(raw, stripCodeSeparators(pubScript), i, 0x83)
}

// ValidatePairChallenge implements §19 steps 1-8 for escrow evidence kind 0x12.
func ValidatePairChallenge(d EscrowDescriptor, ev EscrowEvidence, trigger *uint32, headers map[uint32][]byte) ([]RequiredOutput, error) {
	spk := d.PrevSPK
	p2pk := (len(spk) == 35 && spk[0] == 33 && spk[34] == 0xac) || (len(spk) == 67 && spk[0] == 65 && spk[66] == 0xac)
	p2pkh := len(spk) == 25 && bytes.Equal(spk[:3], []byte{0x76, 0xa9, 0x14}) && spk[23] == 0x88 && spk[24] == 0xac
	if !p2pk && !p2pkh {
		return nil, errors.New("PAIR.SCRIPT_TYPE")
	}
	if ev.PairIndex > 19998 {
		return nil, errors.New("PAIR.INDEX_RANGE")
	}
	if len(ev.PairWitness) != 0 {
		return nil, errors.New("PAIR.WITNESS")
	}
	pushes, err := parseDirectPushes(ev.PairScriptSig)
	if err != nil {
		return nil, err
	}
	var sig, pub []byte
	if p2pkh {
		if len(pushes) != 2 {
			return nil, errors.New("PAIR.SCRIPTSIG")
		}
		sig, pub = pushes[0], pushes[1]
		if !bytes.Equal(hash160(pub), spk[3:23]) {
			return nil, errors.New("SIG.P2PKH_KEY")
		}
	} else {
		if len(pushes) != 1 {
			return nil, errors.New("PAIR.SCRIPTSIG")
		}
		sig, pub = pushes[0], spk[1:len(spk)-1]
	}
	if len(sig) == 0 || sig[len(sig)-1] != 0x83 {
		return nil, errors.New("PAIR.SIGHASH")
	}
	digest, err := pairChallengeSignatureHash(d, ev, spk)
	if err != nil {
		return nil, err
	}
	if !ecdsaVerify(pub, sig[:len(sig)-1], digest) {
		if p2pkh {
			return nil, errors.New("SIG.P2PKH")
		}
		return nil, errors.New("SIG.P2PK")
	}
	if !derSignatureLowS(sig[:len(sig)-1]) {
		return nil, errors.New("PAIR.HIGH_S")
	}
	if trigger == nil || ev.Anchor == nil || ev.Anchor.Height >= *trigger {
		return nil, errors.New("PAIR.CHALLENGE_AFTER_T")
	}
	leafTx := Tx{ins: make([]TxIn, int(ev.PairIndex)+1), outs: make([]TxOut, int(ev.PairIndex)+1)}
	for j := range leafTx.ins {
		leafTx.ins[j] = TxIn{prev: make([]byte, 32), index: 0xffffffff, seq: 0xffffffff}
	}
	for j := range leafTx.outs {
		leafTx.outs[j] = TxOut{value: ^uint64(0)}
	}
	leafTx.ins[ev.PairIndex] = TxIn{prev: append([]byte{}, d.UTXID...), index: d.UVout, script: append([]byte{}, ev.PairScriptSig...), seq: ev.PairSequence, wit: ev.PairWitness}
	leafTx.outs[ev.PairIndex] = TxOut{value: ev.PairOutValue, script: append([]byte{}, ev.PairOutScript...)}
	leaf, err := pairLeaf(leafTx, Prevout{Amount: d.Amount, Script: d.PrevSPK}, int(ev.PairIndex))
	if err != nil {
		return nil, err
	}
	if err = VerifyAnchorProof(leaf, *ev.Anchor, headers); err != nil {
		return nil, err
	}
	if IsEscrowSPK(ev.PairOutScript) {
		return nil, errors.New("CHAL.E1_ESCROW")
	}
	if ev.PairOutValue > d.Amount {
		return nil, errors.New("CHAL.OUTPUTS_EXCEED")
	}
	return []RequiredOutput{{Value: ev.PairOutValue, Script: append([]byte{}, ev.PairOutScript...)}}, nil
}

// PairChallengeBlankBudget enforces the block-wide sum of challenge positions.
func PairChallengeBlankBudget(positions []uint32, budget uint64) error {
	var total uint64
	for _, i := range positions {
		if i > 19998 {
			return errors.New("PAIR.INDEX_RANGE")
		}
		total += uint64(i)
		if total > budget {
			return errors.New("PAIR.BLOCK_BUDGET")
		}
	}
	return nil
}
