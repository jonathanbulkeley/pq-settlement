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
func ValidateChallenge(escrow EscrowDescriptor, escrowCoin Coin, ev EscrowEvidence, height uint32, trigger *uint32, k uint32, headers map[uint32][]byte) ([]RequiredOutput, error) {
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
	isE3 := trigger == nil || ev.Anchor.Height >= *trigger
	var own EscrowDescriptor
	var escrowOut = -1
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
		if own.Class != 3 || !sameU(own, escrow) {
			return nil, errors.New("CHAL.E3_DESCRIPTOR")
		}
		if ev.Anchor.Height > own.CommitH {
			return nil, errors.New("CHAL.E3_ABOVE_BOUND")
		}
		for i, o := range committed.outs {
			if IsEscrowSPK(o.script) {
				if escrowOut != -1 {
					return nil, errors.New("CHAL.E3_DESCRIPTOR")
				}
				escrowOut = i
				if o.value != own.Amount || !bytes.Equal(o.script, escrowScript(ev.OwnDescriptor)) {
					return nil, errors.New("CHAL.E3_DESCRIPTOR")
				}
			}
		}
		if escrowOut < 0 {
			return nil, errors.New("CHAL.E3_DESCRIPTOR")
		}
		if escrow.Class == 3 {
			if own.CommitH >= escrow.CommitH {
				return nil, errors.New("CHAL.E3_NOT_OLDER")
			}
		} else if escrow.Class == 5 {
			if escrowCoin.Height < k || own.CommitH > escrowCoin.Height-k {
				return nil, errors.New("CHAL.E3_NOT_K_OLDER")
			}
		}
	}
	// E3's escrow output is not delivered as an escrow output by the challenge;
	// it is replaced by a plain payment to the declared destination.
	change := map[uint64]bool{}
	for _, x := range ev.Change {
		change[x] = true
	}
	required := []RequiredOutput{}
	var requiredValue uint64
	for i, o := range committed.outs {
		if change[uint64(i)] {
			continue
		}
		ro := RequiredOutput{o.value, append([]byte{}, o.script...)}
		if i == escrowOut {
			ro.Script = append([]byte{}, own.DestSPK...)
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
func ValidateEscrowInput(tx Tx, idx int, coin Coin, height uint32, trigger *uint32, k, w uint32, headers map[uint32][]byte) (EscrowSpend, error) {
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
	if ev.Kind != 0x10 && ev.Kind != 0x11 {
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
		if uint64(height) < uint64(coin.Height)+uint64(w) {
			return out, errors.New("ESCROW.EARLY_SETTLEMENT")
		}
		out.Required = []RequiredOutput{{coin.Amount, append([]byte{}, d.DestSPK...)}}
		return out, nil
	}
	if uint64(height) >= uint64(coin.Height)+uint64(w) {
		return out, errors.New("ESCROW.LATE_CHALLENGE")
	}
	req, e := ValidateChallenge(d, coin, ev, height, trigger, k, headers)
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

func ValidateES8Transaction(tx Tx, prev []Prevout, coins []Coin, height uint32, trigger *uint32, k, w uint32, headers map[uint32][]byte) (uint64, error) {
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
	hasEC := false
	for _, p := range prev {
		if IsEllipticCurveSPK(p.Script) {
			hasEC = true
		}
	}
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
	if e := validateEscrowOutputNames(tx, bundle); e != nil {
		return 0, e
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
	// Unmatched outputs may be funded only by non-escrowed inputs. E3/E5 direct inputs and E inputs are escrowed.
	var nonEscrow uint64
	for i, p := range prev {
		if IsEscrowSPK(p.Script) {
			continue
		}
		if hasEC && IsEllipticCurveSPK(p.Script) && trigger != nil && height >= *trigger {
			b, _ := CheckBundlePlacement(tx, prev, true)
			isEscrowed := false
			if b != nil {
				for _, en := range b.Entries {
					if int(en.InputIndex) == i && (en.Kind == 0x00 || en.Kind == 0x03) {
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
						fee, pe = ValidateES8Transaction(tx, prev, coins, uint32(num(st["height"])), c.Trigger, uint32(num(params["k"])), uint32(num(params["W"])), c.Headers)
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
	return ValidateES8Transaction(tx, prev, coins, uint32(num(st["height"])), c.Trigger, uint32(num(params["k"])), uint32(num(params["W"])), c.Headers)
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
	ce, cst, cex := stateBeforeAttempt(scenario, "owner E3 challenge of E (lower bound)")
	var aliceFee uint64
	var aliceErr error
	if cex == nil {
		aliceFee, aliceErr = validateVectorTx(ce, cst, params)
	}
	aliceRaw := mustHex(str(e3["alice_challenge"]))
	challengeEqual := cex == nil && bytes.Equal(aliceRaw, mustHex(str(cst["tx"])))
	aliceEvidenceMatch := false
	if cex == nil {
		tx, _ := parseTx(aliceRaw)
		for _, in := range tx.ins {
			coin, exists := ce.UTXO[outpointKey(in.prev, in.index)]
			if exists && IsEscrowSPK(coin.Script) && len(in.wit) == 1 {
				ev, er := ParseEscrowEvidence(in.wit[0])
				if er == nil && ev.Anchor != nil {
					own, oe := DecodeDescriptor(ev.OwnDescriptor)
					aliceEvidenceMatch = bytes.Equal(ev.CommittedTx, mustHex(str(e3["alice_committed_tx"]))) && sameCompactList(ev.Change, e3["alice_change_list"]) && ev.Anchor.Height == uint32(num(e3["alice_anchor_height"])) && bytes.Equal(ev.Descriptor, mustHex(str(obj(e3["descriptor_of_E"])["serialized"]))) && oe == nil && own.CommitH == uint32(num(e3["alice_declared_bound"]))
				}
			}
		}
	}
	ck("E3 Alice challenge, leaf and priority", cex == nil && aliceErr == nil && challengeEqual && aliceEvidenceMatch && aliceFee == 0, fmt.Sprintf("fee=%d error=%v evidence_match=%v", aliceFee, aliceErr, aliceEvidenceMatch))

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
			if e := verifyECInput(tx, prev, i); e != nil {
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
