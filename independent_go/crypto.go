package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
)

type Prevout struct {
	Amount uint64
	Script []byte
}

func sha(b []byte) []byte  { h := sha256.Sum256(b); return h[:] }
func dsha(b []byte) []byte { return sha(sha(b)) }
func txoutSer(o TxOut) []byte {
	b := u64(o.value)
	b = append(b, compact(uint64(len(o.script)))...)
	return append(b, o.script...)
}
func bip143SigHash(tx Tx, idx int, scriptCode []byte, amount uint64, hashType uint32) ([]byte, error) {
	if idx < 0 || idx >= len(tx.ins) {
		return nil, errors.New("input index")
	}
	base := hashType & 0x1f
	anyone := hashType&0x80 != 0
	var hp, hs, ho []byte
	if !anyone {
		b := []byte{}
		for _, in := range tx.ins {
			b = append(b, in.prev...)
			b = append(b, u32(uint64(in.index))...)
		}
		hp = dsha(b)
	}
	if !anyone && base != 2 && base != 3 {
		b := []byte{}
		for _, in := range tx.ins {
			b = append(b, u32(uint64(in.seq))...)
		}
		hs = dsha(b)
	}
	if base != 2 && base != 3 {
		b := []byte{}
		for _, o := range tx.outs {
			b = append(b, txoutSer(o)...)
		}
		ho = dsha(b)
	} else if base == 3 && idx < len(tx.outs) {
		b := []byte{}
		for i := 0; i < idx; i++ {
			b = append(b, make([]byte, 8)...)
			b = append(b, 0xff)
		}
		b = append(b, txoutSer(tx.outs[idx])...)
		ho = dsha(b)
	}
	in := tx.ins[idx]
	b := u32(uint64(tx.version))
	b = append(b, hp...)
	b = append(b, hs...)
	b = append(b, in.prev...)
	b = append(b, u32(uint64(in.index))...)
	b = append(b, compact(uint64(len(scriptCode)))...)
	b = append(b, scriptCode...)
	b = append(b, u64(amount)...)
	b = append(b, u32(uint64(in.seq))...)
	b = append(b, ho...)
	b = append(b, u32(uint64(tx.lock))...)
	b = append(b, u32(uint64(hashType))...)
	return dsha(b), nil
}
func bip341SigMsg(tx Tx, prev []Prevout, idx int, hashType byte) ([]byte, error) {
	if len(prev) != len(tx.ins) || idx < 0 || idx >= len(tx.ins) {
		return nil, errors.New("prevout count/input index")
	}
	base := hashType & 3
	acp := hashType&0x80 != 0
	if hashType != 0 && hashType != 1 && hashType != 2 && hashType != 3 && hashType != 0x81 && hashType != 0x82 && hashType != 0x83 {
		return nil, errors.New("invalid taproot hash type")
	}
	if hashType == 0 {
		base = 1
	}
	b := []byte{hashType}
	b = append(b, u32(uint64(tx.version))...)
	b = append(b, u32(uint64(tx.lock))...)
	if !acp {
		x := []byte{}
		for _, in := range tx.ins {
			x = append(x, in.prev...)
			x = append(x, u32(uint64(in.index))...)
		}
		b = append(b, sha(x)...)
		x = nil
		for _, p := range prev {
			x = append(x, u64(p.Amount)...)
		}
		b = append(b, sha(x)...)
		x = nil
		for _, p := range prev {
			x = append(x, compact(uint64(len(p.Script)))...)
			x = append(x, p.Script...)
		}
		b = append(b, sha(x)...)
		x = nil
		for _, in := range tx.ins {
			x = append(x, u32(uint64(in.seq))...)
		}
		b = append(b, sha(x)...)
	}
	if base != 2 && base != 3 {
		x := []byte{}
		for _, o := range tx.outs {
			x = append(x, txoutSer(o)...)
		}
		b = append(b, sha(x)...)
	}
	b = append(b, 0) // spend_type: ext_flag=0, no annex
	if acp {
		in := tx.ins[idx]
		b = append(b, in.prev...)
		b = append(b, u32(uint64(in.index))...)
		b = append(b, u64(prev[idx].Amount)...)
		b = append(b, compact(uint64(len(prev[idx].Script)))...)
		b = append(b, prev[idx].Script...)
		b = append(b, u32(uint64(in.seq))...)
	} else {
		b = append(b, u32(uint64(idx))...)
	}
	if base == 3 {
		if idx >= len(tx.outs) {
			return nil, errors.New("SIGHASH_SINGLE without output")
		}
		b = append(b, sha(txoutSer(tx.outs[idx]))...)
	}
	return append([]byte{0}, b...), nil
}

// Minimal secp256k1 arithmetic used only for signature verification.
var secP = mustBig("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F")
var secN = mustBig("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
var secGx = mustBig("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
var secGy = mustBig("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8")

func mustBig(s string) *big.Int { x, _ := new(big.Int).SetString(s, 16); return x }

type point struct {
	x, y *big.Int
	inf  bool
}

func mod(x *big.Int) *big.Int { return new(big.Int).Mod(x, secP) }
func pAdd(a, b point) point {
	if a.inf {
		return b
	}
	if b.inf {
		return a
	}
	if a.x.Cmp(b.x) == 0 {
		if mod(new(big.Int).Add(a.y, b.y)).Sign() == 0 {
			return point{inf: true}
		}
		return pDouble(a)
	}
	l := mod(new(big.Int).Mul(new(big.Int).Sub(b.y, a.y), new(big.Int).ModInverse(new(big.Int).Sub(b.x, a.x), secP)))
	x := mod(new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Mul(l, l), a.x), b.x))
	y := mod(new(big.Int).Sub(new(big.Int).Mul(l, new(big.Int).Sub(a.x, x)), a.y))
	return point{x, y, false}
}
func pDouble(a point) point {
	if a.inf || a.y.Sign() == 0 {
		return point{inf: true}
	}
	n := new(big.Int).Mul(big.NewInt(3), new(big.Int).Mul(a.x, a.x))
	d := new(big.Int).Mul(big.NewInt(2), a.y)
	inv := new(big.Int).ModInverse(d, secP)
	if inv == nil {
		return point{inf: true}
	}
	l := mod(new(big.Int).Mul(n, inv))
	x := mod(new(big.Int).Sub(new(big.Int).Mul(l, l), new(big.Int).Mul(big.NewInt(2), a.x)))
	y := mod(new(big.Int).Sub(new(big.Int).Mul(l, new(big.Int).Sub(a.x, x)), a.y))
	return point{x, y, false}
}
func pMul(a point, k *big.Int) point {
	r := point{inf: true}
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = pDouble(r)
		if k.Bit(i) == 1 {
			r = pAdd(r, a)
		}
	}
	return r
}
func liftX(x *big.Int) (point, bool) {
	if x.Sign() < 0 || x.Cmp(secP) >= 0 {
		return point{}, false
	}
	c := mod(new(big.Int).Add(new(big.Int).Mul(new(big.Int).Mul(x, x), x), big.NewInt(7)))
	y := new(big.Int).Exp(c, new(big.Int).Rsh(new(big.Int).Add(secP, big.NewInt(1)), 2), secP)
	if mod(new(big.Int).Mul(y, y)).Cmp(c) != 0 {
		return point{}, false
	}
	if y.Bit(0) == 1 {
		y.Sub(secP, y)
	}
	return point{x, y, false}, true
}
func int32(b []byte) *big.Int { return new(big.Int).SetBytes(b) }
func ecdsaVerify(pub, der, msg []byte) bool {
	if len(msg) != 32 {
		return false
	}
	if len(pub) == 33 { /* compressed */
		x := int32(pub[1:])
		q, ok := liftX(x)
		if !ok {
			return false
		}
		if byte(q.y.Bit(0)) != pub[0]-2 {
			q.y.Sub(secP, q.y)
		}
		_ = q
	} else if len(pub) != 65 {
		return false
	}
	var q point
	if len(pub) == 33 {
		x := int32(pub[1:])
		q, _ = liftX(x)
		if byte(q.y.Bit(0)) != pub[0]-2 {
			q.y.Sub(secP, q.y)
		}
	} else {
		q = point{int32(pub[1:33]), int32(pub[33:]), false}
		if mod(new(big.Int).Sub(new(big.Int).Mul(q.y, q.y), new(big.Int).Add(new(big.Int).Mul(new(big.Int).Mul(q.x, q.x), q.x), big.NewInt(7)))).Sign() != 0 {
			return false
		}
	}
	if len(der) < 8 || der[0] != 0x30 || int(der[1]) != len(der)-2 || der[2] != 2 {
		return false
	}
	lr := int(der[3])
	if lr == 0 || 4+lr+2 > len(der) || der[4]&0x80 != 0 || (lr > 1 && der[4] == 0 && der[5]&0x80 == 0) {
		return false
	}
	rp := 4 + lr
	if der[rp] != 2 {
		return false
	}
	ls := int(der[rp+1])
	if ls == 0 || rp+2+ls != len(der) || der[rp+2]&0x80 != 0 || (ls > 1 && der[rp+2] == 0 && der[rp+3]&0x80 == 0) {
		return false
	}
	r := int32(der[4:rp])
	s := int32(der[rp+2:])
	if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(secN) >= 0 || s.Cmp(secN) >= 0 {
		return false
	}
	// Bitcoin Core's legacy consensus verification normalises high S before
	// ECDSA verification. Per-pair evidence adds its own low-S rule later.
	halfN := new(big.Int).Rsh(new(big.Int).Set(secN), 1)
	if s.Cmp(halfN) > 0 {
		s.Sub(secN, s)
	}
	w := new(big.Int).ModInverse(s, secN)
	if w == nil {
		return false
	}
	z := int32(msg)
	u1 := new(big.Int).Mod(new(big.Int).Mul(z, w), secN)
	u2 := new(big.Int).Mod(new(big.Int).Mul(r, w), secN)
	R := pAdd(pMul(point{secGx, secGy, false}, u1), pMul(q, u2))
	return !R.inf && new(big.Int).Mod(R.x, secN).Cmp(r) == 0
}
func schnorrVerify(pub, sig, msg []byte) bool {
	if len(pub) != 32 || len(sig) != 64 || len(msg) != 32 {
		return false
	}
	P, ok := liftX(int32(pub))
	if !ok {
		return false
	}
	r := int32(sig[:32])
	s := int32(sig[32:])
	if r.Cmp(secP) >= 0 || s.Cmp(secN) >= 0 {
		return false
	}
	challenge := int32(tagged("BIP0340/challenge", append(append(append([]byte{}, sig[:32]...), pub...), msg...)))
	challenge.Mod(challenge, secN)
	R := pAdd(pMul(point{secGx, secGy, false}, s), pMul(P, new(big.Int).Sub(secN, challenge)))
	return !R.inf && R.y.Bit(0) == 0 && R.x.Cmp(r) == 0
}

var _ = binary.LittleEndian
