package main

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	slLayers           = 5
	slXMSSHeight       = 9
	slFORSHeight       = 13
	slFORSCount        = 10
	slWOTSChains       = 35
	slWOTSSize         = slWOTSChains * 16
	slXMSSSigSize      = slWOTSSize + slXMSSHeight*16
	slFORSigSize       = slFORSCount * (slFORSHeight + 1) * 16
	slHypertreeSigSize = slLayers * slXMSSSigSize
	slSignatureSize    = 16 + slFORSigSize + slHypertreeSigSize
)

func slHash(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}
func slAddr(height byte, index uint64, typ byte, w1, w2, w3 uint32) []byte {
	a := make([]byte, 22)
	a[0] = height
	binary.BigEndian.PutUint64(a[1:9], index)
	a[9] = typ
	binary.BigEndian.PutUint32(a[10:14], w1)
	binary.BigEndian.PutUint32(a[14:18], w2)
	binary.BigEndian.PutUint32(a[18:22], w3)
	return a
}
func slF(pk, a, m []byte) []byte    { return slHash(pk, make([]byte, 48), a, m)[:16] }
func slH(pk, a, m []byte) []byte    { return slHash(pk, make([]byte, 48), a, m)[:16] }
func slT(pk, a, m []byte) []byte    { return slHash(pk, make([]byte, 48), a, m)[:16] }
func slPRF(pk, sk, a []byte) []byte { return slHash(pk, make([]byte, 48), a, sk)[:16] }
func slBaseB(in []byte, b, count int) []uint32 {
	out := make([]uint32, count)
	bit := 0
	for i := 0; i < count; i++ {
		var v uint32
		for j := 0; j < b; j++ {
			pos := bit + j
			v <<= 1
			if pos < len(in)*8 {
				v |= uint32((in[pos/8] >> (7 - uint(pos%8))) & 1)
			}
		}
		out[i] = v
		bit += b
	}
	return out
}
func slWOTSIndexes(m []byte) []uint32 {
	ix := slBaseB(m, 4, 32)
	sum := uint32(0)
	for _, v := range ix {
		sum += v
	}
	cs := uint32(480) - sum
	ix = append(ix, (cs>>8)&15, (cs>>4)&15, cs&15)
	return ix
}
func slWOTSFromSig(sig, msg, pk []byte, layer byte, tree uint64, leaf uint32) []byte {
	if len(sig) != slWOTSSize || len(msg) != 16 {
		return nil
	}
	ix := slWOTSIndexes(msg)
	chains := make([]byte, 0, slWOTSSize)
	for i := 0; i < slWOTSChains; i++ {
		node := append([]byte(nil), sig[i*16:(i+1)*16]...)
		for j := ix[i]; j < 15; j++ {
			node = slF(pk, slAddr(layer, tree, 0, uint32(leaf), uint32(i), j), node)
		}
		chains = append(chains, node...)
	}
	return slT(pk, slAddr(layer, tree, 1, uint32(leaf), 0, 0), chains)
}
func slXMSSFromSig(sig, msg, pk []byte, layer byte, tree uint64, leaf uint32) []byte {
	if len(sig) != slXMSSSigSize || leaf >= 1<<slXMSSHeight {
		return nil
	}
	node := slWOTSFromSig(sig[:slWOTSSize], msg, pk, layer, tree, leaf)
	if node == nil {
		return nil
	}
	auth := sig[slWOTSSize:]
	for k := 0; k < slXMSSHeight; k++ {
		parent := slAddr(layer, tree, 2, 0, uint32(k+1), leaf>>uint(k+1))
		sib := auth[k*16 : (k+1)*16]
		pair := make([]byte, 0, 32)
		if (leaf>>uint(k))&1 == 1 {
			pair = append(pair, sib...)
			pair = append(pair, node...)
		} else {
			pair = append(pair, node...)
			pair = append(pair, sib...)
		}
		node = slH(pk, parent, pair)
	}
	return node
}
func slFORSFromSig(sig, digest, pk []byte, tree uint64, leaf uint32) []byte {
	if len(sig) != slFORSigSize {
		return nil
	}
	indexes := slBaseB(digest, slFORSHeight, slFORSCount)
	roots := make([]byte, 0, slFORSCount*16)
	for i := 0; i < slFORSCount; i++ {
		base := i * (slFORSHeight + 1) * 16
		pre := sig[base : base+16]
		idx := uint64(i*(1<<slFORSHeight)) + uint64(indexes[i])
		node := slF(pk, slAddr(0, tree, 3, leaf, 0, uint32(idx)), pre)
		for j := 0; j < slFORSHeight; j++ {
			sib := sig[base+16*(j+1) : base+16*(j+2)]
			parentIdx := uint32(idx >> uint(j+1))
			a := slAddr(0, tree, 3, leaf, uint32(j+1), parentIdx)
			pair := make([]byte, 0, 32)
			if (idx>>uint(j))&1 == 1 {
				pair = append(pair, sib...)
				pair = append(pair, node...)
			} else {
				pair = append(pair, node...)
				pair = append(pair, sib...)
			}
			node = slH(pk, a, pair)
		}
		roots = append(roots, node...)
	}
	return slT(pk, slAddr(0, tree, 4, leaf, 0, 0), roots)
}
func slHMsg(r, pk, root, msg []byte) []byte {
	inner := slHash(r, pk, root, msg)
	return slHash(r, pk, inner, make([]byte, 4))
}
func slVerify(msg, sig, ctx, pub []byte) bool {
	if len(sig) != slSignatureSize || len(ctx) > 255 || len(pub) != 48 {
		return false
	}
	// SHRINCS 0.2.0 binds stateless signatures to the stateful root
	// by prepending sf_root to the message before SLH-DSA context framing.
	boundMessage := make([]byte, 0, 16+len(msg))
	boundMessage = append(boundMessage, pub[32:48]...)
	boundMessage = append(boundMessage, msg...)
	m := make([]byte, 0, 2+len(ctx)+len(boundMessage))
	m = append(m, 0, byte(len(ctx)))
	m = append(m, ctx...)
	m = append(m, boundMessage...)
	r := sig[:16]
	pk := pub[:16]
	root := pub[16:32]
	digest := slHMsg(r, pk, root, m)
	forsDigest := digest[:17]
	treeBytes := digest[17:22]
	tree := binary.BigEndian.Uint64(append(make([]byte, 3), treeBytes...)) & ((uint64(1) << 36) - 1)
	leaf := uint32(binary.BigEndian.Uint16(digest[22:24]) & 0x1ff)
	fors := slFORSFromSig(sig[16:16+slFORSigSize], forsDigest, pk, tree, leaf)
	if fors == nil {
		return false
	}
	hs := sig[16+slFORSigSize:]
	node := fors
	for j := 0; j < slLayers; j++ {
		layerSig := hs[j*slXMSSSigSize : (j+1)*slXMSSSigSize]
		node = slXMSSFromSig(layerSig, node, pk, byte(j), tree, leaf)
		if node == nil {
			return false
		}
		leaf = uint32(tree & ((1 << slXMSSHeight) - 1))
		tree >>= slXMSSHeight
	}
	var diff byte
	for i := 0; i < 16; i++ {
		diff |= node[i] ^ root[i]
	}
	return diff == 0
}
