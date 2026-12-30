package main

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	shrincsFXMSSHeight      = 255
	shrincsWOTSCChainCount  = 32
	shrincsWOTSCConstantSum = 240
	shrincsAddrWOTSCHash    = 16
	shrincsAddrWOTSCPK      = 17
	shrincsAddrFXMSSTree    = 18
	shrincsAddrWOTSGrind    = 22
)

func shrincsBE(v uint64, n int) []byte {
	out := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		out[i] = byte(v)
		v >>= 8
	}
	return out
}

// SHRINCS addresses are 22-byte, big-endian ADRS records: height, index,
// type, and three 32-bit payload words.
func shrincsAddress(height byte, index uint64, typ byte, w1, w2, w3 uint32) []byte {
	a := make([]byte, 22)
	a[0] = height
	binary.BigEndian.PutUint64(a[1:9], index)
	a[9] = typ
	binary.BigEndian.PutUint32(a[10:14], w1)
	binary.BigEndian.PutUint32(a[14:18], w2)
	binary.BigEndian.PutUint32(a[18:22], w3)
	return a
}

func shrincsHash16(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)[:16]
}

func shrincsF(pkSeed, address, node []byte) []byte {
	return shrincsHash16(pkSeed, make([]byte, 48), address, node)
}
func shrincsH(pkSeed, address, children []byte) []byte {
	return shrincsHash16(pkSeed, make([]byte, 48), address, children)
}
func shrincsTSF(pkSeed, address, chains []byte) []byte {
	return shrincsHash16(pkSeed, make([]byte, 48), address, chains)
}

func shrincsBase4(input []byte, count int) []byte {
	// The specification's base_2b reads high-order groups first and treats
	// absent trailing input bits as zero. Here 32 nibbles fit in 16 bytes.
	out := make([]byte, count)
	for i := 0; i < count; i++ {
		b := input[i/2]
		if i%2 == 0 {
			out[i] = b >> 4
		} else {
			out[i] = b & 0x0f
		}
	}
	return out
}

func shrincsStatefulMessageDigest(randomizer, pkSeed, sfRoot []byte, leafHeight byte, leafIndex uint64, message []byte) []byte {
	leaf := append([]byte{leafHeight}, shrincsBE(leafIndex, 8)...)
	inner := sha256.Sum256(append(append(append(append([]byte{}, randomizer...), pkSeed...), sfRoot...), append(leaf, message...)...))
	outer := make([]byte, 0, 16+16+32+9)
	outer = append(outer, randomizer...)
	outer = append(outer, pkSeed...)
	outer = append(outer, inner[:]...)
	outer = append(outer, leaf...)
	digest := sha256.Sum256(outer)
	return digest[:]
}

func shrincsWOTSCFromSignature(signature, digest, pkSeed []byte, leafHeight byte, leafIndex uint64) ([]byte, bool) {
	if len(signature) != 514 || len(digest) != 32 || len(pkSeed) != 16 {
		return nil, false
	}
	counter := binary.BigEndian.Uint16(signature[:2])
	grindAddr := shrincsAddress(leafHeight, leafIndex, shrincsAddrWOTSGrind, 0, 0, 0)
	gh := shrincsHash16(pkSeed, make([]byte, 48), grindAddr[:10], digest, make([]byte, 8), shrincsBE(uint64(counter), 2))
	indexes := shrincsBase4(gh, shrincsWOTSCChainCount)
	sum := 0
	for _, x := range indexes {
		sum += int(x)
	}
	if sum != shrincsWOTSCConstantSum {
		return nil, false
	}

	chains := make([]byte, 0, 512)
	for i := 0; i < shrincsWOTSCChainCount; i++ {
		node := append([]byte(nil), signature[2+i*16:2+(i+1)*16]...)
		for step := indexes[i]; step < 15; step++ {
			addr := shrincsAddress(leafHeight, leafIndex, shrincsAddrWOTSCHash, 0, uint32(i), uint32(step))
			node = shrincsF(pkSeed, addr, node)
		}
		chains = append(chains, node...)
	}
	pkAddr := shrincsAddress(leafHeight, leafIndex, shrincsAddrWOTSCPK, 0, 0, 0)
	return shrincsTSF(pkSeed, pkAddr, chains), true
}

func shrincsFXMSSRoot(leafIndex uint64, leafHeight byte, fxmssSig, digest, pkSeed []byte) ([]byte, bool) {
	depth := shrincsFXMSSHeight - int(leafHeight)
	expected := 514 + depth*16
	if depth < 1 || len(fxmssSig) != expected {
		return nil, false
	}
	node, ok := shrincsWOTSCFromSignature(fxmssSig[:514], digest, pkSeed, leafHeight, leafIndex)
	if !ok {
		return nil, false
	}
	auth := fxmssSig[514:]
	for level := 0; level < depth; level++ {
		ancestor := leafIndex >> uint(level)
		parentHeight := byte(int(leafHeight) + level + 1)
		parentIndex := ancestor >> 1
		addr := shrincsAddress(parentHeight, parentIndex, shrincsAddrFXMSSTree, 0, 0, 0)
		sibling := auth[level*16 : (level+1)*16]
		children := make([]byte, 0, 32)
		if ancestor&1 == 0 {
			children = append(children, node...)
			children = append(children, sibling...)
		} else {
			children = append(children, sibling...)
			children = append(children, node...)
		}
		node = shrincsH(pkSeed, addr, children)
	}
	return node, true
}

// verifySHRINCSSignature implements the SHRINCS 0.2.0 stateful FXMSS path.
// Indicator 255 remains deliberately unsupported until step 3c.
func verifySHRINCSSignature(msg, signature []byte, context string, publicKey []byte) bool {
	if len(context) > 255 || len(publicKey) != 48 || len(signature) == 0 {
		return false
	}
	indicator := signature[0]
	if indicator == 255 {
		return slVerify(msg, signature[1:], []byte(context), publicKey)
	}
	leafHeight := indicator
	depth := 255 - int(leafHeight)
	if depth < 1 || len(signature) < 1+16+1+514 {
		return false
	}
	indexSize := (min(depth, 64) + 7) / 8
	if len(signature) < 17+indexSize {
		return false
	}
	leafIndex := uint64(0)
	for _, b := range signature[17 : 17+indexSize] {
		leafIndex = (leafIndex << 8) | uint64(b)
	}
	if depth < 64 && leafIndex >= (uint64(1)<<uint(depth)) {
		return false
	}
	fxmssSig := signature[17+indexSize:]
	if len(fxmssSig) != 514+16*depth {
		return false
	}

	pkSeed := publicKey[:16]
	slRoot := publicKey[16:32]
	sfRoot := publicKey[32:48]
	bound := make([]byte, 0, 2+len(context)+16+len(msg))
	bound = append(bound, 0, byte(len(context)))
	bound = append(bound, []byte(context)...)
	bound = append(bound, slRoot...)
	bound = append(bound, msg...)
	digest := shrincsStatefulMessageDigest(signature[1:17], pkSeed, sfRoot, leafHeight, leafIndex, bound)
	root, ok := shrincsFXMSSRoot(leafIndex, leafHeight, fxmssSig, digest, pkSeed)
	if !ok {
		return false
	}
	// Constant-time comparison for the recovered 16-byte public root.
	var diff byte
	for i := 0; i < 16; i++ {
		diff |= root[i] ^ sfRoot[i]
	}
	return diff == 0
}
