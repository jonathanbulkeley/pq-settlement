package main

import "encoding/binary"

// Compact RIPEMD-160 implementation used only for Bitcoin HASH160.
func ripemd160(msg []byte) []byte {
	ml := uint64(len(msg)) * 8
	p := append([]byte{}, msg...)
	p = append(p, 0x80)
	for len(p)%64 != 56 {
		p = append(p, 0)
	}
	var lb [8]byte
	binary.LittleEndian.PutUint64(lb[:], ml)
	p = append(p, lb[:]...)
	r1 := [80]uint8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13}
	r2 := [80]uint8{5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11}
	s1 := [80]uint8{11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6}
	s2 := [80]uint8{8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11}
	kl := [5]uint32{0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e}
	kr := [5]uint32{0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000}
	h0, h1, h2, h3, h4 := uint32(0x67452301), uint32(0xefcdab89), uint32(0x98badcfe), uint32(0x10325476), uint32(0xc3d2e1f0)
	rol := func(x uint32, n uint8) uint32 { return (x << n) | (x >> (32 - n)) }
	f := func(j int, x, y, z uint32) uint32 {
		switch {
		case j < 16:
			return x ^ y ^ z
		case j < 32:
			return (x & y) | (^x & z)
		case j < 48:
			return (x | ^y) ^ z
		case j < 64:
			return (x & z) | (y &^ z)
		default:
			return x ^ (y | ^z)
		}
	}
	for off := 0; off < len(p); off += 64 {
		var x [16]uint32
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(p[off+4*i:])
		}
		a, b, c, d, e := h0, h1, h2, h3, h4
		aa, bb, cc, dd, ee := h0, h1, h2, h3, h4
		for j := 0; j < 80; j++ {
			t := rol(a+f(j, b, c, d)+x[r1[j]]+kl[j/16], s1[j]) + e
			a, e, d, c, b = e, d, rol(c, 10), b, t
			tt := rol(aa+f(79-j, bb, cc, dd)+x[r2[j]]+kr[j/16], s2[j]) + ee
			aa, ee, dd, cc, bb = ee, dd, rol(cc, 10), bb, tt
		}
		t := h1 + c + dd
		h1 = h2 + d + ee
		h2 = h3 + e + aa
		h3 = h4 + a + bb
		h4 = h0 + b + cc
		h0 = t
	}
	out := make([]byte, 20)
	binary.LittleEndian.PutUint32(out[0:], h0)
	binary.LittleEndian.PutUint32(out[4:], h1)
	binary.LittleEndian.PutUint32(out[8:], h2)
	binary.LittleEndian.PutUint32(out[12:], h3)
	binary.LittleEndian.PutUint32(out[16:], h4)
	return out
}
