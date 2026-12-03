// Package md4 implements the MD4 message digest algorithm (RFC 1320),
// built only on the Go standard library.
//
// MD4 is not provided by Go's crypto/ package (unlike MD5/SHA-1/SHA-2),
// and NTLM hashing -- which CryptRox supports for detection/cracking
// parity with other tools -- is defined as MD4 over the UTF-16LE encoding
// of a password. Rather than pull in a third-party module for a single,
// small, fully-specified algorithm, CryptRox implements it here directly,
// following the same project convention as internal/kdf's hand-rolled
// PBKDF2: a from-scratch implementation checked against the algorithm's
// own published test vectors (see md4_test.go).
//
// MD4 is cryptographically broken and is implemented here solely as a
// building block for NTLM compatibility, never as a general-purpose or
// recommended hash.
package md4

import "encoding/binary"

// Size is the length, in bytes, of an MD4 checksum.
const Size = 16

// BlockSize is MD4's internal block size in bytes.
const BlockSize = 64

// Sum returns the MD4 checksum of data.
func Sum(data []byte) [Size]byte {
	padded := pad(data)

	a0, b0, c0, d0 := uint32(0x67452301), uint32(0xefcdab89), uint32(0x98badcfe), uint32(0x10325476)

	var x [16]uint32
	for start := 0; start < len(padded); start += BlockSize {
		block := padded[start : start+BlockSize]
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(block[i*4:])
		}

		a, b, c, d := a0, b0, c0, d0

		// Round 1: F, message words in order, no additive constant.
		for i := 0; i < 16; i++ {
			f := (b & c) | (^b & d)
			t := leftRotate(a+f+x[i], shift1[i%4])
			a, b, c, d = d, t, b, c
		}

		// Round 2: G, message words permuted, constant 0x5A827999.
		for i := 0; i < 16; i++ {
			k := order2[i]
			g := (b & c) | (b & d) | (c & d)
			t := leftRotate(a+g+x[k]+0x5A827999, shift2[i%4])
			a, b, c, d = d, t, b, c
		}

		// Round 3: H, message words permuted differently, constant 0x6ED9EBA1.
		for i := 0; i < 16; i++ {
			k := order3[i]
			h := b ^ c ^ d
			t := leftRotate(a+h+x[k]+0x6ED9EBA1, shift3[i%4])
			a, b, c, d = d, t, b, c
		}

		a0 += a
		b0 += b
		c0 += c
		d0 += d
	}

	var out [Size]byte
	binary.LittleEndian.PutUint32(out[0:4], a0)
	binary.LittleEndian.PutUint32(out[4:8], b0)
	binary.LittleEndian.PutUint32(out[8:12], c0)
	binary.LittleEndian.PutUint32(out[12:16], d0)
	return out
}

var (
	shift1 = [4]uint32{3, 7, 11, 19}
	shift2 = [4]uint32{3, 5, 9, 13}
	shift3 = [4]uint32{3, 9, 11, 15}

	order2 = [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
	order3 = [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
)

func leftRotate(x uint32, c uint32) uint32 {
	return (x << c) | (x >> (32 - c))
}

// pad appends MD4's padding (a single 0x80 byte, zero bytes up to a
// length congruent to 56 mod 64, then the original bit length as a
// little-endian 64-bit integer) to data and returns the padded copy.
func pad(data []byte) []byte {
	bitLen := uint64(len(data)) * 8

	padded := make([]byte, len(data), len(data)+1+64+8)
	copy(padded, data)
	padded = append(padded, 0x80)
	for len(padded)%BlockSize != 56 {
		padded = append(padded, 0x00)
	}

	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], bitLen)
	padded = append(padded, lenBuf[:]...)
	return padded
}
