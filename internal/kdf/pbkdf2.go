// Package kdf implements PBKDF2 (RFC 8018) using HMAC-SHA256, built only on
// the Go standard library (crypto/hmac, crypto/sha256). CryptRox avoids
// third-party dependencies so the project builds offline with nothing but
// the Go toolchain.
package kdf

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

// DefaultIterations is CryptRox's default PBKDF2 iteration count for new
// ciphertext. It follows OWASP's 2023 minimum recommendation for
// PBKDF2-HMAC-SHA256 and is deliberately high to slow down offline
// password-guessing attacks against stolen ciphertext.
const DefaultIterations = 600_000

// KeyLen is the derived key length in bytes, matching AES-256.
const KeyLen = 32

// Key derives a KeyLen-byte key from password and salt using PBKDF2 with
// HMAC-SHA256 as the pseudorandom function, iterated the given number of
// times. The same password, salt, and iteration count always produce the
// same key, which is what allows CryptRox to decrypt data later using only
// the password and the salt/iteration metadata stored with the ciphertext.
func Key(password, salt []byte, iterations int, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()

	numBlocks := (keyLen + hashLen - 1) / hashLen
	derived := make([]byte, 0, numBlocks*hashLen)

	buf := make([]byte, 4)
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(buf, uint32(block))

		prf.Reset()
		prf.Write(salt)
		prf.Write(buf)
		u := prf.Sum(nil)

		t := make([]byte, len(u))
		copy(t, u)

		for i := 1; i < iterations; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}

		derived = append(derived, t...)
	}

	return derived[:keyLen]
}
