// Package cryptoengine implements CryptRox's password-based authenticated
// encryption. It combines PBKDF2-HMAC-SHA256 (password -> key) with
// AES-256-GCM (authenticated encryption), using a fresh random salt and
// nonce for every encryption so that encrypting the same plaintext twice
// never produces the same ciphertext.
//
// All of the metadata needed to decrypt (format version, KDF iteration
// count, salt, and nonce) is stored alongside the ciphertext, so the only
// secret the user needs to keep is the password itself.
package cryptoengine

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	"cryptrox/internal/kdf"
)

// magic identifies a CryptRox ciphertext blob so CryptRox can tell its own
// ciphertext apart from arbitrary Base64 or binary data, and give a clear
// error rather than silently mis-decrypting something else.
var magic = [4]byte{'C', 'R', 'X', '1'}

const (
	saltLen    = 16
	nonceLen   = 12 // standard AES-GCM nonce size
	versionLen = 1
	iterLen    = 4 // uint32, big-endian

	// headerLen is the number of bytes before the ciphertext: magic,
	// version, iteration count, salt, and nonce.
	headerLen = len(magic) + versionLen + iterLen + saltLen + nonceLen

	formatVersion = 1
)

// ErrWrongPasswordOrCorrupt is returned when decryption fails. AES-GCM
// authentication does not distinguish between a wrong password and
// corrupted/tampered ciphertext, so CryptRox reports both possibilities.
var ErrWrongPasswordOrCorrupt = errors.New("wrong password, or the data is corrupted/not valid CryptRox ciphertext")

// ErrNotCryptRoxFormat is returned when input does not start with the
// CryptRox magic bytes, i.e. it was never produced by `cryptrox -e`.
var ErrNotCryptRoxFormat = errors.New("input is not recognizable CryptRox ciphertext")

// randomBytes fills and returns an n-byte slice of cryptographically secure
// random data.
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generating random bytes: %w", err)
	}
	return b, nil
}

// newAEAD derives an AES-256-GCM AEAD cipher from password and salt using
// PBKDF2 with the given iteration count.
func newAEAD(password string, salt []byte, iterations int) (cipher.AEAD, error) {
	key := kdf.Key([]byte(password), salt, iterations, kdf.KeyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initializing cipher: %w", err)
	}
	return cipher.NewGCM(block)
}

// EncryptBytes encrypts plaintext with password and returns a self-describing
// CryptRox blob: magic || version || iterations || salt || nonce || ciphertext+tag.
func EncryptBytes(plaintext []byte, password string) ([]byte, error) {
	salt, err := randomBytes(saltLen)
	if err != nil {
		return nil, err
	}
	nonce, err := randomBytes(nonceLen)
	if err != nil {
		return nil, err
	}

	aead, err := newAEAD(password, salt, kdf.DefaultIterations)
	if err != nil {
		return nil, err
	}

	ciphertext := aead.Seal(nil, nonce, plaintext, nil)

	out := make([]byte, 0, headerLen+len(ciphertext))
	out = append(out, magic[:]...)
	out = append(out, formatVersion)

	iterBuf := make([]byte, iterLen)
	binary.BigEndian.PutUint32(iterBuf, uint32(kdf.DefaultIterations))
	out = append(out, iterBuf...)

	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)

	return out, nil
}

// DecryptBytes reverses EncryptBytes: it parses the header from blob,
// re-derives the key from password and the stored salt/iteration count, and
// authenticates and decrypts the ciphertext.
func DecryptBytes(blob []byte, password string) ([]byte, error) {
	if len(blob) < headerLen {
		return nil, ErrNotCryptRoxFormat
	}
	if !bytesEqual(blob[0:len(magic)], magic[:]) {
		return nil, ErrNotCryptRoxFormat
	}

	offset := len(magic)

	version := blob[offset]
	offset += versionLen
	if version != formatVersion {
		return nil, fmt.Errorf("unsupported CryptRox format version %d (this build supports version %d)", version, formatVersion)
	}

	iterations := binary.BigEndian.Uint32(blob[offset : offset+iterLen])
	offset += iterLen

	salt := blob[offset : offset+saltLen]
	offset += saltLen

	nonce := blob[offset : offset+nonceLen]
	offset += nonceLen

	ciphertext := blob[offset:]

	aead, err := newAEAD(password, salt, int(iterations))
	if err != nil {
		return nil, err
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrWrongPasswordOrCorrupt
	}
	return plaintext, nil
}

// EncryptText encrypts plaintext and returns it as a Base64 string, suitable
// for printing to a terminal or pasting into a text file.
func EncryptText(plaintext []byte, password string) (string, error) {
	blob, err := EncryptBytes(plaintext, password)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(blob), nil
}

// DecryptText decodes a Base64-encoded CryptRox blob (as produced by
// EncryptText) and decrypts it.
func DecryptText(encoded string, password string) ([]byte, error) {
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: not valid Base64", ErrNotCryptRoxFormat)
	}
	return DecryptBytes(blob, password)
}

// LooksLikeCryptRoxText reports whether s is plausibly a Base64-encoded
// CryptRox blob, without attempting to decrypt it. It is used to give a
// clearer error message when the user clearly meant to decrypt CryptRox
// ciphertext rather than something else.
func LooksLikeCryptRoxText(s string) bool {
	blob, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return false
	}
	return IsCryptRoxBlob(blob)
}

// IsCryptRoxBlob reports whether raw (not Base64-encoded) bytes start with
// the CryptRox magic header -- i.e. whether this is plausibly a CryptRox
// ciphertext file's raw contents. Because the check is a fixed 4-byte
// magic number plus a minimum length, this is a very high-confidence
// identification compared to the length/charset heuristics used for
// hashes and Base64.
func IsCryptRoxBlob(blob []byte) bool {
	if len(blob) < headerLen {
		return false
	}
	return bytesEqual(blob[0:len(magic)], magic[:])
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
