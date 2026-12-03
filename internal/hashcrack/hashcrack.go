// Package hashcrack computes common hash digests and offers a simple
// dictionary (wordlist) or single-candidate attack against a target hash:
// it hashes each candidate and reports whether any matches. This is the
// same category of thing as `john`/`hashcat` in "check candidates from a
// wordlist you already have" mode -- it never attempts to reverse a hash
// mathematically, because that isn't possible; it only tests guesses.
//
// MD5, SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512 use the Go standard
// library directly. NTLM (MD4 over the UTF-16LE encoding of the input) is
// supported via CryptRox's own from-scratch MD4 implementation
// (internal/md4), since MD4 is not in the standard library; see that
// package's doc comment for why it's hand-rolled rather than an added
// dependency. bcrypt is deliberately not included here: a correct bcrypt
// implementation needs Blowfish and bcrypt's specific key schedule, which
// are a much larger undertaking to verify correctly than MD4, so CryptRox
// doesn't attempt it in this offline build. Identifying a likely bcrypt
// hash is still supported elsewhere (see the detect package); only
// cracking is not.
package hashcrack

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"

	"cryptrox/internal/md4"
)

// Algorithm identifies a supported hash family.
type Algorithm string

const (
	MD5    Algorithm = "MD5"
	SHA1   Algorithm = "SHA-1"
	SHA224 Algorithm = "SHA-224"
	SHA256 Algorithm = "SHA-256"
	SHA384 Algorithm = "SHA-384"
	SHA512 Algorithm = "SHA-512"
	NTLM   Algorithm = "NTLM"
)

// Supported reports whether a is a hash family CryptRox can compute and
// therefore crack by candidate-testing.
func Supported(a Algorithm) bool {
	switch a {
	case MD5, SHA1, SHA224, SHA256, SHA384, SHA512, NTLM:
		return true
	default:
		return false
	}
}

// ParseAlgorithm maps a case-insensitive, human-typed algorithm name (as
// might be given on the command line) to an Algorithm. It accepts a few
// common spellings for each family (e.g. "sha256", "sha-256").
func ParseAlgorithm(s string) (Algorithm, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "md5":
		return MD5, true
	case "sha1", "sha-1":
		return SHA1, true
	case "sha224", "sha-224":
		return SHA224, true
	case "sha256", "sha-256":
		return SHA256, true
	case "sha384", "sha-384":
		return SHA384, true
	case "sha512", "sha-512":
		return SHA512, true
	case "ntlm":
		return NTLM, true
	default:
		return "", false
	}
}

// HashHex computes the hex-encoded digest of data using algorithm. For
// NTLM, data is treated as the UTF-8 bytes of the original text and is
// re-encoded as UTF-16LE before hashing, matching NTLM's definition.
func HashHex(algorithm Algorithm, data []byte) (string, error) {
	switch algorithm {
	case MD5:
		sum := md5.Sum(data)
		return hex.EncodeToString(sum[:]), nil
	case SHA1:
		sum := sha1.Sum(data)
		return hex.EncodeToString(sum[:]), nil
	case SHA224:
		sum := sha256.Sum224(data)
		return hex.EncodeToString(sum[:]), nil
	case SHA256:
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	case SHA384:
		sum := sha512.Sum384(data)
		return hex.EncodeToString(sum[:]), nil
	case SHA512:
		sum := sha512.Sum512(data)
		return hex.EncodeToString(sum[:]), nil
	case NTLM:
		sum := md4.Sum(utf16LE(string(data)))
		return hex.EncodeToString(sum[:]), nil
	default:
		return "", fmt.Errorf("unsupported algorithm for cracking: %s", algorithm)
	}
}

// utf16LE encodes s as UTF-16LE bytes, the encoding NTLM hashes are
// defined over.
func utf16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(buf[i*2:], u)
	}
	return buf
}

// matches reports whether candidate's hash equals targetHex, comparing
// case-insensitively since hex digests are sometimes written in uppercase.
func matches(algorithm Algorithm, candidate string, targetHex string) (bool, error) {
	sum, err := HashHex(algorithm, []byte(candidate))
	if err != nil {
		return false, err
	}
	return strings.EqualFold(sum, targetHex), nil
}

// TrySingle tests one candidate string against targetHex.
func TrySingle(algorithm Algorithm, candidate string, targetHex string) (bool, error) {
	return matches(algorithm, candidate, targetHex)
}

// Result describes the outcome of a wordlist attack.
type Result struct {
	Found     bool
	Match     string // the candidate that matched, if Found
	LineNo    int    // 1-based line number of the match, if Found
	Attempted int    // total number of candidates tested
}

// ProgressFunc is called periodically during a wordlist attack so the
// caller can show progress on a slow run; attempted is the running count.
type ProgressFunc func(attempted int)

// TryWordlist reads wordlistPath one line at a time (so arbitrarily large
// wordlists don't need to fit in memory) and tests each line (with
// surrounding whitespace trimmed) against targetHex. It stops at the first
// match. progress, if non-nil, is called every reportEvery candidates.
func TryWordlist(algorithm Algorithm, targetHex string, wordlistPath string, reportEvery int, progress ProgressFunc) (Result, error) {
	f, err := os.Open(wordlistPath)
	if err != nil {
		return Result{}, fmt.Errorf("opening wordlist %s: %w", wordlistPath, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Allow long lines (some wordlists include long passphrases).
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNo := 0
	attempted := 0
	for scanner.Scan() {
		lineNo++
		candidate := strings.TrimRight(scanner.Text(), "\r\n")
		if candidate == "" {
			continue
		}
		attempted++

		ok, err := matches(algorithm, candidate, targetHex)
		if err != nil {
			return Result{Attempted: attempted}, err
		}
		if ok {
			return Result{Found: true, Match: candidate, LineNo: lineNo, Attempted: attempted}, nil
		}

		if progress != nil && reportEvery > 0 && attempted%reportEvery == 0 {
			progress(attempted)
		}
	}
	if err := scanner.Err(); err != nil {
		return Result{Attempted: attempted}, fmt.Errorf("reading wordlist %s: %w", wordlistPath, err)
	}

	return Result{Found: false, Attempted: attempted}, nil
}
