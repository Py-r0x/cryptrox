// Package detect makes best-guess identifications of common text formats:
// hash digests (MD5, SHA-1, SHA-256, SHA-512, bcrypt) and Base64 encoding.
//
// These are heuristics only. A hex string of the right length is not proof
// of which algorithm produced it -- many algorithms share output lengths
// and character sets -- so every result carries that caveat and nothing in
// this package should be treated as a certain identification.
package detect

import (
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
)

// Kind identifies the category of a detection result.
type Kind int

const (
	// KindNone means no recognizable format was detected.
	KindNone Kind = iota
	// KindHash means the input plausibly looks like a hash digest.
	KindHash
	// KindBase64 means the input plausibly looks like Base64-encoded data.
	KindBase64
)

// Result describes a best-guess detection.
type Result struct {
	Kind Kind
	// Label is a short human-readable name, e.g. "SHA-256" or "Base64".
	Label string
	// Explanation is a longer, user-facing caveat/explanation to show
	// alongside the guess (e.g. that hashes are one-way, or that length
	// alone cannot prove the algorithm).
	Explanation string
	// Legacy is true for formats CryptRox recommends against using for
	// new security purposes (MD5, SHA-1).
	Legacy bool
}

var (
	hexRe    = regexp.MustCompile(`^[a-fA-F0-9]+$`)
	bcryptRe = regexp.MustCompile(`^\$2[aby]\$\d{2}\$[A-Za-z0-9./]{53}$`)
	base64Re = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// hashCandidate describes one hash format CryptRox can recognize by length.
type hashCandidate struct {
	label    string
	hexChars int
	legacy   bool
}

var hashCandidatesByLength = []hashCandidate{
	{"MD5", 32, true},
	{"SHA-1", 40, true},
	{"SHA-224", 56, false},
	{"SHA-256", 64, false},
	{"SHA-384", 96, false},
	{"SHA-512", 128, false},
}

// Identify makes a best-guess identification of s. It checks bcrypt and
// hex-based hash digests first, then Base64. It returns a Result with
// Kind == KindNone if nothing recognizable was found.
func Identify(s string) Result {
	trimmed := strings.TrimSpace(s)

	if bcryptRe.MatchString(trimmed) {
		return Result{
			Kind:  KindHash,
			Label: "bcrypt hash",
			Explanation: "This has the structure of a bcrypt hash (a $2a$/$2b$/$2y$ prefix, a cost factor, " +
				"and a salt+hash payload). Hashes are one-way: there is no way to \"decrypt\" a bcrypt hash " +
				"back into the original input, only to check a guess against it.",
		}
	}

	if hexRe.MatchString(trimmed) {
		for _, c := range hashCandidatesByLength {
			if len(trimmed) == c.hexChars {
				explanation := "This is " + lengthAndCharsetNote(c.label, c.hexChars) +
					" Hashes are one-way: CryptRox (and nothing else) can \"decrypt\" a hash back into its " +
					"original input, only compare it against guesses."
				if c.legacy {
					explanation += " " + c.label + " is considered a legacy format and is not recommended for " +
						"new security uses (integrity checks, password storage, etc.); prefer SHA-256 or stronger."
				}
				if c.hexChars == 32 {
					explanation += " A 32-character hex string is also the length of an NTLM hash, so this " +
						"could be MD5 or NTLM -- CryptRox can't tell which from length and character set alone."
				}
				return Result{
					Kind:        KindHash,
					Label:       c.label,
					Explanation: explanation,
					Legacy:      c.legacy,
				}
			}
		}
	}

	if looksLikeBase64(trimmed) {
		return Result{
			Kind:  KindBase64,
			Label: "Base64",
			Explanation: "This looks like Base64-encoded data. Base64 is an encoding, not encryption -- it " +
				"makes binary-safe text out of data but provides no secrecy, since anyone can decode it.",
		}
	}

	return Result{Kind: KindNone}
}

// lengthAndCharsetNote builds the "this could plausibly be X" caveat text,
// making clear that a length/charset match is not certainty.
func lengthAndCharsetNote(label string, hexChars int) string {
	return "a " + strconv.Itoa(hexChars) + "-character hexadecimal string, which is the length produced by " + label +
		". That length and character set alone cannot prove the algorithm, though -- other formats, or " +
		"truncated/encoded data, can look identical."
}

// looksLikeBase64 applies a few practical checks beyond "matches the
// character set", since plenty of plain hex strings or short words also
// technically satisfy the Base64 alphabet.
func looksLikeBase64(s string) bool {
	if len(s) == 0 || len(s)%4 != 0 {
		return false
	}
	// Require a reasonable minimum length so short common words/identifiers
	// aren't flagged as Base64.
	if len(s) < 8 {
		return false
	}
	if !base64Re.MatchString(s) {
		return false
	}
	// Padding, if present, must only appear at the end.
	if strings.Contains(strings.TrimRight(s, "="), "=") {
		return false
	}
	if _, err := base64.StdEncoding.DecodeString(s); err != nil {
		return false
	}
	// A purely hexadecimal string that happens to satisfy the Base64
	// alphabet is far more likely to actually be hex (e.g. a hash) than
	// Base64, so don't claim Base64 for it.
	if hexRe.MatchString(s) {
		return false
	}
	return true
}
