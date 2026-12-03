// Package cli implements CryptRox's command-line interface: argument
// parsing and the four modes of operation (automatic detection, Base64
// decode, encrypt, decrypt).
package cli

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"cryptrox/internal/banner"
	"cryptrox/internal/cryptoengine"
	"cryptrox/internal/detect"
	"cryptrox/internal/hashcrack"
	"cryptrox/internal/passwordprompt"
)

const helpText = `CryptRox - inspect strings and files, and encrypt/decrypt them.

USAGE:
  cryptrox                             Launch interactive mode (menu-driven)
  cryptrox <string> [<string> ...]     Guess the format of one or more strings
  cryptrox <filename>                  Guess the format of a file's contents
  cryptrox -e <string> [<string> ...]  Encrypt one or more strings
  cryptrox -e <filename>               Encrypt a file (writes <filename>.crx)
  cryptrox -d <string> [<string> ...]  Decrypt one or more CryptRox strings
  cryptrox -d <filename>               Decrypt a CryptRox file
  cryptrox --decode <string>           Explicitly Base64-decode a string
  cryptrox --hash <algo> <string> ...  Compute a hash digest of input(s)
  cryptrox --hash <algo> <filename>    Compute a hash digest of a file
  cryptrox -h | --help                 Show this help

FLAGS:
  -e            Encrypt the given input(s)
  -d            Decrypt the given input(s) (CryptRox ciphertext only)
  --decode      Base64-decode the given input(s), with no confirmation
  --hash <algo> Compute a hash digest using <algo> (md5, sha1, sha224,
                sha256, sha384, sha512, ntlm)
  --force       Overwrite an existing output file instead of refusing
  -h, --help    Show this help

EXAMPLES:
  cryptrox
      With no arguments at all, CryptRox shows the banner and walks you
      through entering a string or file. A recognized hash or CryptRox
      ciphertext goes straight into cracking/decryption (dictionary attack
      or a single passphrase guess). Input that matches nothing instead
      offers to encrypt it, hash it, Base64-encode it, or let you force a
      specific format onto it.

  cryptrox "5f4dcc3b5aa765d61d8327deb882cf99"
      Inspects the string; CryptRox will guess it looks like an MD5 hash
      and ask you to confirm before saying anything more about it.

  cryptrox "aGVsbG8gd29ybGQ="
      Inspects the string; CryptRox will guess it looks like Base64 and
      offer to decode it after you confirm.

  cryptrox notes.txt
      Reads notes.txt and inspects its contents the same way.

  cryptrox -e "the secret launch code is 4815"
      Prompts for a password (entered twice, hidden) and prints an
      encrypted, Base64-encoded CryptRox blob you can store or send.

  cryptrox -d "Q1JYMQ...=="
      Prompts for the password once and, if it's correct, prints the
      original plaintext.

  cryptrox -e secrets.pdf
      Prompts for a password and writes secrets.pdf.crx (the original
      file is left untouched).

  cryptrox -d secrets.pdf.crx
      Prompts for a password and writes secrets.pdf (add --force to
      overwrite an existing file of that name).

  cryptrox --decode "aGVsbG8="
      Decodes Base64 immediately, no confirmation needed since you asked
      for this explicitly.

  cryptrox --hash sha256 "hello world"
      Prints the SHA-256 digest of the given string.

  cryptrox --hash ntlm "Password1"
      Prints the NTLM digest of the given string.

  cryptrox --hash sha512 notes.txt
      Prints the SHA-512 digest of notes.txt's contents.

NOTES:
  - Format detection (hashes, Base64) is always a best guess. CryptRox
    asks you to confirm before treating a detected hash or Base64 string
    as such, because different formats can look alike. A 32-character hex
    string, in particular, could be MD5 or NTLM -- they can't be told
    apart by length and character set alone.
  - Hashes (MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, NTLM, bcrypt)
    are one-way: CryptRox can identify a likely hash format, or compute
    one with --hash, but can never decrypt or reverse a hash back into
    its original input.
  - Base64 is an encoding, not encryption: it hides nothing and anyone
    can decode it. Use -e/-d for actual confidentiality.
  - Passwords are always entered at a hidden, interactive prompt, never
    as a command-line argument, so they never end up in shell history.
  - bcrypt identification is supported, but bcrypt cracking is not: it
    needs a from-scratch bcrypt implementation this offline build avoids
    (no test vectors to verify it against here). Hash identification,
    --hash generation, and wordlist cracking work for every other
    supported algorithm.
`

// Run parses args and executes the requested CryptRox command.
func Run(args []string) error {
	force, args := extractBoolFlag(args, "--force")
	help, args := extractBoolFlag(args, "-h", "--help")

	if help {
		banner.Print(os.Stdout)
		fmt.Print(helpText)
		return nil
	}

	if len(args) == 0 {
		banner.Print(os.Stdout)
		return runInteractive()
	}

	switch args[0] {
	case "-e":
		return runEncrypt(args[1:], force)
	case "-d":
		return runDecrypt(args[1:], force)
	case "--decode":
		return runDecode(args[1:])
	case "--hash":
		return runHash(args[1:])
	default:
		if strings.HasPrefix(args[0], "-") && args[0] != "-" {
			return fmt.Errorf("unrecognized flag %q (see `cryptrox --help`)", args[0])
		}
		return runAuto(args)
	}
}

// extractBoolFlag removes the first occurrence of any of names from args
// (wherever it appears) and reports whether it was found.
func extractBoolFlag(args []string, names ...string) (bool, []string) {
	for i, a := range args {
		for _, name := range names {
			if a == name {
				rest := make([]string, 0, len(args)-1)
				rest = append(rest, args[:i]...)
				rest = append(rest, args[i+1:]...)
				return true, rest
			}
		}
	}
	return false, args
}

// ---------------------------------------------------------------------
// Automatic detection mode
// ---------------------------------------------------------------------

func runAuto(operands []string) error {
	for i, operand := range operands {
		if i > 0 {
			fmt.Println()
		}
		if err := inspectOne(operand); err != nil {
			fmt.Fprintf(os.Stderr, "cryptrox: %s: %v\n", operand, err)
		}
	}
	return nil
}

func inspectOne(operand string) error {
	data, isFile, err := loadOperand(operand)
	if err != nil {
		return err
	}

	if isFile {
		fmt.Printf("File: %s (%d bytes)\n", operand, len(data))
	} else {
		fmt.Printf("Input: %q\n", operand)
	}

	content := strings.TrimSpace(string(data))
	result := detect.Identify(content)

	switch result.Kind {
	case detect.KindNone:
		fmt.Println("No recognizable hash or Base64 pattern was detected.")
		fmt.Println("(This is only a heuristic: the absence of a match doesn't rule out an unusual, custom, or truncated format.)")
		return nil

	case detect.KindHash:
		fmt.Printf("Best guess: %s\n", result.Label)
		fmt.Println(result.Explanation)
		if confirmYesNo(fmt.Sprintf("Treat this as %s? [y/N] ", result.Label)) {
			fmt.Printf("Confirmed as %s. Hashes are one-way, so CryptRox will not (and cannot) attempt to reverse it.\n", result.Label)
			return nil
		}
		return handleDeclinedDetection(content)

	case detect.KindBase64:
		fmt.Printf("Best guess: %s\n", result.Label)
		fmt.Println(result.Explanation)
		if confirmYesNo("Decode this as Base64 now? [y/N] ") {
			decodeAndPrint(content)
			return nil
		}
		return handleDeclinedDetection(content)
	}
	return nil
}

// handleDeclinedDetection is reached when the user answers "no" to a
// detection confirmation; it asks what they'd like to do instead.
func handleDeclinedDetection(content string) error {
	fmt.Println("What would you like to do instead?")
	fmt.Println("  [1] Treat it as plain text (take no further action)")
	fmt.Println("  [2] Try Base64-decoding it anyway")
	fmt.Println("  [3] Skip this input")
	fmt.Print("Choice [1/2/3]: ")

	choice, err := passwordprompt.ReadLine()
	if err != nil {
		return err
	}
	switch strings.TrimSpace(choice) {
	case "2":
		decodeAndPrint(content)
	case "3":
		fmt.Println("Skipped.")
	default:
		fmt.Println("Okay, treating it as plain text; no action taken.")
	}
	return nil
}

func decodeAndPrint(content string) {
	decoded, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		fmt.Printf("Could not Base64-decode this input: %v\n", err)
		return
	}
	fmt.Println("Base64 is an encoding, not encryption -- decoding it does not require (or prove) any secret.")
	printBytesResult("Decoded", decoded)
}

// ---------------------------------------------------------------------
// --decode mode
// ---------------------------------------------------------------------

func runDecode(operands []string) error {
	if len(operands) == 0 {
		return errors.New("--decode requires at least one string or filename")
	}
	for i, operand := range operands {
		if i > 0 {
			fmt.Println()
		}
		data, isFile, err := loadOperand(operand)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptrox: %s: %v\n", operand, err)
			continue
		}
		if isFile {
			fmt.Printf("File: %s\n", operand)
		} else {
			fmt.Printf("Input: %q\n", operand)
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			fmt.Printf("Not valid Base64: %v\n", err)
			continue
		}
		printBytesResult("Decoded", decoded)
	}
	return nil
}

// ---------------------------------------------------------------------
// --hash mode
// ---------------------------------------------------------------------

// runHash computes and prints a hash digest for one or more strings or
// files using the algorithm named by operands[0]. Unlike detection, this
// is not a guess: the caller picked the algorithm, so CryptRox just
// computes it.
func runHash(operands []string) error {
	if len(operands) < 2 {
		return errors.New("--hash requires an algorithm (md5, sha1, sha224, sha256, sha384, sha512, ntlm) " +
			"followed by at least one string or filename")
	}

	algorithm, ok := hashcrack.ParseAlgorithm(operands[0])
	if !ok {
		return fmt.Errorf("unrecognized algorithm %q (expected md5, sha1, sha224, sha256, sha384, sha512, or ntlm)", operands[0])
	}

	failures := 0
	for i, operand := range operands[1:] {
		if i > 0 {
			fmt.Println()
		}
		data, isFile, err := loadOperand(operand)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptrox: %s: %v\n", operand, err)
			failures++
			continue
		}

		// For a literal string, hash the string's own bytes, not a
		// trailing newline or surrounding whitespace that happened to be
		// typed; for a file, hash its exact contents.
		var toHash []byte
		if isFile {
			toHash = data
			fmt.Printf("File: %s\n", operand)
		} else {
			toHash = []byte(operand)
			fmt.Printf("Input: %q\n", operand)
		}

		digest, err := hashcrack.HashHex(algorithm, toHash)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptrox: %s: %v\n", operand, err)
			failures++
			continue
		}
		fmt.Printf("%s: %s\n", algorithm, digest)
	}
	if failures > 0 {
		return fmt.Errorf("%d of %d input(s) failed to hash", failures, len(operands)-1)
	}
	return nil
}

// ---------------------------------------------------------------------
// Encrypt mode
// ---------------------------------------------------------------------

func runEncrypt(operands []string, force bool) error {
	if len(operands) == 0 {
		return errors.New("-e requires at least one string or a filename")
	}

	if len(operands) == 1 && fileExists(operands[0]) {
		if confirmYesNo(fmt.Sprintf("%q is an existing file. Encrypt the file's contents? [y/N] ", operands[0])) {
			return encryptFile(operands[0], force)
		}
		fmt.Println("Okay, treating it as a literal string instead.")
	}

	password, err := passwordprompt.PromptAndConfirm("Enter password to encrypt: ", "Confirm password: ")
	if err != nil {
		return err
	}

	failures := 0
	for i, s := range operands {
		if i > 0 {
			fmt.Println()
		}
		encoded, err := cryptoengine.EncryptText([]byte(s), password)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptrox: could not encrypt %q: %v\n", s, err)
			failures++
			continue
		}
		fmt.Printf("Encrypted: %s\n", encoded)
	}
	if failures > 0 {
		return fmt.Errorf("%d of %d input(s) failed to encrypt", failures, len(operands))
	}
	return nil
}

func encryptFile(path string, force bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}

	outPath := path + ".crx"
	if fileExists(outPath) && !force {
		return fmt.Errorf("output file %s already exists (use --force to overwrite)", outPath)
	}

	password, err := passwordprompt.PromptAndConfirm("Enter password to encrypt: ", "Confirm password: ")
	if err != nil {
		return err
	}

	blob, err := cryptoengine.EncryptBytes(data, password)
	if err != nil {
		return fmt.Errorf("encrypting %s: %w", path, err)
	}

	if err := os.WriteFile(outPath, blob, 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", outPath, err)
	}
	fmt.Printf("Encrypted %s -> %s\n", path, outPath)
	return nil
}

// ---------------------------------------------------------------------
// Decrypt mode
// ---------------------------------------------------------------------

func runDecrypt(operands []string, force bool) error {
	if len(operands) == 0 {
		return errors.New("-d requires at least one string or a filename")
	}

	if len(operands) == 1 && fileExists(operands[0]) {
		if confirmYesNo(fmt.Sprintf("%q is an existing file. Decrypt the file's contents? [y/N] ", operands[0])) {
			return decryptFile(operands[0], force)
		}
		fmt.Println("Okay, treating it as a literal string instead.")
	}

	password, err := passwordprompt.Prompt("Enter password to decrypt: ")
	if err != nil {
		return err
	}

	failures := 0
	for i, s := range operands {
		if i > 0 {
			fmt.Println()
		}
		if !cryptoengine.LooksLikeCryptRoxText(s) {
			fmt.Fprintf(os.Stderr, "cryptrox: %q does not look like CryptRox ciphertext; attempting anyway\n", truncate(s, 40))
		}
		plaintext, err := cryptoengine.DecryptText(s, password)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptrox: could not decrypt %q: %v\n", truncate(s, 40), err)
			failures++
			continue
		}
		printBytesResult("Decrypted", plaintext)
	}
	if failures > 0 {
		return fmt.Errorf("%d of %d input(s) failed to decrypt", failures, len(operands))
	}
	return nil
}

func decryptFile(path string, force bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}

	outPath := deriveDecryptedName(path)
	if fileExists(outPath) && !force {
		return fmt.Errorf("output file %s already exists (use --force to overwrite)", outPath)
	}

	password, err := passwordprompt.Prompt("Enter password to decrypt: ")
	if err != nil {
		return err
	}

	plaintext, err := cryptoengine.DecryptBytes(data, password)
	if err != nil {
		return fmt.Errorf("decrypting %s: %w", path, err)
	}

	if err := os.WriteFile(outPath, plaintext, 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", outPath, err)
	}
	fmt.Printf("Decrypted %s -> %s\n", path, outPath)
	return nil
}

func deriveDecryptedName(path string) string {
	if strings.HasSuffix(path, ".crx") {
		return strings.TrimSuffix(path, ".crx")
	}
	return path + ".dec"
}

// ---------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------

// loadOperand returns the bytes to inspect/decode/decrypt for operand: if
// operand names an existing regular file, its contents are read; otherwise
// operand itself is treated as a literal string.
func loadOperand(operand string) (data []byte, isFile bool, err error) {
	if fileExists(operand) {
		b, err := os.ReadFile(operand)
		if err != nil {
			return nil, true, fmt.Errorf("reading %s: %w", operand, err)
		}
		return b, true, nil
	}
	return []byte(operand), false, nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

// confirmYesNo prints prompt and reads a yes/no answer from the shared
// stdin reader. Anything other than a leading 'y'/'Y' counts as "no",
// matching the "[y/N]" convention used throughout CryptRox's prompts.
func confirmYesNo(prompt string) bool {
	fmt.Print(prompt)
	line, err := passwordprompt.ReadLine()
	if err != nil {
		return false
	}
	line = strings.TrimSpace(strings.ToLower(line))
	return line == "y" || line == "yes"
}

// printBytesResult prints data under label, as text if it is valid UTF-8
// (and reasonably printable), or as a hex dump otherwise.
func printBytesResult(label string, data []byte) {
	if utf8.Valid(data) && isMostlyPrintable(data) {
		fmt.Printf("%s: %s\n", label, string(data))
		return
	}
	fmt.Printf("%s (%d bytes, binary data shown as hex):\n", label, len(data))
	fmt.Println(hexDump(data))
}

func isMostlyPrintable(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	nonPrintable := 0
	for _, b := range data {
		if b < 0x09 || (b > 0x0d && b < 0x20) {
			nonPrintable++
		}
	}
	return float64(nonPrintable)/float64(len(data)) < 0.05
}

func hexDump(data []byte) string {
	var sb strings.Builder
	for i := 0; i < len(data); i += 16 {
		end := i + 16
		if end > len(data) {
			end = len(data)
		}
		sb.WriteString(fmt.Sprintf("%08x  % x\n", i, data[i:end]))
	}
	return strings.TrimRight(sb.String(), "\n")
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
