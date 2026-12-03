// Interactive mode is what runs when CryptRox is invoked with no arguments
// at all (just `cryptrox`). Instead of printing help and exiting, it shows
// the banner and walks the user through: entering a string or file, seeing
// CryptRox's best guess at its format, and acting on it -- cracking a
// recognized hash or CryptRox ciphertext, or, for input that matches
// nothing, choosing to encrypt it, hash it, Base64-encode it, or force a
// specific format onto it.
package cli

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"cryptrox/internal/cryptoengine"
	"cryptrox/internal/detect"
	"cryptrox/internal/hashcrack"
	"cryptrox/internal/passwordprompt"
)

// defaultWordlistPath is offered as the default when a wordlist path is
// requested; pressing Enter accepts it instead of retyping it every time.
const defaultWordlistPath = "/usr/share/wordlists/rockyou.txt"

// runInteractive drives the whole menu-based session, looping until the
// user declines to analyze another input (or presses Ctrl+C).
func runInteractive() error {
	installInterruptHandler()

	for {
		input, err := promptForInput()
		if err != nil {
			return err
		}
		if input == "" {
			fmt.Println("[i] Nothing entered -- exiting.")
			return nil
		}

		if err := processInteractiveInput(input); err != nil {
			fmt.Fprintf(os.Stderr, "cryptrox: %v\n", err)
		}

		fmt.Println()
		if !confirmYesNo("[+] Analyze another input? [y/N] ") {
			fmt.Println("[i] Goodbye.")
			return nil
		}
		fmt.Println()
	}
}

// installInterruptHandler makes Ctrl+C during interactive mode print a
// short message and exit cleanly, instead of the terminal's default
// (usually silent) termination.
func installInterruptHandler() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		fmt.Println()
		fmt.Println("[!] Operation Aborted...")
		os.Exit(130)
	}()
}

// promptForInput asks for a string or file path and returns it trimmed.
func promptForInput() (string, error) {
	fmt.Print("[+] Enter Input (string or file path): ")
	line, err := passwordprompt.ReadLine()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// processInteractiveInput runs the full detect -> act pipeline for one
// piece of input: CryptRox ciphertext and recognized hash/Base64 shapes
// are acted on directly; anything else goes to handleUnrecognizedInput.
func processInteractiveInput(input string) error {
	data, isFile, err := loadOperand(input)
	if err != nil {
		return err
	}

	// CryptRox ciphertext has a fixed magic header, which makes it a much
	// higher-confidence identification than the length/charset heuristics
	// used for hashes and Base64, so it's checked first and separately.
	if blob, ok := detectCryptRoxBlob(data, isFile); ok {
		fmt.Println("[i] Pattern matched -> CryptRox Ciphertext (password-protected)")
		if !confirmYesNoDefaultYes("[+] Decrypt this now? [Y/n] ") {
			fmt.Println("[i] Okay, not decrypting.")
			return nil
		}
		return handleCryptRoxDecrypt(blob, isFile, input)
	}

	content := strings.TrimSpace(string(data))
	guess := detect.Identify(content)

	switch guess.Kind {
	case detect.KindHash:
		fmt.Printf("[i] Pattern matched -> %s (%s)\n", hashDisplayLabel(guess), hashDescriptor(content, guess))
		if guess.Label == "bcrypt hash" {
			printBcryptUnsupported()
			return nil
		}
		algorithm, ok := hashcrack.ParseAlgorithm(guess.Label)
		if !ok {
			return handleUnrecognizedInput(content)
		}
		return handleHashCrack(algorithm, content)

	case detect.KindBase64:
		fmt.Println("[i] Pattern matched -> Base64 Encoding (reversible, not encryption)")
		if confirmYesNoDefaultYes("[+] Decode this now? [Y/n] ") {
			decodeAndPrint(content)
			return nil
		}
		return handleUnrecognizedInput(content)

	default:
		fmt.Println("[i] No confident hash/cipher pattern matched -> treating as custom input")
		return handleUnrecognizedInput(content)
	}
}

// hashDisplayLabel renders a detect.Result's label the way the interactive
// UI shows it ("MD5 Hash", "Bcrypt Hash") rather than detect.go's internal
// form ("MD5", "bcrypt hash").
func hashDisplayLabel(guess detect.Result) string {
	if guess.Label == "bcrypt hash" {
		return "Bcrypt Hash"
	}
	return guess.Label + " Hash"
}

// hashDescriptor builds the short parenthetical shown next to a hash
// guess, e.g. "32-char hex \u00b7 one-way".
func hashDescriptor(content string, guess detect.Result) string {
	if guess.Label == "bcrypt hash" {
		return "cost-coded salted hash \u00b7 one-way"
	}
	note := ""
	if guess.Label == "MD5" {
		note = " \u00b7 also NTLM's length"
	}
	return fmt.Sprintf("%d-char hex \u00b7 one-way%s", len(content), note)
}

func printBcryptUnsupported() {
	fmt.Println("[!] bcrypt hashes are one-way, and cracking one means testing candidates, which needs a bcrypt")
	fmt.Println("    implementation. CryptRox doesn't hand-roll bcrypt in this dependency-free, offline build --")
	fmt.Println("    there'd be no test vectors to verify it against here -- so bcrypt cracking isn't supported.")
	fmt.Println("    A dedicated tool such as `john` or `hashcat` can do this.")
}

// detectCryptRoxBlob checks whether data (raw file bytes, or a literal
// string that happens to be Base64-encoded CryptRox ciphertext) is a
// CryptRox blob, and if so returns its decoded raw bytes.
func detectCryptRoxBlob(data []byte, isFile bool) ([]byte, bool) {
	if isFile {
		if cryptoengine.IsCryptRoxBlob(data) {
			return data, true
		}
		return nil, false
	}
	trimmed := strings.TrimSpace(string(data))
	if !cryptoengine.LooksLikeCryptRoxText(trimmed) {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, false
	}
	return decoded, true
}

// confirmYesNoDefaultYes is confirmYesNo's counterpart for prompts phrased
// "[Y/n]": pressing Enter (or anything not starting with 'n'/'N') accepts.
func confirmYesNoDefaultYes(prompt string) bool {
	fmt.Print(prompt)
	line, err := passwordprompt.ReadLine()
	if err != nil {
		return false
	}
	line = strings.TrimSpace(strings.ToLower(line))
	return line != "n" && line != "no"
}

// ---------------------------------------------------------------------
// Unrecognized input: Encrypt / Hash / Base64 Encode / Decode-Crack
// ---------------------------------------------------------------------

// handleUnrecognizedInput is reached when content didn't match any known
// hash, Base64, or CryptRox ciphertext shape. Rather than silently doing
// nothing, it offers every action CryptRox can still usefully take on
// arbitrary text. Pressing Enter with no selection defaults to encrypting.
func handleUnrecognizedInput(content string) error {
	fmt.Println()
	fmt.Println("[+] Select Action:")
	fmt.Println("    1. \U0001F512 Encrypt         (Password-based CryptRox cipher)")
	fmt.Println("    2. #\uFE0F\u20E3  Hash            (Generate MD5, SHA-256, SHA-512, NTLM...)")
	fmt.Println("    3. \U0001F4E6 Base64 Encode   (Convert plain text to Base64)")
	fmt.Println("    4. \U0001F513 Decode / Crack  (Force MD5, SHA-1/256/512, NTLM, bcrypt, Base64)")
	fmt.Print("    Select [1-4] (Default: Encrypt): ")

	choice, err := passwordprompt.ReadLine()
	if err != nil {
		return err
	}
	choice = strings.TrimSpace(choice)
	if choice == "" {
		choice = "1"
	}

	switch choice {
	case "1":
		return handleEncryptPlainText(content)
	case "2":
		return handleGenerateHash(content)
	case "3":
		encoded := base64.StdEncoding.EncodeToString([]byte(content))
		fmt.Println("[+] \U0001F4E6 Base64-Encoded Output:")
		fmt.Printf("    %s\n", encoded)
		return nil
	case "4":
		return handleDecodeCrack(content)
	default:
		fmt.Println("[!] Invalid selection; nothing done.")
		return nil
	}
}

// handleEncryptPlainText prompts for a password (entered twice) and
// encrypts content with it, the same scheme used by `cryptrox -e`.
func handleEncryptPlainText(content string) error {
	fmt.Println()
	password, err := passwordprompt.PromptAndConfirm("[+] Enter Password: ", "[+] Confirm Password: ")
	if err != nil {
		return err
	}
	fmt.Println()
	fmt.Println("[*] Deriving key & encrypting payload...")
	encoded, err := cryptoengine.EncryptText([]byte(content), password)
	if err != nil {
		return fmt.Errorf("encrypting: %w", err)
	}
	fmt.Println("[+] \u2705 Encrypted Output:")
	fmt.Printf("    %s\n", encoded)
	return nil
}

// handleGenerateHash lets the user pick an algorithm and prints content's
// digest under it -- a direct computation, not a guess.
func handleGenerateHash(content string) error {
	fmt.Println()
	algorithm, ok := promptHashAlgorithmChoice()
	if !ok {
		fmt.Println("[!] No algorithm chosen; nothing done.")
		return nil
	}
	digest, err := hashcrack.HashHex(algorithm, []byte(content))
	if err != nil {
		return err
	}
	fmt.Printf("[+] #\uFE0F\u20E3 %s Hash:\n", algorithm)
	fmt.Printf("    %s\n", digest)
	return nil
}

// promptHashAlgorithmChoice shows every hash algorithm CryptRox can
// compute/crack and returns the one the user picks. bcrypt isn't listed:
// CryptRox can identify it but can neither generate nor crack it (see
// printBcryptUnsupported).
func promptHashAlgorithmChoice() (hashcrack.Algorithm, bool) {
	algorithms := []hashcrack.Algorithm{
		hashcrack.MD5, hashcrack.SHA1, hashcrack.SHA224, hashcrack.SHA256,
		hashcrack.SHA384, hashcrack.SHA512, hashcrack.NTLM,
	}
	fmt.Println("[+] Algorithm:")
	for i, a := range algorithms {
		fmt.Printf("    [%d] %s\n", i+1, a)
	}
	fmt.Printf("    Choice [1-%d]: ", len(algorithms))

	line, err := passwordprompt.ReadLine()
	if err != nil {
		return "", false
	}
	n, convErr := strconv.Atoi(strings.TrimSpace(line))
	if convErr != nil || n < 1 || n > len(algorithms) {
		return "", false
	}
	return algorithms[n-1], true
}

// handleDecodeCrack lets the user explicitly declare what content actually
// is -- useful when automatic detection didn't recognize it (an unusual
// encoding, or a hash with surrounding text stripped in a way that changed
// its apparent shape) -- and then acts on that choice.
func handleDecodeCrack(content string) error {
	type forcedFormat struct {
		label string
		run   func(string) error
	}
	formats := []forcedFormat{
		{"MD5", func(c string) error { return handleHashCrack(hashcrack.MD5, c) }},
		{"SHA-1", func(c string) error { return handleHashCrack(hashcrack.SHA1, c) }},
		{"SHA-224", func(c string) error { return handleHashCrack(hashcrack.SHA224, c) }},
		{"SHA-256", func(c string) error { return handleHashCrack(hashcrack.SHA256, c) }},
		{"SHA-384", func(c string) error { return handleHashCrack(hashcrack.SHA384, c) }},
		{"SHA-512", func(c string) error { return handleHashCrack(hashcrack.SHA512, c) }},
		{"NTLM", func(c string) error { return handleHashCrack(hashcrack.NTLM, c) }},
		{"bcrypt (identification only, cracking unsupported)", func(string) error { printBcryptUnsupported(); return nil }},
		{"Base64 (decode)", func(c string) error { decodeAndPrint(c); return nil }},
		{"CryptRox ciphertext (decrypt)", handleManualCryptRoxDecrypt},
	}

	fmt.Println()
	fmt.Println("[+] Force Format:")
	for i, f := range formats {
		fmt.Printf("    [%d] %s\n", i+1, f.label)
	}
	fmt.Printf("    Choice [1-%d]: ", len(formats))

	line, err := passwordprompt.ReadLine()
	if err != nil {
		return err
	}
	n, convErr := strconv.Atoi(strings.TrimSpace(line))
	if convErr != nil || n < 1 || n > len(formats) {
		fmt.Println("[!] Invalid selection; nothing done.")
		return nil
	}
	return formats[n-1].run(content)
}

// handleManualCryptRoxDecrypt treats content as a literal CryptRox
// ciphertext string (Base64-encoded) and tries to decrypt it, for cases
// where detectCryptRoxBlob didn't already catch it automatically.
func handleManualCryptRoxDecrypt(content string) error {
	password, err := passwordprompt.Prompt("[+] Enter Password: ")
	if err != nil {
		return err
	}
	plaintext, err := cryptoengine.DecryptText(content, password)
	if err != nil {
		return err
	}
	printBytesResult("Decrypted", plaintext)
	return nil
}

// ---------------------------------------------------------------------
// Hash cracking (single candidate or wordlist)
// ---------------------------------------------------------------------

// handleHashCrack is reached once a target hash and its algorithm are
// known (whether from automatic detection or a forced choice). It offers
// a dictionary attack by default; declining it falls back to testing one
// typed-in candidate.
func handleHashCrack(algorithm hashcrack.Algorithm, targetHex string) error {
	fmt.Printf("[i] %s is one-way -- CryptRox can only test candidates against it, never reverse it.\n", algorithm)
	if confirmYesNoDefaultYes("[+] Attempt dictionary attack? [Y/n] ") {
		return crackHashWithWordlist(algorithm, targetHex)
	}
	return crackHashWithPassphrase(algorithm, targetHex)
}

func crackHashWithPassphrase(algorithm hashcrack.Algorithm, targetHex string) error {
	fmt.Print("[+] Enter a candidate string to test: ")
	candidate, err := passwordprompt.ReadLine()
	if err != nil {
		return err
	}
	ok, err := hashcrack.TrySingle(algorithm, candidate, targetHex)
	if err != nil {
		return err
	}
	if ok {
		fmt.Printf("[+] \U0001F3AF Match! %q hashes to the target %s value.\n", candidate, algorithm)
	} else {
		fmt.Println("[-] No match.")
	}
	return nil
}

func crackHashWithWordlist(algorithm hashcrack.Algorithm, targetHex string) error {
	path := promptWordlistPath()
	if path == "" {
		return errors.New("no wordlist path given")
	}

	fmt.Println("[*] Counting candidates in wordlist...")
	total, countErr := countCandidates(path)
	if countErr != nil {
		return countErr
	}

	fmt.Printf("[*] Cracking %s hash...\n", algorithm)
	start := time.Now()
	result, err := hashcrack.TryWordlist(algorithm, targetHex, path, progressInterval(total), func(attempted int) {
		fmt.Fprintf(os.Stderr, "  ...%s\n", progressLine(attempted, total, start))
	})
	if err != nil {
		return err
	}
	elapsed := time.Since(start)
	if result.Found {
		fmt.Printf("[+] \U0001F3AF Match Found (%s \u00b7 %s candidates):\n", formatElapsed(elapsed), formatCount(result.Attempted))
		fmt.Printf("    %s\n", result.Match)
	} else {
		fmt.Printf("[-] \u274C No match found after %s candidates (%s).\n", formatCount(result.Attempted), formatElapsed(elapsed))
	}
	return nil
}

// ---------------------------------------------------------------------
// CryptRox ciphertext decryption (passphrase or wordlist)
// ---------------------------------------------------------------------

func handleCryptRoxDecrypt(blob []byte, isFile bool, sourceLabel string) error {
	fmt.Println("[+] Decrypt using:")
	fmt.Println("    [1] A passphrase you type in")
	fmt.Println("    [2] A wordlist file (try each line as the password)")
	fmt.Print("    Choice [1/2]: ")

	choice, err := passwordprompt.ReadLine()
	if err != nil {
		return err
	}

	var plaintext []byte

	if strings.TrimSpace(choice) == "2" {
		path := promptWordlistPath()
		if path == "" {
			return errors.New("no wordlist path given")
		}

		fmt.Println("[i] Trying candidates from the wordlist. Each attempt repeats CryptRox's password-derivation")
		fmt.Println("    step, which is deliberately slow (that's what makes it resistant to this kind of attack),")
		fmt.Println("    so this may take a while for a large wordlist.")

		fmt.Println("[*] Counting candidates in wordlist...")
		total, countErr := countCandidates(path)
		if countErr != nil {
			return countErr
		}

		fmt.Println("[*] Trying passwords...")
		start := time.Now()
		pt, password, attempted, found, err := tryWordlistDecrypt(blob, path, progressInterval(total), func(n int) {
			fmt.Fprintf(os.Stderr, "  ...%s\n", progressLine(n, total, start))
		})
		if err != nil {
			return err
		}
		elapsed := time.Since(start)
		if !found {
			fmt.Printf("[-] \u274C No match found after %s candidate password(s) (%s).\n", formatCount(attempted), formatElapsed(elapsed))
			return nil
		}
		fmt.Printf("[+] \U0001F3AF Found it! (%s \u00b7 %s candidate(s)):\n", formatElapsed(elapsed), formatCount(attempted))
		fmt.Printf("    %s\n", password)
		plaintext = pt
	} else {
		password, err := passwordprompt.Prompt("[+] Enter Password: ")
		if err != nil {
			return err
		}
		pt, decErr := cryptoengine.DecryptBytes(blob, password)
		if decErr != nil {
			return decErr
		}
		plaintext = pt
	}

	if isFile {
		outPath := deriveDecryptedName(sourceLabel)
		if fileExists(outPath) {
			if !confirmYesNo(fmt.Sprintf("[+] %s already exists. Overwrite? [y/N] ", outPath)) {
				fmt.Println("[i] Not writing an output file; here is the decrypted content instead:")
				printBytesResult("Decrypted", plaintext)
				return nil
			}
		}
		if err := os.WriteFile(outPath, plaintext, 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", outPath, err)
		}
		fmt.Printf("[+] Decrypted -> %s\n", outPath)
		return nil
	}

	printBytesResult("Decrypted", plaintext)
	return nil
}

// ---------------------------------------------------------------------
// Wordlist helpers shared by hash cracking and CryptRox decryption
// ---------------------------------------------------------------------

// promptWordlistPath asks for a wordlist path, offering defaultWordlistPath
// as the default when the user just presses Enter.
func promptWordlistPath() string {
	fmt.Printf("[+] Wordlist Path (Default: %s): ", defaultWordlistPath)
	line, err := passwordprompt.ReadLine()
	if err != nil {
		return ""
	}
	path := strings.TrimSpace(line)
	if path == "" {
		fmt.Printf("[i] Using default wordlist -> %s\n", defaultWordlistPath)
		return defaultWordlistPath
	}
	return path
}

// countCandidates counts the non-empty lines in wordlistPath -- the same
// lines TryWordlist/tryWordlistDecrypt will actually test -- so progress
// and final totals reported to the user are accurate. This means reading
// the file twice (once to count, once to attack); for a very large
// wordlist that's a real cost, but it's what lets CryptRox report
// "N of M" progress and a true candidate count at the end, which a
// single streaming pass alone can't do.
func countCandidates(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("opening wordlist %s: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	count := 0
	for scanner.Scan() {
		if strings.TrimRight(scanner.Text(), "\r\n") != "" {
			count++
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("reading wordlist %s: %w", path, err)
	}
	return count, nil
}

// progressInterval picks how often to report progress, scaled to the
// wordlist's size so small lists still report a few times and huge ones
// don't spend more time printing than cracking.
func progressInterval(total int) int {
	interval := total / 20
	if interval < 1000 {
		interval = 1000
	}
	return interval
}

// progressLine formats a one-line progress report against a known total.
func progressLine(attempted int, total int, start time.Time) string {
	elapsed := time.Since(start)
	rate := float64(attempted) / elapsed.Seconds()
	pct := 0
	if total > 0 {
		pct = attempted * 100 / total
	}
	return fmt.Sprintf("%d%% done (%s / %s) \u00b7 %.0f/sec \u00b7 %s elapsed",
		pct, formatCount(attempted), formatCount(total), rate, elapsed.Round(time.Second))
}

// formatElapsed renders a duration the way the UI shows it: fractional
// seconds for fast runs, whole seconds once it's over a second.
func formatElapsed(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	return d.Round(time.Second).String()
}

// formatCount renders n with thousands separators, e.g. 14209 -> "14,209".
func formatCount(n int) string {
	s := strconv.Itoa(n)
	if len(s) <= 3 {
		return s
	}
	var out strings.Builder
	lead := len(s) % 3
	if lead > 0 {
		out.WriteString(s[:lead])
		if len(s) > lead {
			out.WriteByte(',')
		}
	}
	for i := lead; i < len(s); i += 3 {
		out.WriteString(s[i : i+3])
		if i+3 < len(s) {
			out.WriteByte(',')
		}
	}
	return out.String()
}

// tryWordlistDecrypt reads wordlistPath one line at a time and tries each
// line as the password for blob, stopping at the first successful
// decryption (AES-GCM's authentication tag tells us definitively whether a
// password was correct).
func tryWordlistDecrypt(blob []byte, wordlistPath string, reportEvery int, progress func(int)) (plaintext []byte, password string, attempted int, found bool, err error) {
	f, err := os.Open(wordlistPath)
	if err != nil {
		return nil, "", 0, false, fmt.Errorf("opening wordlist %s: %w", wordlistPath, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		candidate := strings.TrimRight(scanner.Text(), "\r\n")
		if candidate == "" {
			continue
		}
		attempted++

		pt, decErr := cryptoengine.DecryptBytes(blob, candidate)
		if decErr == nil {
			return pt, candidate, attempted, true, nil
		}

		if progress != nil && reportEvery > 0 && attempted%reportEvery == 0 {
			progress(attempted)
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return nil, "", attempted, false, fmt.Errorf("reading wordlist %s: %w", wordlistPath, scanErr)
	}
	return nil, "", attempted, false, nil
}
