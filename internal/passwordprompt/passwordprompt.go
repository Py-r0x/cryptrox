// Package passwordprompt reads a password from the terminal with input
// echo disabled, so the password is never shown on screen, never appears in
// shell history (since it's typed at a prompt, not passed as a command-line
// argument), and isn't visible to anyone looking over the user's shoulder
// at the terminal output.
//
// The actual echo-disabling is platform-specific (readPasswordNoEcho, in
// passwordprompt_unix.go and passwordprompt_windows.go); this file holds
// the shared prompting logic, the plain-input fallback, and a single
// shared buffered stdin reader.
//
// A single package-level *bufio.Reader is used for every line read from
// stdin (passwords and plain lines alike). bufio.Reader reads ahead in
// chunks, so creating a fresh reader for every prompt risks silently
// swallowing input the user already typed (e.g. in scripted/piped input
// with several lines queued up). Routing all stdin line-reads through one
// shared reader avoids that.
package passwordprompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ErrEmptyPassword is returned when the user submits an empty password.
var ErrEmptyPassword = errors.New("password must not be empty")

// stdinReader is the single shared buffered reader over os.Stdin used for
// every line-based read in CryptRox (passwords and plain yes/no prompts
// alike), so no input typed ahead of time is ever lost.
var stdinReader = bufio.NewReader(os.Stdin)

// readLineShared reads one line from the shared stdin reader, without
// trimming, so callers can decide how to handle a trailing EOF-without-
// newline themselves.
func readLineShared() (string, error) {
	line, err := stdinReader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	if err == io.EOF && line == "" {
		return "", io.EOF
	}
	return line, nil
}

// ReadLine reads a single line of plain text from stdin (echoed normally),
// using the same shared reader as password prompts. It is exported so
// other packages (e.g. the CLI's yes/no confirmations) read from the exact
// same stream without risking lost input.
func ReadLine() (string, error) {
	line, err := readLineShared()
	return strings.TrimRight(line, "\r\n"), err
}

// Prompt displays label (e.g. "Password: ") and reads a password from the
// terminal without echoing it. If stdin is not a terminal (e.g. it's piped
// or redirected), it falls back to reading a line of plain text, since
// there is no terminal echo to suppress in that case.
func Prompt(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)

	if isTerminal(os.Stdin) {
		pw, err := readPasswordNoEcho()
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("reading password: %w", err)
		}
		return strings.TrimRight(pw, "\r\n"), nil
	}

	line, err := readLineShared()
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("reading password: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// PromptAndConfirm prompts for a new password twice and requires both
// entries to match, which is standard practice when setting a password that
// will be needed later (e.g. before encrypting data), since a typo would
// otherwise lock the user out of their own data with no way to recover it.
func PromptAndConfirm(label, confirmLabel string) (string, error) {
	pw, err := Prompt(label)
	if err != nil {
		return "", err
	}
	if pw == "" {
		return "", ErrEmptyPassword
	}

	confirm, err := Prompt(confirmLabel)
	if err != nil {
		return "", err
	}
	if pw != confirm {
		return "", errors.New("passwords did not match")
	}
	return pw, nil
}

// isTerminal reports whether f is attached to an interactive terminal.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}
