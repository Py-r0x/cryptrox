// Command cryptrox is a CLI tool that inspects strings and files to guess
// their format (hash digest, Base64, etc.) and that can encrypt or decrypt
// text and files using a modern, authenticated, password-based scheme.
//
// See README.md for full usage instructions.
package main

import (
	"fmt"
	"os"

	"cryptrox/internal/cli"
)

func main() {
	if err := cli.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "cryptrox: error:", err)
		os.Exit(1)
	}
}
