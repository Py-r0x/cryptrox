// Package banner renders the CryptRox startup banner: an ASCII-art logo,
// a version line, and a short usage tip. Colors are used when the output
// looks like a real terminal and fall back to plain text otherwise, so the
// banner stays readable when piped to a file or a plain-text terminal.
package banner

import (
	"fmt"
	"io"
	"os"
)

// Version is the CryptRox release version shown in the banner.
const Version = "1.0.0"

// logo is the CryptRox wordmark, rendered as slant-style ASCII art.
const logo = `  ______                 __  ____            
  / ____/______  ______  / /_/ __ \____  _  __
 / /   / ___/ / / / __ \/ __/ /_/ / __ \| |/_/
/ /___/ /  / /_/ / /_/ / /_/ _, _/ /_/ />  <  
\____/_/   \__, / .___/\__/_/ |_|\____/_/|_|  
          /____/_/                            `

const separator = "========================================================================"

const (
	colorReset  = "\x1b[0m"
	colorRed    = "\x1b[31m"
	colorCyan   = "\x1b[36m"
	colorDim    = "\x1b[2m"
	colorYellow = "\x1b[33m"
	colorBold   = "\x1b[1m"
)

// supportsColor reports whether w looks like an interactive terminal that
// can render ANSI escape codes. It intentionally stays conservative: when
// in doubt, it disables color so the banner remains readable in plain-text
// terminals, log files, and when output is piped or redirected.
func supportsColor(w *os.File) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	info, err := w.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

// Print writes the CryptRox startup banner to w: the ASCII logo, a version
// line, an engine summary, a usage tip, and a separator rule.
func Print(w io.Writer) {
	useColor := false
	if f, ok := w.(*os.File); ok {
		useColor = supportsColor(f)
	}

	if useColor {
		fmt.Fprintln(w, colorRed+logo+colorReset)
		fmt.Fprintf(w, "   %s\U0001F510 CryptRox v%s%s\n", colorBold, Version, colorReset)
		fmt.Fprintf(w, "   %s\u26a1 Engine: Hashes \u00b7 Base64 \u00b7 Authenticated Crypto%s\n", colorDim, colorReset)
		fmt.Fprintf(w, "   %s\U0001F4A1 Tip: pass input directly via CLI (e.g. %s\"cryptrox <string>\"%s%s or --help)%s\n",
			colorDim, colorYellow, colorReset, colorDim, colorReset)
		fmt.Fprintln(w, colorDim+separator+colorReset)
		fmt.Fprintln(w)
	} else {
		fmt.Fprintln(w, logo)
		fmt.Fprintf(w, "   \U0001F510 CryptRox v%s\n", Version)
		fmt.Fprintln(w, "   \u26a1 Engine: Hashes \u00b7 Base64 \u00b7 Authenticated Crypto")
		fmt.Fprintln(w, "   \U0001F4A1 Tip: pass input directly via CLI (e.g. \"cryptrox <string>\") or --help")
		fmt.Fprintln(w, separator)
		fmt.Fprintln(w)
	}
}
