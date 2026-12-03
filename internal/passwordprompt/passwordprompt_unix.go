//go:build !windows

package passwordprompt

import (
	"os"
	"os/exec"
)

// readPasswordNoEcho disables terminal echo (via `stty -echo` against
// /dev/tty, so no third-party package or platform-specific termios struct
// is required), reads one line using the shared stdin reader, then restores
// echo. If there is no controlling terminal available, it falls back to a
// plain read with echo left as-is.
func readPasswordNoEcho() (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return readLineShared()
	}
	defer tty.Close()

	if err := sttyEcho(tty, false); err != nil {
		return readLineShared()
	}
	defer sttyEcho(tty, true)

	return readLineShared()
}

// sttyEcho enables or disables terminal echo on the given terminal file.
func sttyEcho(tty *os.File, enabled bool) error {
	arg := "-echo"
	if enabled {
		arg = "echo"
	}
	cmd := exec.Command("stty", arg)
	cmd.Stdin = tty
	return cmd.Run()
}
