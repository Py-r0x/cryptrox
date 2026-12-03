//go:build windows

package passwordprompt

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
)

// enableEchoInput is the ENABLE_ECHO_INPUT console mode flag.
const enableEchoInput uint32 = 0x0004

// readPasswordNoEcho disables console echo using the Windows console API
// directly (GetConsoleMode/SetConsoleMode, from the standard "syscall"
// package, so no third-party package is required), reads one line using
// the shared stdin reader, then restores the original console mode.
func readPasswordNoEcho() (string, error) {
	handle := syscall.Handle(os.Stdin.Fd())

	var originalMode uint32
	ret, _, _ := procGetConsoleMode.Call(uintptr(handle), uintptr(unsafe.Pointer(&originalMode)))
	if ret == 0 {
		// Not a real console (e.g. redirected); fall back to a plain read.
		return readLineShared()
	}

	newMode := originalMode &^ enableEchoInput
	procSetConsoleMode.Call(uintptr(handle), uintptr(newMode))
	defer procSetConsoleMode.Call(uintptr(handle), uintptr(originalMode))

	return readLineShared()
}
