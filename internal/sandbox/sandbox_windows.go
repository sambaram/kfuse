//go:build windows

package sandbox

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func platformSupported() bool { return false }

func wrapPlatform(c Config, argv, env []string) ([]string, []string, []string, func(), *syscall.SysProcAttr, bool, error) {
	if len(argv) == 0 {
		return nil, nil, nil, func() {}, nil, false, fmt.Errorf("empty command")
	}
	token, err := newLowIntegrityToken()
	if err != nil {
		return nil, nil, nil, func() {}, nil, false,
			fmt.Errorf("Windows Low Integrity unavailable: %w; Job Object containment still applies", err)
	}
	cleaner := func() { _ = token.Close() }
	attr := &syscall.SysProcAttr{Token: syscall.Token(token)}
	note := fmt.Sprintf(
		"[KFUSE] sandbox: Windows Low Integrity token applied (S-1-16-4096); Job Object active-process limit %d",
		jobActiveProcessLimit,
	)
	return argv, env, []string{note}, cleaner, attr, true, nil
}

type tokenMandatoryLabel struct {
	sid        *windows.SID
	attributes uint32
}

func newLowIntegrityToken() (windows.Token, error) {
	process, err := windows.GetCurrentProcess()
	if err != nil {
		return 0, fmt.Errorf("GetCurrentProcess: %w", err)
	}
	var current windows.Token
	err = windows.OpenProcessToken(
		process,
		windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT,
		&current,
	)
	if err != nil {
		return 0, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer current.Close()

	var primary windows.Token
	err = windows.DuplicateTokenEx(
		current,
		windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT,
		nil,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&primary,
	)
	if err != nil {
		return 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	sid, err := windows.CreateWellKnownSid(windows.WinLowLabelSid)
	if err != nil {
		_ = primary.Close()
		return 0, fmt.Errorf("CreateWellKnownSid: %w", err)
	}
	header := int(unsafe.Sizeof(tokenMandatoryLabel{}))
	sidLength := sid.Len()
	buffer := make([]byte, header+sidLength)
	label := (*tokenMandatoryLabel)(unsafe.Pointer(&buffer[0]))
	label.sid = (*windows.SID)(unsafe.Pointer(&buffer[header]))
	label.attributes = windows.SE_GROUP_INTEGRITY
	copy(
		unsafe.Slice((*byte)(unsafe.Pointer(label.sid)), sidLength),
		unsafe.Slice((*byte)(unsafe.Pointer(sid)), sidLength),
	)
	err = windows.SetTokenInformation(
		primary,
		windows.TokenIntegrityLevel,
		&buffer[0],
		uint32(len(buffer)),
	)
	if err != nil {
		_ = primary.Close()
		return 0, fmt.Errorf("SetTokenInformation(TokenIntegrityLevel): %w", err)
	}
	return primary, nil
}

// HelperMain is not used on Windows because the token is applied by os/exec.
func HelperMain([]string) int {
	fmt.Fprintln(os.Stderr, "kfuse sandbox helper: not used on this platform")
	return 125
}

// LandlockABI is meaningless on Windows and returns 0.
func LandlockABI() int { return 0 }
