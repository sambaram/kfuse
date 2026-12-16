//go:build windows

package sandbox

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	aclRevision                   = 2
	systemMandatoryLabelAceType   = 0x11
	systemMandatoryLabelNoWriteUp = 0x1
)

func platformSupported() bool { return false }

func wrapPlatform(c Config, argv, env []string) ([]string, []string, []string, func(), *syscall.SysProcAttr, bool, error) {
	if len(argv) == 0 {
		return nil, nil, nil, func() {}, nil, false, fmt.Errorf("empty command")
	}
	workspace, err := prepareLowIntegrityWorkspace(c.Workspace)
	if err != nil {
		return nil, nil, nil, func() {}, nil, false, err
	}
	token, err := newLowIntegrityToken()
	if err != nil {
		return nil, nil, nil, func() {}, nil, false,
			fmt.Errorf("Windows Low Integrity unavailable: %w; Job Object containment still applies", err)
	}
	cleaner := func() { _ = token.Close() }
	attr := &syscall.SysProcAttr{Token: syscall.Token(token)}
	note := fmt.Sprintf(
		"[KFUSE] sandbox: Windows Low Integrity token applied (S-1-16-4096); workspace %s labeled Low Integrity; Job Object active-process limit %d",
		workspace,
		jobActiveProcessLimit,
	)
	return argv, env, []string{note}, cleaner, attr, true, nil
}

// prepareLowIntegrityWorkspace validates the workspace and labels its tree with
// the Low mandatory integrity level plus object/container inheritance. A Low
// Integrity child can then create and modify files inside the project while
// ordinary (Medium Integrity) files elsewhere stay write-protected.
func prepareLowIntegrityWorkspace(workspace string) (string, error) {
	resolved, err := validateLowIntegrityWorkspace(workspace)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("Low Integrity workspace %q: %w", resolved, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("Low Integrity workspace %q is not a directory", resolved)
	}
	if err := labelTreeLowIntegrity(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

// validateLowIntegrityWorkspace refuses to recursively relabel broad or
// system-owned paths. Project subdirectories, including directories under the
// user's home, are allowed.
func validateLowIntegrityWorkspace(workspace string) (string, error) {
	if strings.TrimSpace(workspace) == "" {
		return "", fmt.Errorf("refusing to set Low Integrity label: empty workspace; run kfuse inside a project subdirectory")
	}
	abs, err := filepath.Abs(workspace)
	if err != nil {
		return "", fmt.Errorf("resolve workspace %q: %w", workspace, err)
	}
	abs = filepath.Clean(abs)
	resolved := abs
	if evaluated, evalErr := filepath.EvalSymlinks(abs); evalErr == nil && evaluated != "" {
		resolved = filepath.Clean(evaluated)
	}
	if isDriveOrShareRoot(resolved) {
		return "", unsafeWorkspaceError(resolved)
	}
	if home, homeErr := os.UserHomeDir(); homeErr == nil && strings.TrimSpace(home) != "" {
		home = filepath.Clean(home)
		if sameWindowsPath(resolved, home) || withinFold(resolved, home) {
			return "", unsafeWorkspaceError(resolved)
		}
	}
	for _, dir := range windowsSystemDirs() {
		dir = filepath.Clean(dir)
		if dir == "" || dir == "." {
			continue
		}
		if sameWindowsPath(resolved, dir) || withinFold(dir, resolved) || withinFold(resolved, dir) {
			return "", unsafeWorkspaceError(resolved)
		}
	}
	return resolved, nil
}

func unsafeWorkspaceError(path string) error {
	return fmt.Errorf(
		"refusing to set Low Integrity label on unsafe workspace %q: run kfuse inside a project subdirectory (drive roots, Windows system directories, and the user home directory are not allowed)",
		path,
	)
}

func isDriveOrShareRoot(path string) bool {
	if filepath.Dir(path) == path {
		return true
	}
	volume := filepath.VolumeName(path)
	if volume == "" {
		return false
	}
	return strings.TrimLeft(path[len(volume):], `\/`) == ""
}

func windowsSystemDirs() []string {
	var dirs []string
	for _, name := range []string{"SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			dirs = append(dirs, value)
		}
	}
	if len(dirs) == 0 {
		dirs = append(dirs, `C:\Windows`)
	}
	return dirs
}

func sameWindowsPath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// withinFold is Within with case folding for Windows paths.
func withinFold(parent, child string) bool {
	return Within(strings.ToLower(filepath.Clean(parent)), strings.ToLower(filepath.Clean(child)))
}

func labelTreeLowIntegrity(root string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path != root && isReparsePoint(path) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err := setLowIntegrityLabel(path, entry.IsDir()); err != nil {
			return fmt.Errorf("label %q for Low Integrity: %w", path, err)
		}
		return nil
	})
}

func isReparsePoint(path string) bool {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return false
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// setLowIntegrityLabel writes a one-ACE mandatory-label SACL. Directories get
// object and container inheritance so files created later inherit Low
// integrity too. The label uses NO_WRITE_UP, matching icacls "(OI)(CI)L".
func setLowIntegrityLabel(path string, isDir bool) error {
	sid, err := windows.CreateWellKnownSid(windows.WinLowLabelSid)
	if err != nil {
		return fmt.Errorf("CreateWellKnownSid: %w", err)
	}
	sidLength := sid.Len()
	const aceHeaderSize = 8
	aceSize := aceHeaderSize + sidLength
	aclSize := 8 + aceSize
	buffer := make([]byte, aclSize)
	buffer[0] = aclRevision
	binary.LittleEndian.PutUint16(buffer[2:4], uint16(aclSize))
	binary.LittleEndian.PutUint16(buffer[4:6], 1)
	buffer[8] = systemMandatoryLabelAceType
	if isDir {
		buffer[9] = byte(windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE)
	}
	binary.LittleEndian.PutUint16(buffer[10:12], uint16(aceSize))
	binary.LittleEndian.PutUint32(buffer[12:16], systemMandatoryLabelNoWriteUp)
	copy(buffer[16:], unsafe.Slice((*byte)(unsafe.Pointer(sid)), sidLength))
	sacl := (*windows.ACL)(unsafe.Pointer(&buffer[0]))
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.LABEL_SECURITY_INFORMATION,
		nil,
		nil,
		nil,
		sacl,
	)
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
