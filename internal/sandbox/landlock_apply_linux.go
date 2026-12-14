//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

type rulesetAttr struct {
	HandledAccessFS  uint64
	HandledAccessNet uint64
}

type pathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
}

type netPortAttr struct {
	AllowedAccess uint64
	Port          uint64
}

// Apply installs the Landlock ruleset on the calling process. It must run
// before exec and after the process has finished opening files it needs.
func Apply(spec Spec) error {
	abi := LandlockABI()
	if abi == 0 {
		return errors.New("Landlock is not available on this kernel (needs Linux 5.13+)")
	}
	fsMask := fsAccessMask(abi)
	handledNet := uint64(0)
	if spec.NoNet && abi >= 4 {
		handledNet = landlockNetBindTCP | landlockNetConnectTCP
	}
	ruleset, err := createRuleset(fsMask, handledNet)
	if err != nil {
		return fmt.Errorf("landlock_create_ruleset: %w", err)
	}
	defer unix.Close(ruleset)

	roMask := readOnlyMask(abi)
	for _, dir := range ExistingDirs(spec.ReadOnlyDirs) {
		if Within(dir, spec.Workspace) {
			continue
		}
		_ = addPathRule(ruleset, dir, roMask)
	}
	for _, dir := range ExistingDirs(spec.WriteDirs) {
		if Within(dir, spec.Workspace) {
			// Granting e.g. /tmp would re-open a workspace that lives under
			// it, undoing the deny_paths exclusions.
			continue
		}
		_ = addPathRule(ruleset, dir, fsMask)
	}
	if err := grantWorkspace(ruleset, spec, abi, fsMask, roMask); err != nil {
		return err
	}
	if handledNet != 0 && spec.AllowPort > 0 {
		if err := addNetPortRule(ruleset, spec.AllowPort, landlockNetConnectTCP); err != nil {
			fmt.Fprintf(os.Stderr, "[KFUSE] landlock network rule: %v\n", err)
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(ruleset), 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

func fsAccessMask(abi int) uint64 {
	mask := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM)
	if abi >= 2 {
		mask |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		mask |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		mask |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	return mask
}

func readOnlyMask(abi int) uint64 {
	mask := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR)
	if abi >= 5 {
		mask |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	return mask
}

// writeFileMask is the access set for a regular file. READ_DIR, MAKE_*, and
// REFER are directory-only rights; granting them on a file makes
// landlock_add_rule fail with EINVAL. IOCTL_DEV is likewise device-only.
func writeFileMask(abi int) uint64 {
	mask := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE)
	if abi >= 3 {
		mask |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	return mask
}
