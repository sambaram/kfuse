//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
)

// grantWorkspace grants the workspace. When deny_paths is set, entries are
// granted individually so `.env*` and other protected files are excluded:
// Landlock has no deny rules, only an allowlist of path-beneath rules.
func grantWorkspace(ruleset int, spec Spec, abi int, fsMask, roMask uint64) error {
	root, err := filepath.Abs(spec.Workspace)
	if err != nil {
		return fmt.Errorf("resolve workspace: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("workspace %s: %w", root, err)
	}
	if !info.IsDir() || len(spec.DenyPaths) == 0 {
		if err := addPathRule(ruleset, root, fsMask); err != nil {
			return fmt.Errorf("landlock workspace rule: %w", err)
		}
		return nil
	}

	fileMask := writeFileMask(abi)
	entries := 0
	fallback := false
	walkErr := filepath.WalkDir(root, func(pathname string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, relErr := filepath.Rel(root, pathname)
		if relErr != nil || rel == "." {
			return nil
		}
		if PathDenied(rel, spec.DenyPaths) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			// Symlinks are skipped so a link inside the workspace cannot
			// re-open a denied inode.
			return nil
		}
		entries++
		if entries > maxWorkspaceEntries {
			fallback = true
			return fs.SkipAll
		}
		access := fileMask
		if entry.IsDir() {
			access = fsMask
		}
		if err := addPathRule(ruleset, pathname, access); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
		// Fail closed: granting the workspace root here would silently
		// re-expose every denied file. The helper reports the missing sandbox
		// (and KFUSE_SANDBOX_REQUIRED=1 turns it into a hard failure).
		return fmt.Errorf("landlock walk: %w", walkErr)
	}
	if fallback || entries == 0 {
		if fallback {
			fmt.Fprintln(os.Stderr,
				"[KFUSE] warning: workspace has too many entries; denied paths are not individually excluded")
		}
		if err := addPathRule(ruleset, root, fsMask); err != nil {
			return fmt.Errorf("landlock workspace rule: %w", err)
		}
	}
	return nil
}

func createRuleset(handledFS, handledNet uint64) (int, error) {
	attr := rulesetAttr{HandledAccessFS: handledFS, HandledAccessNet: handledNet}
	size := uintptr(8)
	if handledNet != 0 {
		size = 16
	}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)), size, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

func addPathRule(ruleset int, pathname string, access uint64) error {
	if access == 0 {
		return nil
	}
	fd, err := unix.Open(pathname, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	attr := pathBeneathAttr{AllowedAccess: access, ParentFD: int32(fd)}
	_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE,
		uintptr(ruleset), landlockRulePathBeneath, uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func addNetPortRule(ruleset, port int, access uint64) error {
	attr := netPortAttr{AllowedAccess: access, Port: uint64(port)}
	_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE,
		uintptr(ruleset), landlockRuleNetPort, uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
