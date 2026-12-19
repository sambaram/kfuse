package autowire

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// readFileForPatch returns regular-file contents without following symlinks.
// A missing file is reported as exists=false with no error.
func readFileForPatch(path string) ([]byte, os.FileInfo, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, false, nil
		}
		return nil, nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, false, fmt.Errorf("refusing to modify symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, nil, false, fmt.Errorf("path is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, false, err
	}
	return data, info, true, nil
}

// writeFileAtomic publishes data through a temp file in the destination
// directory and an atomic rename. Existing file permissions are supplied by
// the caller.
func writeFileAtomic(path string, data []byte, perm, dirPerm os.FileMode) error {
	if perm == 0 {
		perm = 0o644
	}
	if dirPerm == 0 {
		dirPerm = 0o755
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to replace symlink")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".kfuse-autowire-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("set permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("publish: %w", err)
	}
	cleanup = false
	return nil
}
