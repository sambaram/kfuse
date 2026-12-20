package state

import (
	"os"
	"time"
)

// LockFile acquires the same OS advisory lock used by state.json. Audit queue
// writers reuse it so concurrent kfuse processes cannot interleave JSONL lines.
func LockFile(f *os.File, deadline time.Time) error {
	return lockFile(f, deadline)
}

// UnlockFile releases a lock acquired by LockFile.
func UnlockFile(f *os.File) error {
	return unlockFile(f)
}
