//go:build windows

package server

import "os"

// SIGHUP is not available on Windows. The mtime watcher still provides
// zero-downtime policy reloads there.
func reloadSignals() []os.Signal {
	return nil
}
