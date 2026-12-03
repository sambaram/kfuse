//go:build windows

package cli

import (
	"os"
	"os/signal"
)

func notifySignals(ch chan<- os.Signal) {
	// Windows console processes in the same console receive Ctrl+C together.
	// SIGTERM is not a native Windows process signal.
	signal.Notify(ch, os.Interrupt)
}

func forwardSignal(process *os.Process, sig os.Signal) error {
	// Go's os.Process.Signal only supports Kill on Windows. Return the
	// unsupported error so the caller can keep waiting for the shared-console
	// child to exit; a repeated signal escalates to Kill.
	return process.Signal(sig)
}
