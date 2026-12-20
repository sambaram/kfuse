//go:build !unix && !windows

package daemon

import (
	"fmt"

	"github.com/sambaram/kfuse/internal/proc"
)

func startDetachedProcess(binaryPath string, args []string, logPath string) (int, error) {
	return 0, fmt.Errorf("detached process start is unsupported on this platform")
}

func terminateProcess(pid int) error {
	return fmt.Errorf("process termination is unsupported on this platform")
}

func processAlive(pid int) bool {
	return proc.Alive(pid)
}
