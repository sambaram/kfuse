//go:build unix

package proc

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// PortOwner identifies the process listening on a loopback TCP port. It tries
// lsof first and falls back to ss, both of which are best-effort helpers.
func PortOwner(port int) (int, string, error) {
	if port < 1 || port > 65535 {
		return 0, "", fmt.Errorf("invalid port %d", port)
	}
	var errs []error
	if pid, err := lsofPortOwner(port); err == nil {
		return pid, processCommand(pid), nil
	} else {
		errs = append(errs, err)
	}
	if pid, err := ssPortOwner(port); err == nil {
		return pid, processCommand(pid), nil
	} else {
		errs = append(errs, err)
	}
	return 0, "", errors.Join(errs...)
}

func lsofPortOwner(port int) (int, error) {
	out, err := exec.Command("lsof", "-nP", fmt.Sprintf("-iTCP:%d", port), "-sTCP:LISTEN", "-t").Output()
	if err != nil {
		return 0, fmt.Errorf("lsof: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		pid, parseErr := strconv.Atoi(line)
		if parseErr == nil && pid > 0 {
			return pid, nil
		}
	}
	return 0, fmt.Errorf("lsof found no listener on port %d", port)
}

func ssPortOwner(port int) (int, error) {
	out, err := exec.Command("ss", "-ltnp").Output()
	if err != nil {
		return 0, fmt.Errorf("ss: %w", err)
	}
	suffix := ":" + strconv.Itoa(port)
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, suffix) {
			continue
		}
		idx := strings.Index(line, "pid=")
		if idx < 0 {
			continue
		}
		rest := line[idx+4:]
		end := strings.IndexAny(rest, ", \t")
		if end >= 0 {
			rest = rest[:end]
		}
		pid, parseErr := strconv.Atoi(rest)
		if parseErr == nil && pid > 0 {
			return pid, nil
		}
	}
	return 0, fmt.Errorf("ss found no listener on port %d", port)
}

func processCommand(pid int) string {
	if pid <= 0 {
		return ""
	}
	out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
