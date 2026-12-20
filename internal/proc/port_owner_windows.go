//go:build windows

package proc

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// PortOwner identifies the process listening on a loopback TCP port. On
// Windows it reads netstat -ano and resolves the PID to its executable path.
func PortOwner(port int) (int, string, error) {
	if port < 1 || port > 65535 {
		return 0, "", fmt.Errorf("invalid port %d", port)
	}
	out, err := exec.Command("netstat", "-ano").Output()
	if err != nil {
		return 0, "", fmt.Errorf("netstat: %w", err)
	}
	suffix := ":" + strconv.Itoa(port)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 5 || !strings.EqualFold(fields[0], "TCP") {
			continue
		}
		if !strings.HasSuffix(fields[1], suffix) {
			continue
		}
		if !strings.EqualFold(fields[3], "LISTENING") {
			continue
		}
		pid, parseErr := strconv.Atoi(fields[len(fields)-1])
		if parseErr != nil || pid <= 0 {
			continue
		}
		return pid, processImage(pid), nil
	}
	return 0, "", fmt.Errorf("no process listening on TCP port %d", port)
}

func processImage(pid int) string {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
		return ""
	}
	path := syscall.UTF16ToString(buf[:size])
	if path == "" {
		return ""
	}
	return path
}
