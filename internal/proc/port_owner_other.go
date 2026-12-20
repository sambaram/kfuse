//go:build !unix && !windows

package proc

import "fmt"

// PortOwner is unsupported on this platform.
func PortOwner(port int) (int, string, error) {
	return 0, "", fmt.Errorf("port owner lookup is unsupported on this platform")
}
