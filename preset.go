// Package preset serves project templates compiled into the kfuse binary.
package preset

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

//go:embed presets/*.yaml
var files embed.FS

// List returns preset names without the .kfuse.yaml suffix, sorted.
func List() []string {
	entries, err := fs.ReadDir(files, "presets")
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".kfuse.yaml") {
			continue
		}
		names = append(names, strings.TrimSuffix(name, ".kfuse.yaml"))
	}
	sort.Strings(names)
	return names
}

// Read returns the embedded template for name. Unknown names return an error
// that does not include file contents.
func Read(name string) ([]byte, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, `\`) || strings.Contains(name, "..") {
		return nil, fmt.Errorf("unknown preset %q", name)
	}
	data, err := files.ReadFile("presets/" + name + ".kfuse.yaml")
	if err != nil {
		return nil, fmt.Errorf("unknown preset %q", name)
	}
	return data, nil
}
