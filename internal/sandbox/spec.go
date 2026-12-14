package sandbox

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

// Spec is the machine-readable sandbox description handed to the Linux helper
// and rendered into a macOS Seatbelt profile.
type Spec struct {
	Workspace    string   `json:"workspace"`
	DenyPaths    []string `json:"deny_paths,omitempty"`
	ReadOnlyDirs []string `json:"read_only_dirs,omitempty"`
	WriteDirs    []string `json:"write_dirs,omitempty"`
	NoNet        bool     `json:"no_net,omitempty"`
	AllowPort    int      `json:"allow_port,omitempty"`
}

// SystemReadOnlyDirs are the absolute paths a child needs to run compilers,
// interpreters, and TLS clients.
func SystemReadOnlyDirs() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/usr", "/bin", "/sbin", "/System", "/Library", "/opt", "/private/etc"}
	default:
		return []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt", "/proc"}
	}
}

// SystemWriteDirs are the temporary locations a child may write, plus /dev so
// terminal and null-device access work.
func SystemWriteDirs() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/tmp", "/private/tmp", "/dev"}
	default:
		return []string{"/tmp", "/dev"}
	}
}

// DefaultDenyPaths are the workspace entries the kernel sandbox withholds when
// no deny_paths are configured. They are excluded from the per-entry Landlock
// grants (and denied explicitly by the Seatbelt profile).
func DefaultDenyPaths() []string {
	return []string{".env", ".env*", "*.pem", "*id_rsa*", ".ssh/", ".aws/", ".kube/"}
}

// BuildSpec fills defaults for workspace and system paths.
func BuildSpec(workspace string, denyPaths []string, noNet bool, allowPort int) Spec {
	absolute := workspace
	if resolved, err := filepath.Abs(workspace); err == nil {
		absolute = resolved
	}
	if len(denyPaths) == 0 {
		denyPaths = DefaultDenyPaths()
	}
	return Spec{
		Workspace:    filepath.Clean(absolute),
		DenyPaths:    append([]string(nil), denyPaths...),
		ReadOnlyDirs: SystemReadOnlyDirs(),
		WriteDirs:    SystemWriteDirs(),
		NoNet:        noNet,
		AllowPort:    allowPort,
	}
}

// ExistingDirs filters paths that exist and are directories.
func ExistingDirs(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		info, err := os.Stat(p)
		if err == nil && info.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

// PathDenied reports whether a workspace-relative path matches a deny rule.
// Rules ending in "/" or naming a directory deny the whole subtree; wildcard
// rules use path.Match against the full relative path and its base name.
func PathDenied(rel string, rules []string) bool {
	rel = filepath.ToSlash(strings.TrimPrefix(rel, "./"))
	base := path.Base(rel)
	// The checked-in templates are documentation, not credentials.
	switch base {
	case ".env.example", ".env.sample", ".env.template":
		return false
	}
	for _, raw := range rules {
		rule := strings.TrimSpace(raw)
		if rule == "" {
			continue
		}
		rule = filepath.ToSlash(strings.TrimPrefix(rule, "./"))
		if strings.ContainsAny(rule, "*?[") {
			if matched, err := path.Match(rule, rel); err == nil && matched {
				return true
			}
			if matched, err := path.Match(rule, base); err == nil && matched {
				return true
			}
			continue
		}
		dir := strings.HasSuffix(rule, "/")
		rule = strings.TrimSuffix(rule, "/")
		if rule == "" {
			continue
		}
		if rel == rule || base == rule {
			return true
		}
		if dir || !strings.Contains(base, ".") {
			if strings.HasPrefix(rel, rule+"/") || strings.Contains(rel, "/"+rule+"/") {
				return true
			}
		}
		if strings.HasSuffix(rel, "/"+rule) {
			return true
		}
	}
	return false
}

// Within reports whether child is inside parent (both absolute or resolvable).
// It is used to avoid granting an ancestor of the workspace, which would undo
// the per-entry exclusions for deny_paths.
func Within(parent, child string) bool {
	parentAbs, err := filepath.Abs(parent)
	if err != nil {
		return false
	}
	childAbs, err := filepath.Abs(child)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(parentAbs, childAbs)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// EnvSpec serializes the spec for the helper.
func (s Spec) MarshalEnv() string {
	workspace := escapeJSON(s.Workspace)
	var b strings.Builder
	b.WriteString(`{"workspace":"`)
	b.WriteString(workspace)
	b.WriteString(`"`)
	if len(s.DenyPaths) > 0 {
		b.WriteString(`,"deny_paths":[`)
		for i, rule := range s.DenyPaths {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"`)
			b.WriteString(escapeJSON(rule))
			b.WriteString(`"`)
		}
		b.WriteByte(']')
	}
	if len(s.ReadOnlyDirs) > 0 {
		b.WriteString(`,"read_only_dirs":[`)
		for i, dir := range s.ReadOnlyDirs {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"`)
			b.WriteString(escapeJSON(dir))
			b.WriteString(`"`)
		}
		b.WriteByte(']')
	}
	if len(s.WriteDirs) > 0 {
		b.WriteString(`,"write_dirs":[`)
		for i, dir := range s.WriteDirs {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"`)
			b.WriteString(escapeJSON(dir))
			b.WriteString(`"`)
		}
		b.WriteByte(']')
	}
	if s.NoNet {
		b.WriteString(`,"no_net":true`)
	}
	if s.AllowPort > 0 {
		b.WriteString(`,"allow_port":`)
		b.WriteString(itoa(s.AllowPort))
	}
	b.WriteByte('}')
	return b.String()
}

func escapeJSON(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return replacer.Replace(value)
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
