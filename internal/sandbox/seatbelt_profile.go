package sandbox

import (
	"fmt"
	"path/filepath"
	"strings"
)

// SeatbeltProfile renders the macOS Seatbelt (SBPL) policy for spec. Deny rules
// are emitted after allow rules because the most recent matching rule wins.
func SeatbeltProfile(spec Spec) string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(allow process*)\n")
	b.WriteString("(allow signal (target self))\n")
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow mach-lookup)\n")
	b.WriteString("(allow file-read-metadata)\n")

	for _, dir := range ExistingDirs(spec.ReadOnlyDirs) {
		fmt.Fprintf(&b, "(allow file-read* (subpath %s))\n", seatbeltString(dir))
	}
	fmt.Fprintf(&b, "(allow file-read* file-write* (subpath %s))\n", seatbeltString(spec.Workspace))
	for _, dir := range ExistingDirs(spec.WriteDirs) {
		fmt.Fprintf(&b, "(allow file-read* file-write* (subpath %s))\n", seatbeltString(dir))
	}
	b.WriteString(`(allow file-write* (literal "/dev/null") (literal "/dev/stdout") (literal "/dev/stderr") (literal "/dev/tty"))` + "\n")

	for _, matcher := range seatbeltDenyMatchers(spec) {
		fmt.Fprintf(&b, "(deny file-read* file-write* %s)\n", matcher)
	}

	if spec.NoNet {
		b.WriteString("(deny network*)\n")
		if spec.AllowPort > 0 {
			fmt.Fprintf(&b, "(allow network-outbound (remote tcp %s))\n",
				seatbeltString(fmt.Sprintf("localhost:%d", spec.AllowPort)))
			fmt.Fprintf(&b, "(allow network-outbound (remote tcp %s))\n",
				seatbeltString(fmt.Sprintf("127.0.0.1:%d", spec.AllowPort)))
		}
	} else {
		b.WriteString("(allow network*)\n")
	}
	return b.String()
}

func seatbeltDenyMatchers(spec Spec) []string {
	matchers := make([]string, 0, len(spec.DenyPaths))
	for _, raw := range spec.DenyPaths {
		rule := strings.TrimSpace(raw)
		if rule == "" {
			continue
		}
		absolute := rule
		if !filepath.IsAbs(absolute) {
			absolute = filepath.Join(spec.Workspace, filepath.FromSlash(rule))
		}
		if strings.ContainsAny(rule, "*?[") {
			matchers = append(matchers, "(regex "+seatbeltRegex(filepath.ToSlash(absolute))+")")
			continue
		}
		if strings.HasSuffix(rule, "/") {
			matchers = append(matchers, "(subpath "+seatbeltString(absolute)+")")
			continue
		}
		matchers = append(matchers, "(literal "+seatbeltString(absolute)+")")
		matchers = append(matchers, "(subpath "+seatbeltString(absolute)+")")
	}
	return matchers
}

// seatbeltRegex converts a path glob into an anchored Seatbelt regex.
func seatbeltRegex(glob string) string {
	var b strings.Builder
	b.WriteString(`#"^`)
	for _, r := range glob {
		switch r {
		case '*':
			b.WriteString("[^/]*")
		case '?':
			b.WriteString("[^/]")
		case '.', '+', '(', ')', '|', '{', '}', '^', '$', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteString(`$"#`)
	return b.String()
}

// seatbeltString quotes a value for the SBPL grammar.
func seatbeltString(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + replacer.Replace(value) + `"`
}
