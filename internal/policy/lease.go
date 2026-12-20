// Package policy parses and verifies the signed team-policy lease that the
// local daemon enforces. The cloud signs and stores policy; this package never
// sends prompts or source.
package policy

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Mode is the enforcement outcome of one lease check.
type Mode int

const (
	// Enforce applies the lease and local policy.
	Enforce Mode = iota
	// DenyAll blocks external AI calls.
	DenyAll
)

// SchemaVersion is the team-policy.yaml version this daemon understands.
const SchemaVersion = "0.5.0"

// Lease is the signed team policy document.
type Lease struct {
	Version         string
	OrgID           string
	LeaseExpiresAt  time.Time
	FailOpen        bool
	FailOpenSet     bool
	AllowedTools    []string
	BlockedCommands []string
	Signature       string
	Signed          bool
}

// ParseYAML reads lease fields from team-policy.yaml. Unknown keys are ignored
// so a v0.4.2 cache still loads. fail_open defaults to true when omitted.
func ParseYAML(data []byte) (Lease, error) {
	lease := Lease{FailOpen: true}
	sc := bufio.NewScanner(bytes.NewReader(data))
	listName := ""
	for sc.Scan() {
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "- ") {
			item := strings.TrimSpace(strings.TrimPrefix(line, "- "))
			item = strings.Trim(item, `"'`)
			switch listName {
			case "allowed_tools":
				lease.AllowedTools = append(lease.AllowedTools, item)
			case "blocked_commands":
				lease.BlockedCommands = append(lease.BlockedCommands, item)
			}
			continue
		}
		listName = ""
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		value = strings.Trim(value, `"'`)
		switch key {
		case "version", "schema":
			if key == "version" && isNumericVersion(value) {
				lease.Version = SchemaVersion
				continue
			}
			if value != "" {
				lease.Version = value
			}
		case "org_id":
			lease.OrgID = value
		case "lease_expires_at":
			if value == "" {
				continue
			}
			parsed, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return Lease{}, fmt.Errorf("lease_expires_at must be RFC3339: %w", err)
			}
			lease.LeaseExpiresAt = parsed.UTC()
		case "fail_open":
			parsed, err := strconv.ParseBool(value)
			if err != nil {
				return Lease{}, errors.New("fail_open must be true or false")
			}
			lease.FailOpen = parsed
			lease.FailOpenSet = true
		case "signature":
			lease.Signature = value
			lease.Signed = value != ""
		case "allowed_tools":
			listName = "allowed_tools"
		case "blocked_commands":
			listName = "blocked_commands"
		}
	}
	if err := sc.Err(); err != nil {
		return Lease{}, err
	}
	if lease.Version == "" || isNumericVersion(lease.Version) {
		lease.Version = SchemaVersion
	}
	return lease, nil
}

func isNumericVersion(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// CanonicalBytes is the payload an ed25519 signature covers. Signature itself
// is excluded.
func CanonicalBytes(lease Lease) []byte {
	version := lease.Version
	if version == "" || isNumericVersion(version) {
		version = SchemaVersion
	}
	var b strings.Builder
	b.WriteString(version)
	b.WriteByte('\n')
	b.WriteString(lease.OrgID)
	b.WriteByte('\n')
	if !lease.LeaseExpiresAt.IsZero() {
		b.WriteString(lease.LeaseExpiresAt.UTC().Format(time.RFC3339))
	}
	b.WriteByte('\n')
	if lease.FailOpen {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	b.WriteByte('\n')
	b.WriteString(strings.Join(lease.AllowedTools, ","))
	b.WriteByte('\n')
	b.WriteString(strings.Join(lease.BlockedCommands, ","))
	return []byte(b.String())
}

// Sign writes a base64 ed25519 signature onto lease.
func Sign(lease *Lease, priv ed25519.PrivateKey) error {
	if lease == nil {
		return errors.New("policy: lease is nil")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("policy: invalid ed25519 private key")
	}
	sig := ed25519.Sign(priv, CanonicalBytes(*lease))
	lease.Signature = base64.StdEncoding.EncodeToString(sig)
	lease.Signed = true
	return nil
}

// Evaluate decides Enforce or DenyAll. Unsigned v0.4.2 caches stay Enforce
// when fail_open is true. A bad signature, or an expired lease with
// fail_open false, is DenyAll.
func Evaluate(lease Lease, pub ed25519.PublicKey, now time.Time) Mode {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !lease.Signed {
		if lease.FailOpen {
			return Enforce
		}
		return DenyAll
	}
	if len(pub) != ed25519.PublicKeySize {
		return DenyAll
	}
	sig, err := base64.StdEncoding.DecodeString(lease.Signature)
	if err != nil || !ed25519.Verify(pub, CanonicalBytes(lease), sig) {
		return DenyAll
	}
	if !lease.LeaseExpiresAt.IsZero() && !now.Before(lease.LeaseExpiresAt) && !lease.FailOpen {
		return DenyAll
	}
	return Enforce
}

// ToolAllowed reports whether name is permitted by allowed_tools. An empty
// allowlist permits every tool.
func (l Lease) ToolAllowed(name string) bool {
	if len(l.AllowedTools) == 0 {
		return true
	}
	name = strings.ToLower(strings.TrimSpace(name))
	for _, allowed := range l.AllowedTools {
		if strings.ToLower(strings.TrimSpace(allowed)) == name {
			return true
		}
	}
	return false
}

// CommandBlocked reports whether input contains a blocked command phrase.
func (l Lease) CommandBlocked(input string) bool {
	lower := strings.ToLower(input)
	for _, blocked := range l.BlockedCommands {
		blocked = strings.ToLower(strings.TrimSpace(blocked))
		if blocked != "" && strings.Contains(lower, blocked) {
			return true
		}
	}
	return false
}
