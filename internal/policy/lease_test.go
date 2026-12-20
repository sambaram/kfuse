package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestUnsignedFailOpenStaysEnforce(t *testing.T) {
	lease, err := ParseYAML([]byte("mode: redact\nbudget: 4\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !lease.FailOpen {
		t.Fatal("omitted fail_open should default to true")
	}
	if Evaluate(lease, nil, time.Now()) != Enforce {
		t.Fatal("unsigned v0.4.2 cache with fail_open true must stay Enforce")
	}
}

func TestUnsignedFailClosedIsDenyAll(t *testing.T) {
	lease, err := ParseYAML([]byte("fail_open: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if Evaluate(lease, nil, time.Now()) != DenyAll {
		t.Fatal("unsigned policy with fail_open false must DenyAll")
	}
}

func TestSignedLeaseVerifiesAndExpires(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lease := Lease{
		Version:        SchemaVersion,
		OrgID:          "org_test",
		LeaseExpiresAt: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC),
		FailOpen:       false,
		AllowedTools:   []string{"Bash"},
	}
	if err := Sign(&lease, priv); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	if Evaluate(lease, pub, now) != Enforce {
		t.Fatal("valid signed lease should Enforce")
	}
	lease.Signature = lease.Signature[:len(lease.Signature)-2] + "aa"
	if Evaluate(lease, pub, now) != DenyAll {
		t.Fatal("tampered signature must DenyAll")
	}
	if err := Sign(&lease, priv); err != nil {
		t.Fatal(err)
	}
	expired := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	if Evaluate(lease, pub, expired) != DenyAll {
		t.Fatal("expired fail_open false lease must DenyAll")
	}
}

func TestNumericStoreVersionStillCanonicalizesToSchema(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lease := Lease{
		Version:         SchemaVersion,
		OrgID:           "org_test",
		LeaseExpiresAt:  time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC),
		FailOpen:        false,
		AllowedTools:    []string{"Read", "Edit"},
		BlockedCommands: []string{"rm -rf"},
	}
	if err := Sign(&lease, priv); err != nil {
		t.Fatal(err)
	}
	yaml := "version: 1\nschema: \"0.5.0\"\norg_id: org_test\nlease_expires_at: \"2026-12-31T23:59:59Z\"\nfail_open: false\nallowed_tools:\n  - Read\n  - Edit\nblocked_commands:\n  - rm -rf\nsignature: \"" + lease.Signature + "\"\n"
	parsed, err := ParseYAML([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	if Evaluate(parsed, pub, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)) != Enforce {
		t.Fatalf("numeric store version must still verify, canonical=%q", CanonicalBytes(parsed))
	}
}
