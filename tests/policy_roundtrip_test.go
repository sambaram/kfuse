package tests

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/policy"
)

func TestCloudSignedYAMLVerifiesWithoutDenyAll(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	cloudDir := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "kfuse-cloud"))
	if _, err := os.Stat(filepath.Join(cloudDir, "go.mod")); err != nil {
		t.Skip("kfuse-cloud module is not next to kfuse-main")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "team-policy.yaml")
	pubPath := filepath.Join(dir, "policy.pub")
	cmd := exec.Command("go", "test", "./internal/policy", "-count=1", "-run", "TestEmitSignedYAMLForRoundTrip")
	cmd.Dir = cloudDir
	cmd.Env = append(os.Environ(),
		"CGO_ENABLED=0",
		"KFUSE_ROUNDTRIP_YAML="+yamlPath,
		"KFUSE_ROUNDTRIP_PUB="+pubPath,
		"KFUSE_ROUNDTRIP_PRIV="+base64.StdEncoding.EncodeToString(priv),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("kfuse-cloud sign failed: %v\n%s", err, out)
	}
	data, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := policy.ParseYAML(data)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	if policy.Evaluate(lease, pub, now) != policy.Enforce {
		t.Fatalf("cloud-signed YAML triggered DenyAll\ncanonical=%q\nyaml=\n%s", policy.CanonicalBytes(lease), data)
	}
}
