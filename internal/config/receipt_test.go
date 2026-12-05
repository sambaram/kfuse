package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReceiptConfigDefaultAndParsing(t *testing.T) {
	if !Default().Receipt {
		t.Fatal("receipt must default to true")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("receipt: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Receipt {
		t.Fatal("receipt: false was ignored")
	}
	if err := os.WriteFile(path, []byte("receipt: maybe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("invalid receipt value was accepted")
	}
}
