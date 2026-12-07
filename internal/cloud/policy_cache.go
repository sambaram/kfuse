package cloud

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// PolicyCacheFileName is the last known-good policy cached next to the
// credentials inside ~/.kfuse. It lets Policy Lock and pushed pricing_overrides
// survive an unreachable control plane.
const PolicyCacheFileName = "cloud-policy.json"

// ErrNoCachedPolicy reports that no cached organization policy is stored yet.
var ErrNoCachedPolicy = errors.New("cloud: no cached policy")

// DefaultPolicyCachePath returns ~/.kfuse/cloud-policy.json.
func DefaultPolicyCachePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", PolicyCacheFileName), nil
}

// SavePolicyCache atomically persists the last known-good policy with mode 0600
// so an offline session can keep enforcing the organization floor.
func SavePolicyCache(path string, policy Policy) error {
	if path == "" {
		resolved, err := DefaultPolicyCachePath()
		if err != nil {
			return err
		}
		path = resolved
	}
	payload, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return fmt.Errorf("encode cached policy: %w", err)
	}
	payload = append(payload, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, PolicyCacheFileName+".tmp*")
	if err != nil {
		return fmt.Errorf("create cached policy: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure cached policy: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write cached policy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write cached policy: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install cached policy: %w", err)
	}
	return nil
}

// LoadPolicyCache reads the persisted policy. A missing file is ErrNoCachedPolicy
// so callers can fall back to local enforcement without treating it as failure.
func LoadPolicyCache(path string) (Policy, error) {
	if path == "" {
		resolved, err := DefaultPolicyCachePath()
		if err != nil {
			return Policy{}, err
		}
		path = resolved
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Policy{}, ErrNoCachedPolicy
		}
		return Policy{}, fmt.Errorf("read cached policy: %w", err)
	}
	var policy Policy
	if err := json.Unmarshal(data, &policy); err != nil {
		return Policy{}, fmt.Errorf("parse cached policy: %w", err)
	}
	return policy, nil
}
