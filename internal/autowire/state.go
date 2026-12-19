package autowire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	envPath             = "Path"
	envAnthropicBaseURL = "ANTHROPIC_BASE_URL"
	envOpenAIBaseURL    = "OPENAI_BASE_URL"
)

var managedEnvKeys = []string{envAnthropicBaseURL, envOpenAIBaseURL}

type savedEnvValue struct {
	Existed bool   `json:"existed"`
	Value   string `json:"value,omitempty"`
}

// autowireState records the values changed in HKCU\Environment so Remove can
// restore them without touching unrelated registry data.
type autowireState struct {
	ShimBinDir  string                   `json:"shim_bin_dir"`
	PathExisted bool                     `json:"path_existed"`
	OriginalEnv map[string]savedEnvValue `json:"original_env,omitempty"`
}

func stateFilePath(home string) string {
	return filepath.Join(home, ".kfuse", "autowire.json")
}

func defaultShimBinDir(home string) string {
	return filepath.Join(home, ".kfuse", "bin")
}

func loadAutowireState(path string) (*autowireState, bool, error) {
	data, _, exists, err := readFileForPatch(path)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, nil
	}
	data = stripUTF8BOM(data)
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, true, errors.New("autowire state is empty")
	}
	var state autowireState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, true, fmt.Errorf("parse autowire state: %w", err)
	}
	if state.OriginalEnv == nil {
		state.OriginalEnv = map[string]savedEnvValue{}
	}
	return &state, true, nil
}

func saveAutowireState(path string, state *autowireState) error {
	data, err := encodeJSONIndent(state)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600, 0o700)
}

func applyWindowsEnvironment(env environment, shimBinDir, proxyBase string) error {
	store := env.envStore
	if store == nil {
		store = newPlatformUserEnvStore()
	}
	statePath := stateFilePath(env.home)
	state, found, err := loadAutowireState(statePath)
	if err != nil {
		return err
	}

	var currentPath string
	if !found {
		pathValue, pathExisted, err := store.Get(envPath)
		if err != nil {
			return fmt.Errorf("read Path: %w", err)
		}
		currentPath = pathValue
		state = &autowireState{
			PathExisted: pathExisted,
			OriginalEnv: make(map[string]savedEnvValue, len(managedEnvKeys)),
		}
		for _, key := range managedEnvKeys {
			value, ok, err := store.Get(key)
			if err != nil {
				return fmt.Errorf("read %s: %w", key, err)
			}
			state.OriginalEnv[key] = savedEnvValue{Existed: ok, Value: value}
		}
	} else {
		currentPath, _, err = store.Get(envPath)
		if err != nil {
			return fmt.Errorf("read Path: %w", err)
		}
		for _, key := range managedEnvKeys {
			if _, ok := state.OriginalEnv[key]; !ok {
				state.OriginalEnv[key] = savedEnvValue{}
			}
		}
	}

	pathChanged := !found
	if found && state.ShimBinDir != "" && !samePathEntry(state.ShimBinDir, shimBinDir, true) {
		var removed bool
		currentPath, removed = removePathEntry(currentPath, state.ShimBinDir, true)
		if removed {
			pathChanged = true
		}
	}
	newPath, prepended := prependPathEntry(currentPath, shimBinDir, true)
	if prepended {
		pathChanged = true
	}
	if pathChanged {
		if err := store.Set(envPath, newPath); err != nil {
			return fmt.Errorf("set Path: %w", err)
		}
	}

	targets := map[string]string{
		envAnthropicBaseURL: proxyBase + "/anthropic",
		envOpenAIBaseURL:    proxyBase + "/openai/v1",
	}
	for _, key := range managedEnvKeys {
		target := targets[key]
		current, ok, err := store.Get(key)
		if err != nil {
			return fmt.Errorf("read %s: %w", key, err)
		}
		if ok && current == target {
			continue
		}
		if err := store.Set(key, target); err != nil {
			return fmt.Errorf("set %s: %w", key, err)
		}
	}

	state.ShimBinDir = shimBinDir
	return saveAutowireState(statePath, state)
}

func removeWindowsEnvironment(env environment) error {
	store := env.envStore
	if store == nil {
		store = newPlatformUserEnvStore()
	}
	statePath := stateFilePath(env.home)
	state, found, stateErr := loadAutowireState(statePath)
	var errs []error
	if stateErr != nil {
		errs = append(errs, stateErr)
	}

	shimDir := defaultShimBinDir(env.home)
	if found && stateErr == nil && state.ShimBinDir != "" {
		shimDir = state.ShimBinDir
	}

	currentPath, pathPresent, err := store.Get(envPath)
	if err != nil {
		errs = append(errs, fmt.Errorf("read Path: %w", err))
	} else if pathPresent {
		newPath, removed := removePathEntry(currentPath, shimDir, true)
		if removed {
			if newPath == "" && (!found || (stateErr == nil && !state.PathExisted)) {
				if err := store.Delete(envPath); err != nil {
					errs = append(errs, fmt.Errorf("delete Path: %w", err))
				}
			} else if err := store.Set(envPath, newPath); err != nil {
				errs = append(errs, fmt.Errorf("set Path: %w", err))
			}
		}
	}

	for _, key := range managedEnvKeys {
		if found && stateErr == nil {
			saved := state.OriginalEnv[key]
			current, ok, err := store.Get(key)
			if err != nil {
				errs = append(errs, fmt.Errorf("read %s: %w", key, err))
				continue
			}
			if saved.Existed {
				if !ok || current != saved.Value {
					if err := store.Set(key, saved.Value); err != nil {
						errs = append(errs, fmt.Errorf("restore %s: %w", key, err))
					}
				}
			} else if ok {
				if err := store.Delete(key); err != nil {
					errs = append(errs, fmt.Errorf("delete %s: %w", key, err))
				}
			}
			continue
		}
		current, ok, err := store.Get(key)
		if err != nil {
			errs = append(errs, fmt.Errorf("read %s: %w", key, err))
			continue
		}
		if ok && isKfuseProxyURL(key, current) {
			if err := store.Delete(key); err != nil {
				errs = append(errs, fmt.Errorf("delete %s: %w", key, err))
			}
		}
	}

	if found && stateErr == nil {
		if err := os.Remove(statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove autowire state: %w", err))
		}
	}
	return errors.Join(errs...)
}

func samePathEntry(a, b string, caseInsensitive bool) bool {
	return normalizePathEntry(a, caseInsensitive) == normalizePathEntry(b, caseInsensitive)
}

func normalizePathEntry(entry string, caseInsensitive bool) string {
	s := strings.TrimSpace(entry)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			s = s[1 : len(s)-1]
		}
	}
	s = strings.TrimRight(s, `/\`)
	if caseInsensitive {
		s = strings.ReplaceAll(s, "/", `\`)
		s = strings.ToLower(s)
	}
	return s
}

func prependPathEntry(existing, dir string, caseInsensitive bool) (string, bool) {
	var parts []string
	if existing != "" {
		parts = strings.Split(existing, ";")
	}
	out := make([]string, 0, len(parts)+1)
	out = append(out, dir)
	for _, part := range parts {
		if part != "" && samePathEntry(part, dir, caseInsensitive) {
			continue
		}
		out = append(out, part)
	}
	result := strings.Join(out, ";")
	if result == existing {
		return existing, false
	}
	return result, true
}

func removePathEntry(existing, dir string, caseInsensitive bool) (string, bool) {
	if existing == "" {
		return existing, false
	}
	parts := strings.Split(existing, ";")
	out := make([]string, 0, len(parts))
	removed := false
	for _, part := range parts {
		if part != "" && samePathEntry(part, dir, caseInsensitive) {
			removed = true
			continue
		}
		out = append(out, part)
	}
	if !removed {
		return existing, false
	}
	result := strings.Trim(strings.Join(out, ";"), ";")
	return result, true
}

func isKfuseProxyURL(key, raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return false
	}
	switch strings.ToLower(parsed.Hostname()) {
	case "127.0.0.1", "localhost", "::1":
	default:
		return false
	}
	path := strings.TrimRight(parsed.Path, "/")
	switch key {
	case envAnthropicBaseURL:
		return path == "/anthropic"
	case envOpenAIBaseURL:
		return path == "/openai/v1" || path == "/openai"
	default:
		return false
	}
}
