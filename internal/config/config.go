// Package config loads kfuse defaults and the optional flat YAML config at
// ~/.kfuse/config.yaml. It deliberately avoids third-party YAML dependencies;
// only simple key/value lines are supported.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	// DefaultBudgetUSD is the conservative session budget used when no config
	// value or CLI flag is supplied.
	DefaultBudgetUSD = 2.00
	DefaultMode      = "redact"
	DefaultPort      = 8787
	DefaultAnthropic = "https://api.anthropic.com"
	DefaultOpenAI    = "https://api.openai.com"
)

// Config is the effective kfuse configuration before CLI overrides.
type Config struct {
	BudgetUSD         float64
	Mode              string
	Port              int
	AnthropicUpstream string
	OpenAIUpstream    string
	// Allowlist holds user-supplied substrings or "re:" regular expressions
	// that suppress false-positive credential matches. The scanner always
	// applies its built-in documentation-example allowlist in addition.
	Allowlist []string
}

// Default returns the built-in configuration.
func Default() Config {
	return Config{
		BudgetUSD:         DefaultBudgetUSD,
		Mode:              DefaultMode,
		Port:              DefaultPort,
		AnthropicUpstream: DefaultAnthropic,
		OpenAIUpstream:    DefaultOpenAI,
	}
}

// DefaultPath returns ~/.kfuse/config.yaml, or an error if the home directory
// cannot be determined.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", "config.yaml"), nil
}

// Load reads the default config path if it exists. A missing file is not an
// error; defaults are returned unchanged.
func Load() (Config, error) {
	path, err := DefaultPath()
	if err != nil {
		return Default(), nil
	}
	return LoadFile(path)
}

// LoadFile reads a flat YAML config file. A missing file returns defaults.
func LoadFile(path string) (Config, error) {
	cfg := Default()

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("open config %s: %w", path, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNo := 0
	inAllowlist := false
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || line == "---" {
			continue
		}

		if strings.HasPrefix(line, "- ") || line == "-" {
			if !inAllowlist {
				return cfg, fmt.Errorf("%s:%d: list item outside allowlist", path, lineNo)
			}
			item, err := unquote(stripComment(strings.TrimSpace(strings.TrimPrefix(line, "-"))))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			if err := validateAllowlistEntry(item); err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			cfg.Allowlist = append(cfg.Allowlist, item)
			continue
		}
		inAllowlist = false

		key, raw, ok := strings.Cut(line, ":")
		if !ok {
			return cfg, fmt.Errorf("%s:%d: expected key: value", path, lineNo)
		}
		key = strings.TrimSpace(key)
		raw = stripComment(strings.TrimSpace(raw))
		rawText := raw
		raw, err = unquote(raw)
		if err != nil {
			return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}

		switch strings.ToLower(key) {
		case "budget", "budget_usd":
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
				return cfg, fmt.Errorf("%s:%d: budget must be a positive number", path, lineNo)
			}
			cfg.BudgetUSD = v
		case "mode":
			mode := strings.ToLower(raw)
			if mode != "redact" && mode != "block" {
				return cfg, fmt.Errorf("%s:%d: mode must be redact or block", path, lineNo)
			}
			cfg.Mode = mode
		case "port":
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 || v > 65535 {
				return cfg, fmt.Errorf("%s:%d: port must be between 1 and 65535", path, lineNo)
			}
			cfg.Port = v
		case "anthropic_upstream", "anthropic_base_url":
			if err := validateUpstream(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: anthropic_upstream: %w", path, lineNo, err)
			}
			cfg.AnthropicUpstream = raw
		case "openai_upstream", "openai_base_url":
			if err := validateUpstream(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: openai_upstream: %w", path, lineNo, err)
			}
			cfg.OpenAIUpstream = raw
		case "allowlist":
			if rawText == "" {
				// A bare "allowlist:" opens a block list of "- entry" lines.
				inAllowlist = true
				continue
			}
			if err := validateAllowlistEntry(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			cfg.Allowlist = append(cfg.Allowlist, raw)
		default:
			// Unknown keys are ignored on purpose so newer config files remain
			// usable with older kfuse builds.
		}
	}
	if err := sc.Err(); err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	return cfg, nil
}

func validateUpstream(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("must be an absolute http(s) URL")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("must be an origin URL without a path, query, fragment, or user info")
	}
	return nil
}

// validateAllowlistEntry rejects entries that would suppress every candidate or
// cannot be compiled. Entries are substrings by default, or regular expressions
// when prefixed with "re:".
func validateAllowlistEntry(entry string) error {
	if entry == "" {
		return fmt.Errorf("allowlist entry must not be empty")
	}
	const regexPrefix = "re:"
	if strings.HasPrefix(entry, regexPrefix) {
		pattern := strings.TrimPrefix(entry, regexPrefix)
		if pattern == "" {
			return fmt.Errorf("allowlist regex must not be empty")
		}
		if _, err := regexp.Compile(pattern); err != nil {
			// Do not echo the pattern: config errors are written to stderr.
			return fmt.Errorf("allowlist entry is not a valid regular expression")
		}
	}
	return nil
}

func stripComment(s string) string {
	inDouble, inSingle := false, false
	for i, r := range s {
		switch r {
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '#':
			if !inDouble && !inSingle && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return s
}

func unquote(s string) (string, error) {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		v, err := strconv.Unquote(s)
		if err != nil {
			return "", fmt.Errorf("invalid quoted value: %w", err)
		}
		return v, nil
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	return s, nil
}
