package redactor

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// maxEnvFileBytes bounds a single .env file read.
const maxEnvFileBytes = 1 << 20

// HarvestDir reads .env, .env.*, and *.env files in dir, excluding
// .env.example, .env.sample, and .env.template. Name matching is
// case-insensitive.
func HarvestDir(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var values []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := strings.ToLower(entry.Name())
		if name == ".env.example" || name == ".env.sample" || name == ".env.template" {
			continue
		}
		if !isEnvFileName(name) {
			continue
		}
		fileValues, err := harvestEnvFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		values = append(values, fileValues...)
	}
	return dedupeSorted(values), nil
}

func isEnvFileName(name string) bool {
	if name == ".env" || name == "env" {
		return true
	}
	if strings.HasPrefix(name, ".env.") {
		return true
	}
	return strings.HasSuffix(name, ".env")
}

func harvestEnvFile(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxEnvFileBytes {
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var values []string
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64<<10), maxEnvFileBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) == "" {
			continue
		}
		value = trimDotenvValue(strings.TrimSpace(value))
		if !isHarvestableValue(value) {
			continue
		}
		values = append(values, value)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

// trimDotenvValue removes matching quotes and a trailing inline comment that
// follows whitespace.
func trimDotenvValue(value string) string {
	if len(value) >= 2 {
		if (value[0] == '"' && value[len(value)-1] == '"') ||
			(value[0] == '\'' && value[len(value)-1] == '\'') {
			return value[1 : len(value)-1]
		}
	}
	if index := strings.Index(value, " #"); index > 0 {
		value = strings.TrimSpace(value[:index])
	}
	return value
}
