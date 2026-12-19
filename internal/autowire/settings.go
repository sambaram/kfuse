package autowire

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const (
	claudeHooksKey      = "hooks"
	claudePreToolUseKey = "PreToolUse"
	kfuseHookCommand    = "kfuse hook pretooluse"
)

type claudeHookEntry struct {
	Type    string `json:"type"`
	Command string `json:"command"`
}

type claudeHookGroup struct {
	Matcher string            `json:"matcher"`
	Hooks   []claudeHookEntry `json:"hooks"`
}

func canonicalHookGroupRaw() json.RawMessage {
	raw, _ := json.Marshal(claudeHookGroup{
		Matcher: "",
		Hooks: []claudeHookEntry{
			{Type: "command", Command: kfuseHookCommand},
		},
	})
	return raw
}

func stripUTF8BOM(data []byte) []byte {
	return bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
}

func decodeJSONObject(data []byte, what string) (map[string]json.RawMessage, error) {
	data = stripUTF8BOM(data)
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%s is not a JSON object: %w", what, err)
	}
	if root == nil {
		return nil, fmt.Errorf("%s must be a JSON object", what)
	}
	return root, nil
}

func decodeJSONSubObject(raw json.RawMessage, what string) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]json.RawMessage{}, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, fmt.Errorf("%s must be a JSON object: %w", what, err)
	}
	if obj == nil {
		return nil, fmt.Errorf("%s must be a JSON object", what)
	}
	return obj, nil
}

func encodeJSONIndent(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func patchClaudeHook(path string, install bool) error {
	data, info, exists, err := readFileForPatch(path)
	if err != nil {
		return err
	}
	if !exists && !install {
		return nil
	}
	var updated []byte
	var changed bool
	if install {
		updated, changed, err = mergePreToolUseHook(data)
	} else {
		updated, changed, err = removePreToolUseHook(data)
	}
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	perm := os.FileMode(0o600)
	if exists {
		perm = info.Mode().Perm()
	}
	return writeFileAtomic(path, updated, perm, 0o700)
}

func mergePreToolUseHook(data []byte) ([]byte, bool, error) {
	root, err := decodeJSONObject(data, "Claude settings")
	if err != nil {
		return nil, false, err
	}
	hooks := map[string]json.RawMessage{}
	if raw, ok := root[claudeHooksKey]; ok {
		hooks, err = decodeJSONSubObject(raw, "hooks")
		if err != nil {
			return nil, false, err
		}
	}

	var groups []json.RawMessage
	if raw, ok := hooks[claudePreToolUseKey]; ok {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			if err := json.Unmarshal(raw, &groups); err != nil {
				return nil, false, fmt.Errorf("hooks.PreToolUse must be a JSON array: %w", err)
			}
		}
	}

	userGroups := make([]json.RawMessage, 0, len(groups)+1)
	canonicalCount := 0
	canonicalLast := false
	otherKfuse := false
	for i, raw := range groups {
		if isCanonicalHookGroup(raw) {
			canonicalCount++
			if i == len(groups)-1 {
				canonicalLast = true
			}
			continue
		}
		filtered, hadKfuse, drop, changed, err := filterGroupKfuseHooks(raw)
		if err != nil {
			return nil, false, err
		}
		if hadKfuse {
			otherKfuse = true
		}
		if drop {
			continue
		}
		if changed {
			userGroups = append(userGroups, filtered)
		} else {
			userGroups = append(userGroups, raw)
		}
	}

	if canonicalCount == 1 && canonicalLast && !otherKfuse && len(userGroups) == len(groups)-1 {
		return data, false, nil
	}

	finalGroups := append(userGroups, canonicalHookGroupRaw())
	groupsRaw, err := json.Marshal(finalGroups)
	if err != nil {
		return nil, false, err
	}
	hooks[claudePreToolUseKey] = groupsRaw
	hooksRaw, err := json.Marshal(hooks)
	if err != nil {
		return nil, false, err
	}
	root[claudeHooksKey] = hooksRaw
	updated, err := encodeJSONIndent(root)
	if err != nil {
		return nil, false, err
	}
	return updated, true, nil
}

func removePreToolUseHook(data []byte) ([]byte, bool, error) {
	root, err := decodeJSONObject(data, "Claude settings")
	if err != nil {
		return nil, false, err
	}
	hooksRaw, ok := root[claudeHooksKey]
	if !ok {
		return data, false, nil
	}
	hooks, err := decodeJSONSubObject(hooksRaw, "hooks")
	if err != nil {
		return nil, false, err
	}
	preRaw, ok := hooks[claudePreToolUseKey]
	if !ok {
		return data, false, nil
	}
	trimmed := bytes.TrimSpace(preRaw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return data, false, nil
	}
	var groups []json.RawMessage
	if err := json.Unmarshal(preRaw, &groups); err != nil {
		return nil, false, fmt.Errorf("hooks.PreToolUse must be a JSON array: %w", err)
	}

	keptGroups := make([]json.RawMessage, 0, len(groups))
	changed := false
	for _, raw := range groups {
		filtered, hadKfuse, drop, groupChanged, err := filterGroupKfuseHooks(raw)
		if err != nil {
			return nil, false, err
		}
		if !hadKfuse {
			keptGroups = append(keptGroups, raw)
			continue
		}
		changed = true
		if drop {
			continue
		}
		if groupChanged {
			keptGroups = append(keptGroups, filtered)
		} else {
			keptGroups = append(keptGroups, raw)
		}
	}
	if !changed {
		return data, false, nil
	}

	if len(keptGroups) == 0 {
		delete(hooks, claudePreToolUseKey)
	} else {
		groupsRaw, err := json.Marshal(keptGroups)
		if err != nil {
			return nil, false, err
		}
		hooks[claudePreToolUseKey] = groupsRaw
	}
	if len(hooks) == 0 {
		delete(root, claudeHooksKey)
	} else {
		encodedHooks, err := json.Marshal(hooks)
		if err != nil {
			return nil, false, err
		}
		root[claudeHooksKey] = encodedHooks
	}
	updated, err := encodeJSONIndent(root)
	if err != nil {
		return nil, false, err
	}
	return updated, true, nil
}

func isCanonicalHookGroup(raw json.RawMessage) bool {
	var group map[string]json.RawMessage
	if err := json.Unmarshal(raw, &group); err != nil || group == nil || len(group) != 2 {
		return false
	}
	matcherRaw, ok := group["matcher"]
	if !ok {
		return false
	}
	var matcher string
	if err := json.Unmarshal(matcherRaw, &matcher); err != nil || matcher != "" {
		return false
	}
	hooksRaw, ok := group["hooks"]
	if !ok {
		return false
	}
	var hooks []map[string]json.RawMessage
	if err := json.Unmarshal(hooksRaw, &hooks); err != nil || len(hooks) != 1 {
		return false
	}
	hook := hooks[0]
	if len(hook) != 2 {
		return false
	}
	var typ, command string
	if err := json.Unmarshal(hook["type"], &typ); err != nil || typ != "command" {
		return false
	}
	if err := json.Unmarshal(hook["command"], &command); err != nil || strings.TrimSpace(command) != kfuseHookCommand {
		return false
	}
	return true
}

func filterGroupKfuseHooks(raw json.RawMessage) (json.RawMessage, bool, bool, bool, error) {
	var group map[string]json.RawMessage
	if err := json.Unmarshal(raw, &group); err != nil || group == nil {
		return raw, false, false, false, nil
	}
	hooksRaw, ok := group["hooks"]
	if !ok {
		return raw, false, false, false, nil
	}
	trimmed := bytes.TrimSpace(hooksRaw)
	if bytes.Equal(trimmed, []byte("null")) {
		return raw, false, false, false, nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(hooksRaw, &entries); err != nil {
		return nil, false, false, false, fmt.Errorf("hooks.PreToolUse[].hooks must be a JSON array: %w", err)
	}
	kept := make([]json.RawMessage, 0, len(entries))
	hadKfuse := false
	for _, entry := range entries {
		if isKfuseHookEntry(entry) {
			hadKfuse = true
			continue
		}
		kept = append(kept, entry)
	}
	if !hadKfuse {
		return raw, false, false, false, nil
	}
	if len(kept) == 0 {
		return nil, true, true, true, nil
	}
	keptRaw, err := json.Marshal(kept)
	if err != nil {
		return nil, false, false, false, err
	}
	group["hooks"] = keptRaw
	updated, err := json.Marshal(group)
	if err != nil {
		return nil, false, false, false, err
	}
	return updated, true, false, true, nil
}

func isKfuseHookEntry(raw json.RawMessage) bool {
	var entry map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entry); err != nil || entry == nil {
		return false
	}
	var command string
	if err := json.Unmarshal(entry["command"], &command); err != nil {
		return false
	}
	return isKfuseHookCommand(command)
}

func isKfuseHookCommand(command string) bool {
	command = strings.TrimSpace(command)
	if command == "" {
		return false
	}
	lower := strings.ToLower(command)
	if strings.Contains(lower, "kfuse-hook") {
		return true
	}
	fields := strings.Fields(command)
	for i, field := range fields {
		base := commandBase(field)
		if strings.Contains(base, "kfuse-hook") {
			return true
		}
		if base != "kfuse" && base != "kfuse.exe" && base != "kfuse.cmd" && base != "kfuse.bat" {
			continue
		}
		if i+1 < len(fields) {
			sub := strings.ToLower(strings.Trim(fields[i+1], `"'`))
			switch sub {
			case "hook", "hooks", "pretooluse", "pre-tool-use", "guard-hook":
				return true
			}
			if strings.HasPrefix(sub, "hook") || strings.Contains(sub, "pretooluse") {
				return true
			}
		}
	}
	return strings.HasPrefix(lower, "kfuse hook")
}

func commandBase(token string) string {
	token = strings.Trim(token, `"'`)
	if idx := strings.LastIndexAny(token, `/\`); idx >= 0 {
		token = token[idx+1:]
	}
	return strings.ToLower(token)
}

func mergeClaudeDenyRules(data []byte, rules []string) ([]byte, []string, error) {
	root, err := decodeJSONObject(data, "Claude settings")
	if err != nil {
		return nil, nil, err
	}

	permissions := map[string]json.RawMessage{}
	if raw, ok := root["permissions"]; ok {
		permissions, err = decodeJSONSubObject(raw, "permissions")
		if err != nil {
			return nil, nil, err
		}
	}

	var deny []json.RawMessage
	if raw, ok := permissions["deny"]; ok {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			if err := json.Unmarshal(raw, &deny); err != nil {
				return nil, nil, fmt.Errorf("permissions.deny must be a JSON array of strings: %w", err)
			}
		}
	}
	existing := make(map[string]struct{}, len(deny))
	for _, entry := range deny {
		var rule string
		if err := json.Unmarshal(entry, &rule); err != nil {
			return nil, nil, fmt.Errorf("permissions.deny entries must be strings")
		}
		existing[rule] = struct{}{}
	}

	var added []string
	for _, rule := range rules {
		if _, ok := existing[rule]; ok {
			continue
		}
		encoded, err := json.Marshal(rule)
		if err != nil {
			return nil, nil, err
		}
		deny = append(deny, encoded)
		existing[rule] = struct{}{}
		added = append(added, rule)
	}
	if len(added) == 0 {
		return data, nil, nil
	}

	denyRaw, err := json.Marshal(deny)
	if err != nil {
		return nil, nil, err
	}
	permissions["deny"] = denyRaw
	permissionsRaw, err := json.Marshal(permissions)
	if err != nil {
		return nil, nil, err
	}
	root["permissions"] = permissionsRaw
	updated, err := encodeJSONIndent(root)
	if err != nil {
		return nil, nil, err
	}
	return updated, added, nil
}
