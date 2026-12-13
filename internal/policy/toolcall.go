package policy

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
)

// toolCall holds the values one event's tool_input carries, resolved once. Engine.Evaluate installs
// one per evaluation, so each decode of tool_input and each canonicalization of an event path runs
// at most once for the whole rule run. Every value is computed on first use and kept with its
// error, so a value no rule reads is never computed.
type toolCall struct {
	ev    *HookEvent
	class toolClass

	object   func() (map[string]any, error)
	fields   func() (toolFields, error)
	paths    func() ([]string, error)
	contents func() ([]string, error)
	command  func() (string, error)
	glob     func() ([]searchCandidate, error)

	canon map[string]canonResult
}

type canonResult struct {
	path string
	err  error
}

// toolFields carries the shell command and the search fields. Each field stays raw so a wrong type
// at one key fails only the rule that reads that key.
type toolFields struct {
	Command json.RawMessage `json:"command"` // a shell command, for every tool that is not an MCP tool
	Pattern json.RawMessage `json:"pattern"` // Glob and Grep
	Path    json.RawMessage `json:"path"`    // Grep's search root
	Glob    json.RawMessage `json:"glob"`    // Grep's optional file filter
}

func newToolCall(ev *HookEvent) *toolCall {
	c := &toolCall{ev: ev, class: classOf(ev.ToolName), canon: make(map[string]canonResult)}
	c.object = sync.OnceValues(c.decodeObject)
	c.fields = sync.OnceValues(c.decodeFields)
	c.paths = sync.OnceValues(c.decodePaths)
	c.contents = sync.OnceValues(c.decodeContents)
	c.command = sync.OnceValues(c.decodeCommand)
	c.glob = sync.OnceValues(c.decodeGlob)
	return c
}

// decodeObject decodes tool_input as a JSON object. It backs the paths and the write contents,
// which match keys exactly.
func (c *toolCall) decodeObject() (map[string]any, error) {
	if len(c.ev.ToolInput) == 0 {
		return nil, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(c.ev.ToolInput, &obj); err != nil {
		return nil, fmt.Errorf("decode tool_input: %w", err)
	}
	return obj, nil
}

// decodeFields decodes tool_input into the command and search fields. Struct field matching is
// case-insensitive, so {"Command": "ls"} reaches the bash rule.
func (c *toolCall) decodeFields() (toolFields, error) {
	var f toolFields
	if len(c.ev.ToolInput) == 0 {
		return f, nil
	}
	if err := json.Unmarshal(c.ev.ToolInput, &f); err != nil {
		return f, fmt.Errorf("decode tool_input: %w", err)
	}
	return f, nil
}

// fieldString decodes one raw field into a string. A value that is not a string is an error the
// calling rule surfaces fail-closed.
func fieldString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("decode tool_input: %w", err)
	}
	return s, nil
}

// decodePaths returns the filesystem paths the event references. For a built-in tool it reads
// pathInputKeys and edits[].file_path, and a shape no built-in tool produces is an error, so a path
// is never silently dropped. For an MCP tool there is no schema, so an unrecognized shape yields no
// paths and no error.
func (c *toolCall) decodePaths() ([]string, error) {
	if c.class == toolMCP {
		return c.mcpPaths()
	}
	obj, err := c.object()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, k := range pathInputKeys {
		v, ok := obj[k]
		if !ok {
			continue
		}
		paths, ok := stringsUnder(v)
		if !ok {
			// A path key holding neither a string nor a list of strings is a shape no built-in tool
			// produces. Skipping it silently would drop the path from every path-based rule.
			return nil, fmt.Errorf("tool_input key %q has unsupported type %T", k, v)
		}
		out = append(out, paths...)
	}
	if edits, ok := obj["edits"].([]any); ok {
		for _, edit := range edits {
			if editObj, ok := edit.(map[string]any); ok {
				if f, ok := editObj["file_path"].(string); ok && f != "" {
					out = append(out, f)
				}
			}
		}
	}
	return out, nil
}

// mcpPaths collects candidate filesystem paths from an MCP tool's tool_input. It scans whitelisted
// keys at the top level and one level of nesting, bounded to mcpMaxKeys values, skipping non-file
// URL schemes and reducing file:// to its path.
func (c *toolCall) mcpPaths() ([]string, error) {
	obj, err := c.object()
	if err != nil || obj == nil {
		// A non-object tool_input is not an error: MCP tools have no fixed schema, so an
		// unrecognized shape must not fail closed.
		return nil, nil
	}
	var out []string
	visited := 0
	collect := func(key string, v any) {
		if !mcpPathKeys[key] {
			return
		}
		switch val := v.(type) {
		case string:
			if p, ok := mcpPathCandidate(val); ok {
				out = append(out, p)
			}
		case []any:
			for _, item := range val {
				if s, ok := item.(string); ok {
					if p, ok := mcpPathCandidate(s); ok {
						out = append(out, p)
					}
				}
			}
		}
	}
	for k, v := range obj {
		if visited >= mcpMaxKeys {
			break
		}
		visited++
		collect(k, v)
		if nested, ok := v.(map[string]any); ok {
			for nk, nv := range nested {
				if visited >= mcpMaxKeys {
					break
				}
				visited++
				collect(nk, nv)
			}
		}
	}
	return out, nil
}

// decodeContents returns the content a write-style tool would persist, so it can be scanned before
// landing on disk: top-level writeContentKeys fields plus every MultiEdit edits[].new_string.
func (c *toolCall) decodeContents() ([]string, error) {
	obj, err := c.object()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, k := range writeContentKeys {
		v, ok := obj[k]
		if !ok {
			continue
		}
		// This side never fails closed on an odd shape: a list of strings is the idiomatic Jupyter
		// cell "source" form, and erroring would block a legitimate notebook write.
		if contents, ok := stringsUnder(v); ok {
			out = append(out, contents...)
			continue
		}
		if raw, err := json.Marshal(v); err == nil {
			out = append(out, string(raw))
		}
	}
	if edits, ok := obj["edits"].([]any); ok {
		for _, ed := range edits {
			if m, ok := ed.(map[string]any); ok {
				if contents, ok := stringsUnder(m["new_string"]); ok {
					out = append(out, contents...)
				}
			}
		}
	}
	return out, nil
}

// decodeCommand returns the shell command the event carries, or "" when it carries none.
func (c *toolCall) decodeCommand() (string, error) {
	f, err := c.fields()
	if err != nil {
		return "", err
	}
	return fieldString(f.Command)
}

type searchCandidate struct {
	text, target string
	err          error
}

// decodeGlob returns the non-empty patterns a search tool could act on: the raw pattern, Grep's glob
// filter, the base path, and the joins (the effective target), so both `Glob ~/.ssh/*` and
// `Glob path=~/.ssh pattern=*` (and `Grep glob=~/.ssh/*`) are caught.
func (c *toolCall) decodeGlob() ([]searchCandidate, error) {
	f, err := c.fields()
	if err != nil {
		return nil, err
	}
	pattern, err := fieldString(f.Pattern)
	if err != nil {
		return nil, err
	}
	glob, err := fieldString(f.Glob)
	if err != nil {
		return nil, err
	}
	path, err := fieldString(f.Path)
	if err != nil {
		return nil, err
	}
	cwd := c.ev.Cwd
	if !filepath.IsAbs(cwd) {
		cwd = ""
	}
	var out []searchCandidate
	candidate := func(text, target string) searchCandidate {
		s := searchCandidate{text: text}
		if target != "" {
			s.target, s.err = lexicalAbs(target, cwd)
		}
		return s
	}
	baseOK := resolvableValue(path)
	for i, s := range []string{pattern, glob} {
		if s == "" {
			continue
		}
		var fixed string
		// Grep splits glob at whitespace and commas, and a leading ! selects every other file.
		unresolvable := i == 1 && c.ev.ToolName == "Grep" && (strings.ContainsAny(s, ", \t\r\n") || strings.HasPrefix(s, "!"))
		if !unresolvable {
			fixed = searchFilterDir(s)
		}
		var joined string
		if baseOK && fixed != "" {
			joined = filepath.Join(path, fixed)
		}
		target := fixed
		if path != "" && !filepath.IsAbs(s) {
			target = joined
		}
		out = append(out, candidate(s, target))
		if path != "" {
			out = append(out, candidate(filepath.Join(path, s), joined))
		}
	}
	if path != "" {
		var target string
		if baseOK {
			target = path
		}
		out = append(out, candidate(path, target))
	}
	return out, nil
}

func searchFilterDir(value string) string {
	if !resolvableValue(value) || strings.Contains(filepath.Base(value), "..") {
		return ""
	}
	fixed, glob := splitExemptionPath(value)
	if glob == "" {
		if trimmed := strings.TrimRight(value, "/"); trimmed != "" {
			return filepath.Dir(trimmed)
		}
		return value
	}
	if fixed == "" {
		return "."
	}
	return fixed
}

// canonical returns the canonical form of a raw event path, resolved in the event's filesystem and
// cwd at most once per raw path. Rules keep their own loop over the raw paths, so a canonicalization
// error still comes from the first rule that reaches that path.
func (c *toolCall) canonical(raw string) (string, error) {
	if r, ok := c.canon[raw]; ok {
		return r.path, r.err
	}
	path, err := CanonicalizeIn(c.ev.fs(), raw, c.ev.Cwd)
	c.canon[raw] = canonResult{path: path, err: err}
	return path, err
}
