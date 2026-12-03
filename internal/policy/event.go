package policy

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// HookEvent is the JSON payload Claude Code writes to a hook's stdin.
type HookEvent struct {
	SessionID      string          `json:"session_id"`
	TranscriptPath string          `json:"transcript_path"`
	Cwd            string          `json:"cwd"`
	HookEventName  string          `json:"hook_event_name"`
	PermissionMode string          `json:"permission_mode"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	ToolResponse   json.RawMessage `json:"tool_response"`
	ToolOutput     json.RawMessage `json:"tool_output"`
	Prompt         string          `json:"prompt"`

	// fsys is the filesystem the event's paths name. Nil is OSFS.
	fsys FS

	// call is the event's resolved tool call. Engine.Evaluate sets it before the first rule runs
	// and clears it when it returns, so the resolved values live for exactly one evaluation.
	call *toolCall
}

// resolved returns the event's resolved tool call. Outside Engine.Evaluate a fresh one is
// returned and not stored, so a rule called directly always reads the event's current state.
func (e *HookEvent) resolved() *toolCall {
	if e.call != nil {
		return e.call
	}
	return newToolCall(e)
}

func (e *HookEvent) fs() FS {
	if e.fsys == nil {
		return OSFS{}
	}
	return e.fsys
}

// canonicalize is Canonicalize of p against the event's cwd in the event's filesystem.
func (e *HookEvent) canonicalize(p string) (string, error) {
	return CanonicalizeIn(e.fs(), p, e.Cwd)
}

// ParseEvent decodes a hook event. Unknown fields are tolerated: the protocol gains fields over
// time and rejecting benign additions would fail closed too aggressively.
func ParseEvent(data []byte) (*HookEvent, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty hook event")
	}
	var ev HookEvent
	if err := json.Unmarshal(data, &ev); err != nil {
		return nil, fmt.Errorf("decode hook event: %w", err)
	}
	return &ev, nil
}

// toolClass is the class of tool a tool name belongs to. It decides which input keys carry a
// path, contents, a glob or a command.
type toolClass int

const (
	toolOther  toolClass = iota // Bash, WebFetch, Task, and each unknown tool
	toolRead                    // Read
	toolWrite                   // Write, Edit, MultiEdit, NotebookEdit
	toolSearch                  // Glob, Grep
	toolMCP                     // a name with the mcp__ prefix
)

var toolClasses = map[string]toolClass{
	"Read":         toolRead,
	"Write":        toolWrite,
	"Edit":         toolWrite,
	"MultiEdit":    toolWrite,
	"NotebookEdit": toolWrite,
	"Glob":         toolSearch,
	"Grep":         toolSearch,
}

func classOf(name string) toolClass {
	if strings.HasPrefix(name, "mcp__") {
		return toolMCP
	}
	return toolClasses[name]
}

// ResponseBytes returns the raw bytes of the tool result for PostToolUse response scanning.
// Claude Code has labeled this field both "tool_response" and "tool_output" across versions;
// accepting whichever is present prevents a silent no-op on a field rename (a latent fail-open).
func (e *HookEvent) ResponseBytes() []byte {
	if v := nonNullRaw(e.ToolOutput); v != nil {
		return v
	}
	return nonNullRaw(e.ToolResponse)
}

func nonNullRaw(r json.RawMessage) []byte {
	if t := strings.TrimSpace(string(r)); t == "" || t == "null" {
		return nil
	}
	return r
}

var pathInputKeys = []string{"file_path", "notebook_path", "path"}

// stringsUnder returns the non-empty strings a tool_input value carries: a bare string or a list
// of strings. ok is false for anything else. A plain `v.(string)` assertion here would be a policy
// bypass: a non-string value falls through, so `{"file_path":["~/.ssh/id_rsa"]}` yields no paths.
func stringsUnder(v any) ([]string, bool) {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil, true
		}
		return []string{t}, true
	case []any:
		var out []string
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			if s != "" {
				out = append(out, s)
			}
		}
		return out, true
	default:
		return nil, false
	}
}

const mcpMaxKeys = 100

// mcpPathKeys are tool_input keys whose string value, for an MCP tool, names a filesystem path.
// Intentionally broad: over-inclusion is harmless (a non-path string won't match a blocked root)
// while a missed key skips a real one.
var mcpPathKeys = map[string]bool{
	"file_path": true, "filepath": true, "notebook_path": true, "path": true,
	"file": true, "filename": true, "target": true, "source": true,
	"destination": true, "dir": true, "directory": true, "uri": true,
}

// mcpPathCandidate reports whether an MCP argument value names a local filesystem path, reduced to
// it. A non-file URL scheme names no local path.
func mcpPathCandidate(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	const fileScheme = "file://"
	if strings.HasPrefix(s, fileScheme) {
		return strings.TrimPrefix(s, fileScheme), true
	}
	if strings.Contains(s, "://") {
		return "", false
	}
	return s, true
}

// writeContentKeys are tool_input keys whose string value is content being persisted to a file.
// A superset is scanned because exact names vary by Claude version; over-scanning a non-secret
// field is harmless, missing the real content key is not.
var writeContentKeys = []string{"content", "file_contents", "new_string", "new_source", "source"}

// WriteContents returns the content a write-style tool would persist, read from the event's
// resolved tool call.
func (e *HookEvent) WriteContents() ([]string, error) {
	return e.resolved().contents()
}

// SanitizedInput audit bounds. The walk is bounded so a pathological tool_input cannot turn the
// millisecond hook into a deep tree walk.
const (
	auditMaxDepth      = 6
	auditMaxKeys       = 64
	auditMaxElems      = 64
	auditMaxScalarLen  = 512
	auditMaxCommandLen = 8192
	auditMaxInputBytes = 16384
)

var auditStructuralKeys = map[string]bool{
	"file_path": true, "notebook_path": true, "path": true, "filepath": true,
	"file": true, "filename": true, "target": true, "destination": true,
	"dir": true, "directory": true, "pattern": true, "glob": true,
}

// auditBuiltinKeys are identifier keys kept verbatim only for built-in (non-MCP) tools. MCP
// free-text args stay byte-counted except "command", which is retained for every tool.
var auditBuiltinKeys = map[string]bool{
	"query": true, "url": true, "uri": true,
	"description": true, "subagent_type": true, "model": true,
	"cell_type": true, "cell_id": true, "edit_mode": true, "mode": true,
	"output_mode": true, "bash_id": true, "shell_id": true, "filter": true,
	"allowed_domains": true, "blocked_domains": true,
}

func structuralKey(k string, builtin bool) bool {
	return auditStructuralKeys[k] || (builtin && auditBuiltinKeys[k])
}

// SanitizedInput returns a compact, structural JSON summary of this event's tool_input for the
// audit log, or nil when there is nothing to record. Structural keys and any command key are kept
// verbatim; every other value is reduced to a byte count. It is best-effort and isolated from the
// verdict: it never returns an error and is bounded against a pathological input.
func (e *HookEvent) SanitizedInput() json.RawMessage {
	if len(e.ToolInput) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(e.ToolInput, &v); err != nil {
		return auditSizeMarker("_unparsed_bytes", len(e.ToolInput))
	}
	if v == nil {
		return nil
	}
	b, err := json.Marshal(sanitizeAuditValue(v, 0, false, classOf(e.ToolName) != toolMCP))
	if err != nil || len(b) > auditMaxInputBytes {
		return auditSizeMarker("_oversized_bytes", len(e.ToolInput))
	}
	return b
}

func auditSizeMarker(key string, n int) json.RawMessage {
	b, err := json.Marshal(map[string]int{key: n})
	if err != nil {
		return nil
	}
	return b
}

// sanitizeAuditValue recursively reduces a decoded JSON value to its structural audit summary,
// bounded by auditMaxDepth. keepStrings governs string values reached without key context (array
// elements): true only when the enclosing key was structural. Nested objects always re-decide
// per-key, so a content blob nested under a structural key is still byte-counted.
func sanitizeAuditValue(v any, depth int, keepStrings, builtin bool) any {
	if depth > auditMaxDepth {
		return "<…>"
	}
	switch t := v.(type) {
	case map[string]any:
		return sanitizeAuditMap(t, depth, builtin)
	case []any:
		return sanitizeAuditSlice(t, depth, keepStrings, builtin)
	case string:
		if keepStrings {
			return clampAuditScalar(t)
		}
		return fmt.Sprintf("<%d bytes>", len(t))
	default:
		return t
	}
}

func sanitizeAuditMap(m map[string]any, depth int, builtin bool) map[string]any {
	keys := slices.Sorted(maps.Keys(m))
	out := make(map[string]any, len(keys))
	for i, k := range keys {
		if i >= auditMaxKeys {
			out["_truncated_keys"] = len(keys) - auditMaxKeys
			break
		}
		val := m[k]
		if s, ok := val.(string); ok {
			switch {
			case k == "command":
				out[k] = clampAuditCommand(s)
			case structuralKey(k, builtin):
				out[k] = clampAuditScalar(s)
			default:
				out[k+"_bytes"] = len(s)
			}
			continue
		}
		out[k] = sanitizeAuditValue(val, depth+1, structuralKey(k, builtin), builtin)
	}
	return out
}

func sanitizeAuditSlice(s []any, depth int, keepStrings, builtin bool) []any {
	n := len(s)
	if n > auditMaxElems {
		n = auditMaxElems
	}
	out := make([]any, 0, n+1)
	for i := 0; i < n; i++ {
		out = append(out, sanitizeAuditValue(s[i], depth+1, keepStrings, builtin))
	}
	if len(s) > auditMaxElems {
		out = append(out, fmt.Sprintf("<%d more>", len(s)-auditMaxElems))
	}
	return out
}

func clampAuditScalar(s string) any {
	if len(s) <= auditMaxScalarLen {
		return s
	}
	return fmt.Sprintf("<%d bytes>", len(s))
}

func clampAuditCommand(s string) any {
	if len(s) <= auditMaxCommandLen {
		return s
	}
	return fmt.Sprintf("<%d bytes>", len(s))
}
