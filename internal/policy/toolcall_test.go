package policy

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
)

// TestToolCallResolution maps a tool name and tool_input to the resolved class, paths, write
// contents, command and glob candidates. Every value is asserted for every row, so a row also shows
// which values a shape leaves untouched: a wrong type at one key errors only the value that reads
// that key.
func TestToolCallResolution(t *testing.T) {
	tests := []struct {
		name        string
		tool        string
		input       string
		class       toolClass
		paths       []string
		pathsErr    bool
		contents    []string
		contentsErr bool
		command     string
		commandErr  bool
		glob        []string
		globErr     bool
	}{
		// --- class ---
		{"Bash is other", "Bash", `{"command":"ls"}`, toolOther, nil, false, nil, false, "ls", false, nil, false},
		{"WebFetch is other", "WebFetch", `{"url":"https://example.com"}`, toolOther, nil, false, nil, false, "", false, nil, false},
		{"an unmapped tool is other", "opencode_bash", `{"command":"ls"}`, toolOther, nil, false, nil, false, "ls", false, nil, false},
		{"Read is read", "Read", `{"file_path":"/a"}`, toolRead, []string{"/a"}, false, nil, false, "", false, nil, false},
		{"Edit is write", "Edit", `{"file_path":"/a"}`, toolWrite, []string{"/a"}, false, nil, false, "", false, nil, false},
		{"Grep is search", "Grep", `{"pattern":"x"}`, toolSearch, nil, false, nil, false, "", false, []string{"x"}, false},
		{"an mcp name is mcp", "mcp__fs__read", `{"path":"/a"}`, toolMCP, []string{"/a"}, false, nil, false, "", false, []string{"/a"}, false},

		// --- paths of a built-in tool ---
		{"no tool_input", "Read", ``, toolRead, nil, false, nil, false, "", false, nil, false},
		{"null tool_input", "Read", `null`, toolRead, nil, false, nil, false, "", false, nil, false},
		{"file_path", "Read", `{"file_path":"/a/b"}`, toolRead, []string{"/a/b"}, false, nil, false, "", false, nil, false},
		{"a list of path strings is extracted", "Read", `{"file_path":["/home/u/.ssh/id_rsa","/tmp/x"]}`, toolRead, []string{"/home/u/.ssh/id_rsa", "/tmp/x"}, false, nil, false, "", false, nil, false},
		{"edits file paths", "MultiEdit", `{"edits":[{"file_path":"/path/one","old_string":"a","new_string":"b"},{"file_path":"/path/two","old_string":"c","new_string":"d"}]}`, toolWrite, []string{"/path/one", "/path/two"}, false, []string{"b", "d"}, false, "", false, nil, false},
		{"a string tool_input errors", "Read", `"string"`, toolRead, nil, true, nil, true, "", true, nil, true},
		{"a number tool_input errors", "Read", `123`, toolRead, nil, true, nil, true, "", true, nil, true},
		{"an array tool_input errors", "Read", `[1,2]`, toolRead, nil, true, nil, true, "", true, nil, true},
		{"a bool tool_input errors", "Read", `true`, toolRead, nil, true, nil, true, "", true, nil, true},
		{"a number file_path errors", "Read", `{"file_path":123}`, toolRead, nil, true, nil, false, "", false, nil, false},
		{"a bool file_path errors", "Read", `{"file_path":true}`, toolRead, nil, true, nil, false, "", false, nil, false},
		{"an object file_path errors", "Read", `{"file_path":{"v":"/home/u/.ssh/id_rsa"}}`, toolRead, nil, true, nil, false, "", false, nil, false},
		{"a mixed path list errors", "Read", `{"file_path":["/tmp/x",123]}`, toolRead, nil, true, nil, false, "", false, nil, false},
		{"a number path errors", "Glob", `{"path":123}`, toolSearch, nil, true, nil, false, "", false, nil, true},
		{"an object notebook_path errors", "NotebookEdit", `{"notebook_path":{}}`, toolWrite, nil, true, nil, false, "", false, nil, false},

		// --- write contents ---
		{"list-wrapped content", "Write", `{"content":["secret-marker-1"]}`, toolWrite, nil, false, []string{"secret-marker-1"}, false, "", false, nil, false},
		{"jupyter source lines", "NotebookEdit", `{"source":["line one\n","secret-marker-2"]}`, toolWrite, nil, false, []string{"line one\n", "secret-marker-2"}, false, "", false, nil, false},
		{"nested object content is JSON-encoded", "Write", `{"content":{"nested":"secret-marker-3"}}`, toolWrite, nil, false, []string{`{"nested":"secret-marker-3"}`}, false, "", false, nil, false},
		{"edits new_string list", "MultiEdit", `{"edits":[{"new_string":["secret-marker-4"]}]}`, toolWrite, nil, false, []string{"secret-marker-4"}, false, "", false, nil, false},

		// --- command ---
		{"command", "Bash", `{"command":"ls -la"}`, toolOther, nil, false, nil, false, "ls -la", false, nil, false},
		{"an empty command resolves to none", "Bash", `{"command":""}`, toolOther, nil, false, nil, false, "", false, nil, false},
		{"a capitalized Command key resolves", "Bash", `{"Command":"ls"}`, toolOther, nil, false, nil, false, "ls", false, nil, false},
		{"a command on Read resolves", "Read", `{"command":"ls","file_path":"/a"}`, toolRead, []string{"/a"}, false, nil, false, "ls", false, nil, false},
		{"a number command errors", "Bash", `{"command":123}`, toolOther, nil, false, nil, false, "", true, nil, false},

		// --- glob candidates ---
		{"pattern", "Glob", `{"pattern":"*.go"}`, toolSearch, nil, false, nil, false, "", false, []string{"*.go"}, false},
		{"path and pattern with their join", "Glob", `{"pattern":"*","path":"/home/u/.ssh"}`, toolSearch, []string{"/home/u/.ssh"}, false, nil, false, "", false, []string{"*", "/home/u/.ssh", filepath.Join("/home/u/.ssh", "*")}, false},
		{"grep glob filter with its join", "Grep", `{"pattern":"x","path":"/p","glob":"*.md"}`, toolSearch, []string{"/p"}, false, nil, false, "", false, []string{"x", "*.md", "/p", filepath.Join("/p", "x"), filepath.Join("/p", "*.md")}, false},
		{"a number pattern errors", "Glob", `{"pattern":123}`, toolSearch, nil, false, nil, false, "", false, nil, true},
		{"a wrong type at pattern does not error the command", "Bash", `{"command":"ls","pattern":123}`, toolOther, nil, false, nil, false, "ls", false, nil, true},

		// --- paths of an MCP tool: lenient, because there is no schema ---
		{"mcp string input is not an error", "mcp__server__tool", `"a string"`, toolMCP, nil, false, nil, true, "", true, nil, true},
		{"mcp number input is not an error", "mcp__server__tool", `123`, toolMCP, nil, false, nil, true, "", true, nil, true},
		{"mcp array input is not an error", "mcp__server__tool", `[1,2]`, toolMCP, nil, false, nil, true, "", true, nil, true},
		{"mcp bool input is not an error", "mcp__server__tool", `true`, toolMCP, nil, false, nil, true, "", true, nil, true},
		{"mcp null input is not an error", "mcp__server__tool", `null`, toolMCP, nil, false, nil, false, "", false, nil, false},
		{"mcp top-level path key", "mcp__fs__read", `{"path":"/etc/passwd"}`, toolMCP, []string{"/etc/passwd"}, false, nil, false, "", false, []string{"/etc/passwd"}, false},
		{"mcp path key nested one level", "mcp__fs__read", `{"params":{"file":"/a/b"}}`, toolMCP, []string{"/a/b"}, false, nil, false, "", false, nil, false},
		{"mcp file uri is reduced to its path", "mcp__fs__read", `{"uri":"file:///etc/shadow"}`, toolMCP, []string{"/etc/shadow"}, false, nil, false, "", false, nil, false},
		{"mcp string array", "mcp__fs__read", `{"target":["/x","/y"]}`, toolMCP, []string{"/x", "/y"}, false, nil, false, "", false, nil, false},
		{"mcp skips an http url", "mcp__web__fetch", `{"path":"https://example.com/x"}`, toolMCP, nil, false, nil, false, "", false, []string{"https://example.com/x"}, false},
		{"mcp skips a non-path key", "mcp__web__fetch", `{"url":"/etc/passwd"}`, toolMCP, nil, false, nil, false, "", false, nil, false},
		{"mcp skips free text", "mcp__chat__send", `{"query":"/etc/shadow"}`, toolMCP, nil, false, nil, false, "", false, nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := &HookEvent{ToolName: tt.tool, ToolInput: json.RawMessage(tt.input)}
			call := newToolCall(ev)

			if call.class != tt.class {
				t.Errorf("class = %v, want %v", call.class, tt.class)
			}
			checkResolved(t, "paths", call.paths, tt.paths, tt.pathsErr)
			checkResolved(t, "contents", call.contents, tt.contents, tt.contentsErr)
			checkResolved(t, "glob", func() ([]string, error) {
				candidates, err := call.glob()
				var texts []string
				for _, c := range candidates {
					texts = append(texts, c.text)
				}
				return texts, err
			}, tt.glob, tt.globErr)

			got, err := call.command()
			if (err != nil) != tt.commandErr {
				t.Errorf("command error = %v, wantErr = %v", err, tt.commandErr)
			}
			if err == nil && got != tt.command {
				t.Errorf("command = %q, want %q", got, tt.command)
			}
		})
	}
}

// TestCanonicalizeOncePerEvent counts the EvalSymlinks calls one engine evaluation causes. Each
// distinct event path is resolved once, however many rules reach it, and a path named by two edits
// is resolved once.
func TestCanonicalizeOncePerEvent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event *HookEvent
		want  []string
	}{
		{
			name:  "Read of one path",
			event: readEvent(t, "Read", map[string]any{"file_path": "/work/a.txt"}, "/"),
			want:  []string{"/work/a.txt"},
		},
		{
			name: "MultiEdit naming one path twice",
			event: readEvent(t, "MultiEdit", map[string]any{"edits": []any{
				map[string]any{"file_path": "/work/a.txt", "new_string": "x"},
				map[string]any{"file_path": "/work/a.txt", "new_string": "y"},
			}}, "/"),
			want: []string{"/work/a.txt"},
		},
		{
			name:  "Grep with a path and a pattern",
			event: readEvent(t, "Grep", map[string]any{"pattern": "*.go", "path": "/work"}, "/"),
			want:  []string{"/work"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := &countingFS{inner: fakeFS{}}
			tc.event.fsys = fsys
			if _, err := newTestEngine().Evaluate(tc.event); err != nil {
				t.Fatal(err)
			}
			during := fsys.evalSymlinks
			// The baseline is one CanonicalizeIn per distinct path, counted on the same filesystem.
			fsys.evalSymlinks = 0
			for _, p := range tc.want {
				if _, err := CanonicalizeIn(fsys, p, "/"); err != nil {
					t.Fatal(err)
				}
			}
			if during != fsys.evalSymlinks {
				t.Errorf("EvalSymlinks calls during the evaluation = %d, want %d", during, fsys.evalSymlinks)
			}
		})
	}
}

// newTestEngine builds the rule set that a corral session enforces, in enforcement order.
func newTestEngine() *Engine {
	return NewEngine(
		&BlockedPathRule{RuleName: "always-blocked", Roots: []string{"/home/u/.ssh"}},
		&BlockedPathRule{RuleName: "blocked-path", Roots: []string{"/etc"}},
		&AIIgnoreRule{Root: "/work", Patterns: []string{"vendor/"}},
		&BashRule{},
		&PathPatternRule{},
		&SecretScanRule{},
	)
}

// countingFS is a fakeFS that counts EvalSymlinks calls.
type countingFS struct {
	inner        FS
	evalSymlinks int
}

func (c *countingFS) EvalSymlinks(p string) (string, error) {
	c.evalSymlinks++
	return c.inner.EvalSymlinks(p)
}

func (c *countingFS) ReadRegular(p string, limit int64) ([]byte, bool, error) {
	return c.inner.ReadRegular(p, limit)
}

// checkResolved compares one resolved value against the row's expectation.
func checkResolved(t *testing.T, name string, got func() ([]string, error), want []string, wantErr bool) {
	t.Helper()
	v, err := got()
	if wantErr {
		if err == nil {
			t.Errorf("%s = %v, want an error (fail closed)", name, v)
		}
		return
	}
	if err != nil {
		t.Errorf("%s: unexpected error %v", name, err)
		return
	}
	if !slices.Equal(v, want) {
		t.Errorf("%s = %v, want %v", name, v, want)
	}
}
