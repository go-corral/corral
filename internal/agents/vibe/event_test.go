package vibe_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-corral/corral/internal/agents/vibe"
	"github.com/go-corral/corral/internal/config"
	"github.com/go-corral/corral/internal/enforce"
	"github.com/go-corral/corral/internal/policy"
	"github.com/go-corral/corral/internal/sidecar"
)

type object = map[string]any

const (
	testHome = "/h/u"
	testCwd  = "/w/repo"
)

// toJSON leaves <, >, and & as they are, as Vibe's encoder does.
func toJSON(t *testing.T, v any) []byte {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// vibeEvent has the fields of a real payload. A nil value in change removes the field.
func vibeEvent(t *testing.T, name string, fields, change object) []byte {
	t.Helper()
	ev := object{
		"hook_event_name": name, "session_id": "s1", "transcript_path": "/t", "cwd": testCwd,
		"parent_session_id": nil,
	}
	maps.Copy(ev, fields)
	for k, v := range change {
		if v == nil {
			delete(ev, k)
			continue
		}
		ev[k] = v
	}
	return toJSON(t, ev)
}

func preTool(t *testing.T, tool string, input any, change object) []byte {
	t.Helper()
	return vibeEvent(t, "pre_tool", object{"tool_name": tool, "tool_call_id": "c1", "tool_input": input}, change)
}

// noLinks resolves each path to itself.
func noLinks(p string) (string, error) { return p, nil }

func parse(t *testing.T, data []byte) *policy.HookEvent {
	t.Helper()
	ev, err := policy.ParseEvent(data)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestDecodePreTool(t *testing.T) {
	file := func(path string) object { return object{"file_path": path} }
	for _, tt := range []struct {
		name, tool string
		input      object
		wantTool   string
		wantInput  object
		wantCwd    string
	}{
		{"bash", "file_system.bash", object{"command": "ls <a >b && c", "timeout": 120.0}, "Bash", object{"command": "ls <a >b && c", "timeout": 120.0}, testCwd},
		{"process", "process.start", object{"command": "ls", "env": object{"A": "b"}}, "Bash", object{"command": "ls", "env": object{"A": "b"}}, testCwd},
		{"process relative cwd", "process.start", object{"command": "ls", "cwd": " sub/x\x1f"}, "Bash", object{"command": "ls", "cwd": " sub/x\x1f"}, testCwd + "/sub/x"},
		{"process home cwd", "process.start", object{"command": "ls", "cwd": "~/.vibe"}, "Bash", object{"command": "ls", "cwd": "~/.vibe"}, testHome + "/.vibe"},
		{"process empty cwd", "process.start", object{"command": "ls", "cwd": " "}, "Bash", object{"command": "ls", "cwd": " "}, testCwd},
		{"read relative", "file_system.read_file", object{"file_path": "a.txt", "limit": 5.0}, "Read", object{"file_path": testCwd + "/a.txt", "limit": 5.0}, testCwd},
		{"read absolute", "file_system.read_file", file("/etc/hosts"), "Read", file("/etc/hosts"), testCwd},
		{"read home", "file_system.read_file", file("~"), "Read", file(testHome + "/"), testCwd},
		{"read under home", "file_system.read_file", file("~/x"), "Read", file(testHome + "/x"), testCwd},
		{"read dot home", "file_system.read_file", file("./~/x"), "Read", file(testHome + "/x"), testCwd},
		{"read dots and slashes home", "file_system.read_file", file(".//.///~/x"), "Read", file(testHome + "/x"), testCwd},
		{"read inner tilde", "file_system.read_file", file("a/~/x"), "Read", file(testCwd + "/a/~/x"), testCwd},
		{"read tilde after parent", "file_system.read_file", file("a/../~/x"), "Read", file(testCwd + "/~/x"), testCwd},
		{"read parent", "file_system.read_file", file("../x"), "Read", file("/w/x"), testCwd},
		{"read parent only", "file_system.read_file", file("/a/.."), "Read", file("/"), testCwd},
		{"read dots in a name", "file_system.read_file", file("a..b/..c"), "Read", file(testCwd + "/a..b/..c"), testCwd},
		{"write", "file_system.write_file", object{"file_path": "a.txt", "content": "<x>"}, "Write", object{"file_path": testCwd + "/a.txt", "content": "<x>"}, testCwd},
		{"write path key", "file_system.write_file", object{"path": "a.txt", "content": "x"}, "Write", object{"file_path": testCwd + "/a.txt", "content": "x"}, testCwd},
		{"edit", "file_system.edit", object{"file_path": " a.txt\u00a0\n", "old_string": "a", "new_string": "b"}, "Edit", object{"file_path": testCwd + "/a.txt", "old_string": "a", "new_string": "b"}, testCwd},
		{"edit home after trim", "file_system.edit", file(" ~/x"), "Edit", file(testHome + "/x"), testCwd},
		{"search and replace", "file_system.search_replace", file(" a.txt "), "Edit", file(testCwd + "/a.txt"), testCwd},
		{"mcp", "mcp_linear.create_issue", object{"path": "~x"}, "mcp__linear__create_issue", object{"path": "~x"}, testCwd},
		{"connector", "connector_drive.find", object{"q": "x"}, "mcp__connector_drive__find", object{"q": "x"}, testCwd},
		{"plugin", "plugin_linear_github.issue", object{"q": "x"}, "mcp__plugin_linear_github__issue", object{"q": "x"}, testCwd},
		{"unknown", "vibe.web_fetch", object{"url": "http://x/?a=1&b=2"}, "vibe.web_fetch", object{"url": "http://x/?a=1&b=2"}, testCwd},
		{"text for a process", "process.write", object{"processId": "p", "text": "rm -rf ~"}, "process.write", object{"processId": "p", "text": "rm -rf ~"}, testCwd},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := vibe.DecodePreTool(preTool(t, tt.tool, tt.input, nil), testHome, noLinks)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(got), `\u003`) || strings.Contains(string(got), `\u0026`) {
				t.Errorf("event is HTML-escaped: %s", got)
			}
			ev := parse(t, got)
			if ev.HookEventName != "PreToolUse" || ev.SessionID != "s1" || ev.ToolName != tt.wantTool || ev.Cwd != tt.wantCwd {
				t.Errorf("event = %s, want tool %s in %s", got, tt.wantTool, tt.wantCwd)
			}
			var input object
			if err := json.Unmarshal(ev.ToolInput, &input); err != nil {
				t.Fatal(err)
			}
			if g, w := string(toJSON(t, input)), string(toJSON(t, tt.wantInput)); g != w {
				t.Errorf("tool_input = %s, want %s", g, w)
			}
		})
	}
}

func TestDecodePreToolErrors(t *testing.T) {
	const read, start = "file_system.read_file", "process.start"
	for _, tt := range []struct {
		name, tool string
		input      any
		change     object
		want       string
	}{
		{"other event", read, object{"file_path": "a"}, object{"hook_event_name": "post_tool"}, "hook_event_name"},
		{"no event name", read, object{"file_path": "a"}, object{"hook_event_name": nil}, "hook_event_name"},
		{"no session", read, object{"file_path": "a"}, object{"session_id": nil}, "session_id"},
		{"no cwd", read, object{"file_path": "a"}, object{"cwd": nil}, "cwd"},
		{"relative cwd", "vibe.todo", object{}, object{"cwd": "repo"}, "session directory"},
		{"no tool name", read, object{"file_path": "a"}, object{"tool_name": nil}, "tool_name"},
		{"tool name type", read, object{"file_path": "a"}, object{"tool_name": 1}, "tool_name"},
		{"null input", "vibe.todo", nil, nil, "tool_input"},
		{"list input", "mcp_a.b", []string{"a"}, nil, "tool_input"},
		{"no input", "mcp_a.b", object{}, object{"tool_input": nil}, "tool_input"},

		{"no path", read, object{}, nil, "file_path"},
		{"path case", read, object{"File_Path": "a"}, nil, "file_path"},
		{"null path", read, object{"file_path": nil}, nil, "file_path"},
		{"path list", "file_system.write_file", object{"file_path": []string{"a"}}, nil, "file_path"},
		{"path key type", "file_system.edit", object{"path": 1}, nil, "path"},
		{"both path keys", read, object{"path": "a", "file_path": "b"}, nil, "both"},
		{"empty path", read, object{"file_path": ""}, nil, "empty"},
		{"blank edit path", "file_system.edit", object{"file_path": " "}, nil, "empty"},
		{"read whitespace before", read, object{"file_path": " ~/x"}, nil, "whitespace"},
		{"write whitespace after", "file_system.write_file", object{"file_path": "x\n"}, nil, "whitespace"},
		{"read separator", read, object{"file_path": "x\x1f"}, nil, "whitespace"},
		{"edit separator", "file_system.edit", object{"file_path": " \x1c~/x"}, nil, "whitespace"},
		{"named home", read, object{"file_path": "~name/x"}, nil, "named user"},
		{"named home after dot", "file_system.edit", object{"file_path": "./~name"}, nil, "named user"},

		{"no command", "file_system.bash", object{"Command": "ls"}, nil, "command"},
		{"command list", "file_system.bash", object{"command": []string{"ls"}}, nil, "command"},
		{"empty command", start, object{"command": ""}, nil, "command"},
		{"two commands", "file_system.bash", object{"command": "ls", "Command": "x"}, nil, "two spellings"},
		{"null process cwd", start, object{"command": "ls", "cwd": nil}, nil, "cwd"},
		{"process cwd type", start, object{"command": "ls", "cwd": 1}, nil, "cwd"},
		{"named process cwd", start, object{"command": "ls", "cwd": "~name"}, nil, "named user"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := vibe.DecodePreTool(preTool(t, tt.tool, tt.input, tt.change), testHome, noLinks)
			if err == nil || got != nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %s, %v; want an error that names %q", got, err, tt.want)
			}
		})
	}
	for _, data := range []string{"", "null", "[]", "{", `{"a":1} x`} {
		if got, err := vibe.DecodePreTool([]byte(data), testHome, noLinks); err == nil {
			t.Errorf("payload %q gave %s, want an error", data, got)
		}
	}
	if _, err := vibe.DecodePreTool(preTool(t, read, object{"file_path": "~/x"}, nil), "", noLinks); err == nil {
		t.Error("an empty home directory gave no error")
	}
}

func TestDecodeErrorsHoldNoValue(t *testing.T) {
	const value = "private-value"
	for _, input := range []object{
		{"file_path": " " + value},
		{"file_path": "~" + value},
		{"file_path": value + "/../x"},
		{"file_path": []string{value}},
	} {
		_, err := vibe.DecodePreTool(preTool(t, "file_system.read_file", input, nil), testHome,
			func(p string) (string, error) { return "", errors.New(p) })
		if err == nil || strings.Contains(err.Error(), value) {
			t.Errorf("%v: err = %v, want an error without the value", input, err)
		}
	}
}

// policyDirs has a home with an always-blocked directory, a repository, and symlinks in it.
func policyDirs(t *testing.T) (home, repo string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, repo = filepath.Join(root, "home"), filepath.Join(root, "repo")
	for _, d := range []string{home + "/.ssh/keys", home + "/.vibe/skills", repo + "/sub"} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"keys":    home + "/.ssh/keys",
		"skills":  home + "/.vibe/skills",
		"dangle":  home + "/.ssh/gone",
		"near":    "gone",
		"loop":    "loop",
		"sublink": "sub",
	} {
		if err := os.Symlink(target, filepath.Join(repo, link)); err != nil {
			t.Fatal(err)
		}
	}
	return home, repo
}

func TestDecodePreToolSymlinks(t *testing.T) {
	home, repo := policyDirs(t)
	for _, tt := range []struct{ name, path, want string }{
		{"parent of a link target", "keys/../id_rsa", home + "/.ssh/id_rsa"},
		{"link after the last parent stays", "keys/../../../repo/sublink", repo + "/sublink"},
		{"no parent segment", "keys/id", repo + "/keys/id"},
		{"missing directory", "none/deeper/../x", repo + "/none/x"},
		{"directory", "sub/../x", repo + "/x"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := vibe.DecodePreTool(preTool(t, "file_system.read_file", object{"file_path": tt.path}, object{"cwd": repo}), home, filepath.EvalSymlinks)
			if err != nil {
				t.Fatal(err)
			}
			var input struct {
				FilePath string `json:"file_path"`
			}
			if err := json.Unmarshal(parse(t, got).ToolInput, &input); err != nil {
				t.Fatal(err)
			}
			if input.FilePath != tt.want {
				t.Errorf("file_path = %s, want %s", input.FilePath, tt.want)
			}
		})
	}
	for _, link := range []string{"dangle", "near", "loop"} {
		if got, err := vibe.DecodePreTool(preTool(t, "file_system.read_file", object{"file_path": link + "/../x"}, object{"cwd": repo}), home, filepath.EvalSymlinks); err == nil {
			t.Errorf("%s: got %s, want an error", link, got)
		}
		if got, err := vibe.DecodePreTool(preTool(t, "process.start", object{"command": "ls", "cwd": link}, object{"cwd": repo}), home, filepath.EvalSymlinks); err == nil {
			t.Errorf("%s as cwd: got %s, want an error", link, got)
		}
	}
}

func TestDecodePreToolUnreadableDirectory(t *testing.T) {
	denied := func(p string) (string, error) {
		return "", &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrPermission}
	}
	if got, err := vibe.DecodePreTool(preTool(t, "file_system.read_file", object{"file_path": "a/../x"}, nil), testHome, denied); err == nil {
		t.Errorf("got %s, want an error", got)
	}
}

// TestDecodedEventsMeetTheSameRules compares the answer to a Vibe event with the answer to the
// Claude Code event for the path that Vibe opens.
func TestDecodedEventsMeetTheSameRules(t *testing.T) {
	home, repo := policyDirs(t)
	cfg, _, err := config.Load(config.LoadOptions{Home: home, ProjectDir: repo})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Agent = "vibe"
	in := enforce.Inputs{
		Config: cfg, Home: home, Env: map[string]string{"HOME": home}, WorkDir: repo,
		AuditPath: filepath.Join(home, "audit.jsonl"),
	}
	answer := func(event []byte) string {
		t.Helper()
		resp := enforce.Evaluate(in, sidecar.Request{Type: sidecar.EventPreToolUse, Decision: sidecar.DecisionJSON}, event)
		if resp.Error != "" || resp.Code != policy.ExitAllow {
			t.Fatalf("evaluate: %+v", resp)
		}
		return resp.Stdout
	}
	credential := "ghp_" + strings.Repeat("A1b2", 9)
	for _, tt := range []struct {
		name, tool string
		input      object
		claudeTool string
		claude     object
		cwd, rule  string
	}{
		{"home path", "file_system.read_file", object{"file_path": "~/.ssh/id_rsa"}, "Read", object{"file_path": home + "/.ssh/id_rsa"}, repo, "always-blocked"},
		{"path behind a link", "file_system.read_file", object{"file_path": "keys/../notes"}, "Read", object{"file_path": home + "/.ssh/notes"}, repo, "always-blocked"},
		{"hooks file behind a link", "file_system.write_file", object{"file_path": "skills/../hooks.toml", "content": "x"}, "Write", object{"file_path": home + "/.vibe/hooks.toml", "content": "x"}, repo, "[hook:"},
		{"corral config", "file_system.edit", object{"file_path": " .corral.yml ", "old_string": "a", "new_string": "b"}, "Edit", object{"file_path": repo + "/.corral.yml", "old_string": "a", "new_string": "b"}, repo, "[hook:"},
		{"command", "file_system.bash", object{"command": "cat ~/.ssh/id_rsa"}, "Bash", object{"command": "cat ~/.ssh/id_rsa"}, repo, "[hook:"},
		{"process command", "process.start", object{"command": "rm -rf ~"}, "Bash", object{"command": "rm -rf ~"}, repo, "[hook:bash]"},
		{"process directory", "process.start", object{"command": "echo x > hooks.toml", "cwd": "~/.vibe"}, "Bash", object{"command": "echo x > hooks.toml"}, home + "/.vibe", "[hook:"},
		{"process directory behind a link", "process.start", object{"command": "echo x > ../hooks.toml", "cwd": "skills"}, "Bash", object{"command": "echo x > ../hooks.toml"}, home + "/.vibe/skills", "[hook:"},
		{"mcp argument", "mcp_linear.create_issue", object{"text": credential}, "mcp__linear__create_issue", object{"text": credential}, repo, "[hook:secret-scan]"},
		{"plugin argument", "plugin_linear_github.issue", object{"text": credential}, "mcp__plugin_linear_github__issue", object{"text": credential}, repo, "[hook:secret-scan]"},
		{"written content", "file_system.write_file", object{"file_path": "a", "content": credential}, "Write", object{"file_path": repo + "/a", "content": credential}, repo, "[hook:secret-scan]"},
		{"allowed read", "file_system.read_file", object{"file_path": "a.txt"}, "Read", object{"file_path": repo + "/a.txt"}, repo, ""},
		{"allowed command", "file_system.bash", object{"command": "ls"}, "Bash", object{"command": "ls"}, repo, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			decoded, err := vibe.DecodePreTool(preTool(t, tt.tool, tt.input, object{"cwd": repo}), home, filepath.EvalSymlinks)
			if err != nil {
				t.Fatal(err)
			}
			got := answer(decoded)
			want := answer(toJSON(t, object{
				"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": tt.cwd,
				"tool_name": tt.claudeTool, "tool_input": tt.claude,
			}))
			if got != want {
				t.Errorf("Vibe answer = %s\nClaude Code answer = %s", got, want)
			}
			if !strings.Contains(got, tt.rule) || (tt.rule == "" && got != "") {
				t.Errorf("answer = %q, want rule %q", got, tt.rule)
			}
		})
	}
}

func postTool(t *testing.T, tool string, text, output any, change object) []byte {
	t.Helper()
	return vibeEvent(t, "post_tool", object{
		"tool_name": tool, "tool_call_id": "c1", "tool_input": object{}, "tool_status": "success",
		"tool_output_text": text, "tool_output": output, "tool_error": nil, "duration_ms": 1,
	}, change)
}

func TestDecodePostTool(t *testing.T) {
	for _, tt := range []struct {
		name, tool string
		output     any
		wantTool   string
		want       string
	}{
		{"object", "file_system.bash", object{"stdout": "<x>"}, "Bash", `["a <b>",{"stdout":"<x>"}]`},
		{"string", "skill.read", "s", "skill.read", `["a <b>","s"]`},
		{"null", "mcp_a.b", nil, "mcp__a__b", `["a <b>"]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, scan, err := vibe.DecodePostTool(postTool(t, tt.tool, "a <b>", tt.output, nil))
			if err != nil || !scan {
				t.Fatalf("scan = %v, err = %v", scan, err)
			}
			ev := parse(t, got)
			if ev.HookEventName != "PostToolUse" || ev.ToolName != tt.wantTool || string(ev.ResponseBytes()) != tt.want {
				t.Errorf("event = %s, want tool %s with %s", got, tt.wantTool, tt.want)
			}
		})
	}
	for _, tool := range []string{"file_system.read_file", "file_system.write_file", "file_system.edit", "file_system.search_replace"} {
		if got, scan, err := vibe.DecodePostTool(postTool(t, tool, "a", nil, nil)); got != nil || scan || err != nil {
			t.Errorf("%s = %s, %v, %v; want no scan", tool, got, scan, err)
		}
	}
	for name, change := range map[string]object{
		"other event":  {"hook_event_name": "pre_tool"},
		"no tool name": {"tool_name": nil},
		"no text":      {"tool_output_text": nil},
		"text type":    {"tool_output_text": 1},
		"no output":    {"tool_output": nil},
	} {
		if got, scan, err := vibe.DecodePostTool(postTool(t, "file_system.bash", "a", object{}, change)); err == nil || !scan {
			t.Errorf("%s: got %s, %v, %v; want an error and a scan", name, got, scan, err)
		}
	}
}

func TestDecodePreAgent(t *testing.T) {
	fields := object{"agent_name": "default", "turn_id": "t", "input_kind": "user", "prompt": "a & b"}
	for _, kind := range []string{"user", "context"} {
		got, gotKind, err := vibe.DecodePreAgent(vibeEvent(t, "pre_agent", fields, object{"input_kind": kind}))
		if err != nil || gotKind != kind {
			t.Fatalf("kind = %q, err = %v, want %q", gotKind, err, kind)
		}
		if ev := parse(t, got); ev.HookEventName != "UserPromptSubmit" || ev.Prompt != "a & b" || ev.SessionID != "s1" {
			t.Errorf("event = %s", got)
		}
	}
	for name, change := range map[string]object{
		"other event":  {"hook_event_name": "pre_tool"},
		"no kind":      {"input_kind": nil},
		"unknown kind": {"input_kind": "x"},
		"no prompt":    {"prompt": nil},
		"prompt type":  {"prompt": []string{"a"}},
	} {
		if got, _, err := vibe.DecodePreAgent(vibeEvent(t, "pre_agent", fields, change)); err == nil {
			t.Errorf("%s: got %s, want an error", name, got)
		}
	}
}
