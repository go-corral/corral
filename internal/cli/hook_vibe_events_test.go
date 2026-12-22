package cli

import (
	"encoding/json"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/go-corral/corral/internal/audit"
	"github.com/go-corral/corral/internal/policy"
	"github.com/go-corral/corral/internal/sandbox"
	"github.com/go-corral/corral/internal/sidecar"
)

type fields = map[string]any

const (
	withheldSecret = "output withheld by corral policy [hook:response-secret]"
	withheldFailed = "output withheld by corral policy [hook:fail-closed]"
)

func vibeEvent(t *testing.T, name string, extra fields) string {
	t.Helper()
	ev := fields{"hook_event_name": name, "session_id": "s1", "transcript_path": "/t", "cwd": "/", "parent_session_id": nil}
	maps.Copy(ev, extra)
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func vibePre(t *testing.T, cwd, tool string, input fields) string {
	t.Helper()
	return vibeEvent(t, "pre_tool", fields{"cwd": cwd, "tool_name": tool, "tool_call_id": "c", "tool_input": input})
}

func vibePost(t *testing.T, tool, text string, output any) string {
	t.Helper()
	return vibeEvent(t, "post_tool", fields{
		"tool_name": tool, "tool_call_id": "c", "tool_input": fields{}, "tool_status": "success",
		"tool_output_text": text, "tool_output": output, "tool_error": nil, "duration_ms": 1,
	})
}

// vibePrompt puts the text where Vibe does: in context, with an empty prompt, for an input that no
// person sent.
func vibePrompt(t *testing.T, kind, text string) string {
	t.Helper()
	ev := fields{"agent_name": "default", "turn_id": "t", "input_kind": kind, "prompt": text}
	if kind == "context" {
		ev["prompt"], ev["context"] = "", text
	}
	return vibeEvent(t, "pre_agent", ev)
}

// runHook runs cmdHook with the event on stdin and resets the selected agent after the test.
func runHook(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	t.Cleanup(func() { hookAgent = claudeHooks })
	stderr = captureStderr(t, func() {
		stdout = captureStdout(t, func() {
			withStdin(t, stdin, func() { code = cmdHook(args) })
		})
	})
	return code, stdout, stderr
}

// vibeDeny returns the reason of a Vibe deny.
func vibeDeny(t *testing.T, stdout string) string {
	t.Helper()
	var answer map[string]string
	if err := json.Unmarshal([]byte(stdout), &answer); err != nil || len(answer) != 2 || answer["decision"] != "deny" {
		t.Fatalf("stdout = %q, want a Vibe deny (err %v)", stdout, err)
	}
	return answer["reason"]
}

// vibeProject creates a home with a project in it and isolates the config there.
func vibeProject(t *testing.T, yml string) (home, proj string) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proj = filepath.Join(home, "proj")
	for _, d := range []string{proj, filepath.Join(home, ".vibe", "skills"), filepath.Join(home, "tmp")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if yml != "" {
		writeCorralYML(t, proj, yml)
	}
	isolateConfigEnv(t, home, proj)
	t.Setenv("TMPDIR", filepath.Join(home, "tmp"))
	bareSession(t)
	return home, proj
}

// inEachSession runs fn in a bare session and in a session with a sidecar that `corral run vibe`
// would start.
func inEachSession(t *testing.T, fn func(t *testing.T)) {
	t.Helper()
	t.Run("bare", fn)
	t.Run("sidecar", func(t *testing.T) {
		in, err := localEngineInputs()
		if err != nil {
			t.Fatal(err)
		}
		in.Config.Agent = "vibe"
		serveTestSidecar(t, in)
		fn(t)
	})
}

func deadSidecar(t *testing.T) {
	t.Helper()
	t.Setenv(sandbox.SandboxEnvVar, "1")
	t.Setenv(sandbox.SidecarSocketEnvVar, filepath.Join(t.TempDir(), "sock"))
}

func TestHookAgentFlag(t *testing.T) {
	vibeProject(t, "")
	for event := range hookDispatch {
		for _, args := range [][]string{{"--agent", "nope"}, {"--agent=claude"}, {"-agent", ""}, {"--agent"}, {"--agent", "vibe", "--agent", "nope"}} {
			code, stdout, stderr := runHook(t, "{}", append([]string{event}, args...)...)
			if code != policy.ExitBlock || stdout != "" || !strings.Contains(stderr, "bad hook arguments") {
				t.Errorf("%s %v: exit %d, stdout %q, stderr %q; want a bad-arguments block", event, args, code, stdout, stderr)
			}
		}
	}
	for _, args := range [][]string{{"--agent", "vibe"}, {"--agent=vibe"}, {"--decision", "json", "--agent", "vibe"}} {
		ev := vibePre(t, "/", "file_system.bash", fields{"command": "ls"})
		if code, stdout, stderr := runHook(t, ev, append([]string{"pre-tool-use"}, args...)...); code != policy.ExitAllow || stdout != "" || stderr != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want an allow", args, code, stdout, stderr)
		}
	}
	if code, _, stderr := runHook(t, "{}", "pre-tool-use", "--agent", "vibe", "--block-path", "/x"); code != policy.ExitBlock || !strings.Contains(stderr, "bad hook arguments") {
		t.Errorf("removed flag: exit %d, stderr %q", code, stderr)
	}
}

func TestVibePreToolUse(t *testing.T) {
	home, proj := vibeProject(t, "")
	outside := filepath.Join(home, "outside")
	if err := os.MkdirAll(filepath.Join(outside, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"link": filepath.Join(outside, "sub"), "skills": filepath.Join(home, ".vibe", "skills")} {
		if err := os.Symlink(target, filepath.Join(proj, link)); err != nil {
			t.Fatal(err)
		}
	}
	// claude is the same call in Claude Code's format. Empty means that the call is allowed.
	claude := func(cwd, tool string, input fields) string {
		b, err := json.Marshal(fields{"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": cwd, "tool_name": tool, "tool_input": input})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, tt := range []struct {
		name, tool string
		input      fields
		claude     string
		rule       string
	}{
		{"shell command", "file_system.bash", fields{"command": "cat ~/.ssh/id_rsa"}, claude(proj, "Bash", fields{"command": "cat ~/.ssh/id_rsa"}), ""},
		{"background process", "process.start", fields{"command": "rm -rf ~"}, claude(proj, "Bash", fields{"command": "rm -rf ~"}), "bash"},
		{"process directory", "process.start", fields{"command": "echo x > hooks.toml", "cwd": "~/.vibe"}, claude(home+"/.vibe", "Bash", fields{"command": "echo x > hooks.toml"}), ""},
		{"home path", "file_system.read_file", fields{"file_path": "~/.ssh/id_rsa"}, claude(proj, "Read", fields{"file_path": home + "/.ssh/id_rsa"}), "always-blocked"},
		{"edit path with a space", "file_system.edit", fields{"file_path": " .corral.yml", "old_string": "a", "new_string": "b"}, claude(proj, "Edit", fields{"file_path": proj + "/.corral.yml"}), ""},
		{"parent after a symlink", "file_system.read_file", fields{"file_path": "link/../a.pem"}, claude(proj, "Read", fields{"file_path": outside + "/a.pem"}), ""},
		{"hooks file after a symlink", "file_system.write_file", fields{"file_path": "skills/../hooks.toml", "content": "x"}, claude(proj, "Write", fields{"file_path": home + "/.vibe/hooks.toml", "content": "x"}), ""},
		{"mcp credential", "mcp_linear.create_issue", fields{"text": promptAWSKey}, claude(proj, "mcp__linear__create_issue", fields{"text": promptAWSKey}), "secret-scan"},
		{"plugin credential", "plugin_linear_github.issue", fields{"text": promptAWSKey}, claude(proj, "mcp__plugin_linear_github__issue", fields{"text": promptAWSKey}), "secret-scan"},
		{"allowed command", "file_system.bash", fields{"command": "ls"}, "", ""},
		{"allowed read", "file_system.read_file", fields{"file_path": "a.txt"}, "", ""},
		{"text to a process", "process.write", fields{"processId": "p", "text": "rm -rf ~"}, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inEachSession(t, func(t *testing.T) {
				code, stdout, stderr := runHook(t, vibePre(t, proj, tt.tool, tt.input), "pre-tool-use", "--agent", "vibe")
				if code != policy.ExitAllow || stderr != "" {
					t.Fatalf("exit %d, stderr %q", code, stderr)
				}
				if tt.claude == "" {
					if stdout != "" {
						t.Errorf("stdout = %q, want an allow", stdout)
					}
					return
				}
				_, claudeOut, _ := runHook(t, tt.claude, "pre-tool-use")
				var want struct {
					HookSpecificOutput struct {
						PermissionDecisionReason string `json:"permissionDecisionReason"`
					} `json:"hookSpecificOutput"`
				}
				if err := json.Unmarshal([]byte(claudeOut), &want); err != nil {
					t.Fatalf("Claude Code answer %q: %v", claudeOut, err)
				}
				got := vibeDeny(t, stdout)
				if got != want.HookSpecificOutput.PermissionDecisionReason || !strings.Contains(got, "[hook:"+tt.rule) {
					t.Errorf("reason = %q\nwant     %q with rule %q", got, want.HookSpecificOutput.PermissionDecisionReason, tt.rule)
				}
			})
		})
	}
}

func TestVibePreToolUseExitCodeDecision(t *testing.T) {
	_, proj := vibeProject(t, "")
	inEachSession(t, func(t *testing.T) {
		code, stdout, stderr := runHook(t, vibePre(t, proj, "process.start", fields{"command": "rm -rf ~"}), "pre-tool-use", "--decision", "exit2", "--agent", "vibe")
		if code != policy.ExitBlock || stdout != "" || !strings.Contains(stderr, "[hook:bash]") {
			t.Errorf("exit %d, stdout %q, stderr %q; want an exit-code deny", code, stdout, stderr)
		}
	})
}

func TestVibePreToolUseExemptions(t *testing.T) {
	home, proj := vibeProject(t, "policy:\n  pathPattern:\n    skipPaths: [\".\"]\n  secretScan:\n    skipPaths: [testdata]\n")
	if err := os.MkdirAll(filepath.Join(proj, "testdata"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "testdata", "key.txt"), []byte(promptAWSKey), 0o600); err != nil {
		t.Fatal(err)
	}
	inEachSession(t, func(t *testing.T) {
		for path, deny := range map[string]bool{
			"testdata/a.pem": false, "testdata/key.txt": false,
			"~/keys/a.pem": true, "../keys/a.pem": true, home + "/keys/a.pem": true,
		} {
			_, stdout, _ := runHook(t, vibePre(t, proj, "file_system.read_file", fields{"file_path": path}), "pre-tool-use", "--agent", "vibe")
			if got := stdout != ""; got != deny {
				t.Errorf("%s: stdout = %q, want deny %v", path, stdout, deny)
			}
		}
		read := vibePost(t, "file_system.read_file", "content: "+promptAWSKey, fields{"content": promptAWSKey})
		if code, stdout, _ := runHook(t, read, "post-tool-use", "--agent", "vibe"); code != policy.ExitAllow || stdout != "" {
			t.Errorf("file output: exit %d, stdout %q, want it unchanged", code, stdout)
		}
	})
}

// The sidecar gets the event in the policy's format, and its reason reaches Vibe.
func TestVibeEventReachesSidecarTranslated(t *testing.T) {
	const answer = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"no <x>"}}` + "\n"
	var got *policy.HookEvent
	serveHandler(t, func(_ sidecar.Request, payload []byte, _ policy.FS) sidecar.Response {
		got, _ = policy.ParseEvent(payload)
		return sidecar.Response{Stdout: answer}
	})
	code, stdout, _ := runHook(t, vibePre(t, "/w", "file_system.read_file", fields{"file_path": "a"}), "pre-tool-use", "--agent", "vibe")
	if code != policy.ExitAllow || vibeDeny(t, stdout) != "no <x>" {
		t.Errorf("exit %d, stdout %q", code, stdout)
	}
	if got == nil || got.ToolName != "Read" || string(got.ToolInput) != `{"file_path":"/w/a"}` {
		t.Errorf("sidecar got %+v", got)
	}
}

func TestVibePreToolUseFailsClosed(t *testing.T) {
	_, proj := vibeProject(t, "")
	ls := vibePre(t, proj, "file_system.bash", fields{"command": "ls"})
	answers := func(resp sidecar.Response) func(*testing.T) {
		return func(t *testing.T) {
			serveHandler(t, func(sidecar.Request, []byte, policy.FS) sidecar.Response { return resp })
		}
	}
	bare := func(*testing.T) {}
	for _, tt := range []struct {
		name    string
		session func(*testing.T)
		event   string
		want    string
	}{
		{"no sidecar", func(t *testing.T) { t.Setenv(sandbox.SandboxEnvVar, "1") }, ls, sandbox.SidecarSocketEnvVar},
		{"dead sidecar", deadSidecar, ls, "dial sidecar"},
		{"unknown answer", answers(sidecar.Response{Stdout: `{"decision":"block","reason":"r"}`}), ls, "cannot write the policy decision"},
		{"allow answer", answers(sidecar.Response{Stdout: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"r"}}`}), ls, "cannot write the policy decision"},
		{"other exit code", answers(sidecar.Response{Code: 1}), ls, ""},
		{"missing path", bare, vibePre(t, proj, "file_system.read_file", fields{}), "file_path"},
		{"named home", bare, vibePre(t, proj, "file_system.read_file", fields{"file_path": "~name/.ssh/id_rsa"}), "named user"},
		{"read path with a space", bare, vibePre(t, proj, "file_system.read_file", fields{"file_path": " ~/.ssh/id_rsa"}), "whitespace"},
		{"Claude Code event", bare, bashPreToolUse("ls"), "hook_event_name"},
		{"malformed", bare, "{", "cannot parse hook event"},
		{"empty", bare, "", "cannot parse hook event"},
		{"oversized", bare, ls + strings.Repeat(" ", policy.MaxEventBytes), "exceeds"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.session(t)
			code, stdout, stderr := runHook(t, tt.event, "pre-tool-use", "--agent", "vibe")
			if code != policy.ExitBlock || stdout != "" || !strings.Contains(stderr, tt.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want a block that names %q", code, stdout, stderr, tt.want)
			}
		})
	}
	t.Run("stdout refuses the deny", func(t *testing.T) {
		withReadOnlyStdout(t)
		if code := hookWithStdin(t, vibePre(t, proj, "process.start", fields{"command": "rm -rf ~"}), "pre-tool-use"); code != policy.ExitBlock {
			t.Errorf("exit %d, want %d", code, policy.ExitBlock)
		}
	})
}

// withReadOnlyStdout makes each write to stdout fail.
func withReadOnlyStdout(t *testing.T) {
	t.Helper()
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = f
	t.Cleanup(func() { os.Stdout = old; _ = f.Close() })
}

// hookWithStdin runs a Vibe event and leaves stdout as it is.
func hookWithStdin(t *testing.T, stdin, event string) (code int) {
	t.Helper()
	t.Cleanup(func() { hookAgent = claudeHooks })
	captureStderr(t, func() {
		withStdin(t, stdin, func() { code = cmdHook([]string{event, "--agent", "vibe"}) })
	})
	return code
}

func TestVibePostToolUse(t *testing.T) {
	vibeProject(t, "")
	failed := vibeEvent(t, "post_tool", fields{
		"tool_name": "file_system.bash", "tool_status": "failure", "tool_output": nil,
		"tool_output_text": "error " + promptAWSKey, "tool_error": "error " + promptAWSKey,
	})
	inEachSession(t, func(t *testing.T) {
		for name, ev := range map[string]string{
			"shell":          vibePost(t, "file_system.bash", "stdout: "+promptAWSKey, fields{"stdout": promptAWSKey}),
			"process":        vibePost(t, "process.output", promptAWSKey, nil),
			"mcp":            vibePost(t, "mcp_a.b", promptAWSKey, nil),
			"connector":      vibePost(t, "connector_a.b", promptAWSKey, nil),
			"structured mcp": vibePost(t, "mcp_a.b", "ok", fields{"structuredContent": fields{"k": promptAWSKey}}),
			"failed call":    failed,
		} {
			code, stdout, _ := runHook(t, ev, "post-tool-use", "--agent", "vibe")
			if reason := vibeDeny(t, stdout); code != policy.ExitAllow || !strings.HasPrefix(reason, withheldSecret) || strings.Contains(stdout, promptAWSKey) {
				t.Errorf("%s: exit %d, stdout %q, want the withheld marker", name, code, stdout)
			}
		}
		if code, stdout, stderr := runHook(t, vibePost(t, "file_system.bash", "ok", fields{"stdout": "ok"}), "post-tool-use", "--agent", "vibe"); code != policy.ExitAllow || stdout != "" || stderr != "" {
			t.Errorf("clean output: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
}

func TestVibePostToolUseSkipsFileTools(t *testing.T) {
	deadSidecar(t)
	for _, tool := range []string{"file_system.read_file", "file_system.write_file", "file_system.edit", "file_system.search_replace"} {
		if code, stdout, stderr := runHook(t, vibePost(t, tool, promptAWSKey, nil), "post-tool-use", "--agent", "vibe"); code != policy.ExitAllow || stdout != "" || stderr != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want no scan", tool, code, stdout, stderr)
		}
	}
}

func TestVibePostToolUseFailsClosed(t *testing.T) {
	vibeProject(t, "")
	clean := vibePost(t, "file_system.bash", "output", fields{"stdout": "output"})
	bare := func(*testing.T) {}
	for _, tt := range []struct {
		name    string
		session func(*testing.T)
		event   string
		args    []string
		want    string
	}{
		{"bad flags", bare, clean, []string{"--nope"}, "bad hook arguments"},
		{"bad flags for an mcp tool", bare, vibePost(t, "mcp_a.b", "output", nil), []string{"--nope"}, "bad hook arguments"},
		{"malformed", bare, clean[:len(clean)-1], nil, "not a JSON object"},
		{"empty", bare, "", nil, "not a JSON object"},
		{"no output text", bare, vibeEvent(t, "post_tool", fields{"tool_name": "mcp_a.b", "tool_output": "output"}), nil, "tool_output_text"},
		{"oversized", bare, vibePost(t, "mcp_a.b", strings.Repeat("a", policy.MaxEventBytes), nil), nil, "exceeds"},
		{"no sidecar", func(t *testing.T) { t.Setenv(sandbox.SandboxEnvVar, "1") }, clean, nil, "cannot evaluate policy"},
		{"dead sidecar", deadSidecar, clean, nil, "cannot evaluate policy"},
		{"dead sidecar for an mcp tool", deadSidecar, vibePost(t, "mcp_a.b", "output", nil), nil, "cannot evaluate policy"},
		{"panic", func(t *testing.T) {
			decode := vibeHooks.postToolUse
			vibeHooks.postToolUse = func([]byte) ([]byte, bool, error) { panic("boom") }
			t.Cleanup(func() { vibeHooks.postToolUse = decode })
		}, clean, nil, "internal error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.session(t)
			code, stdout, _ := runHook(t, tt.event, append([]string{"post-tool-use", "--agent", "vibe"}, tt.args...)...)
			if reason := vibeDeny(t, stdout); code != policy.ExitAllow || !strings.HasPrefix(reason, withheldFailed) || !strings.Contains(reason, tt.want) {
				t.Errorf("exit %d, reason %q, want the withheld marker with %q", code, reason, tt.want)
			}
		})
	}
	t.Run("stdin cannot be read", func(t *testing.T) {
		t.Cleanup(func() { hookAgent = claudeHooks })
		f, err := os.CreateTemp(t.TempDir(), "")
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		old := os.Stdin
		os.Stdin = f
		defer func() { os.Stdin = old }()
		stdout := captureStdout(t, func() { cmdHook([]string{"post-tool-use", "--agent", "vibe"}) })
		if reason := vibeDeny(t, stdout); !strings.Contains(reason, "cannot read the output") {
			t.Errorf("reason = %q", reason)
		}
	})
	t.Run("unknown answer", func(t *testing.T) {
		serveHandler(t, func(sidecar.Request, []byte, policy.FS) sidecar.Response {
			return sidecar.Response{Stdout: `{"decision":"block","reason":"r"}`}
		})
		if code, stdout, _ := runHook(t, clean, "post-tool-use", "--agent", "vibe"); code != policy.ExitBlock || stdout != "" {
			t.Errorf("exit %d, stdout %q, want exit 2 without an answer", code, stdout)
		}
	})
	t.Run("stdout refuses the marker", func(t *testing.T) {
		withReadOnlyStdout(t)
		for name, ev := range map[string]string{"scan hit": vibePost(t, "file_system.bash", promptAWSKey, nil), "malformed": "{"} {
			if code := hookWithStdin(t, ev, "post-tool-use"); code != policy.ExitBlock {
				t.Errorf("%s: exit %d, want %d", name, code, policy.ExitBlock)
			}
		}
	})
}

// signalChildEnv makes the test binary run one post-tool-use hook. Its value is the sidecar
// socket, or "-" for a bare session.
const signalChildEnv = "CORRAL_TEST_VIBE_SIGNAL"

func TestVibePostToolUseSignal(t *testing.T) {
	if sock := os.Getenv(signalChildEnv); sock != "" {
		if sock != "-" {
			_ = os.Setenv(sandbox.SandboxEnvVar, "1")
			_ = os.Setenv(sandbox.SidecarSocketEnvVar, sock)
		}
		os.Exit(cmdHook([]string{"post-tool-use", "--agent", "vibe"}))
	}
	start := func(t *testing.T, sock string) (*exec.Cmd, io.WriteCloser, *strings.Builder) {
		t.Helper()
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(self, "-test.run=^TestVibePostToolUseSignal$")
		cmd.Env = append(os.Environ(), signalChildEnv+"="+sock)
		var stdout strings.Builder
		cmd.Stdout = &stdout
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		return cmd, stdin, &stdout
	}
	interrupted := func(t *testing.T, cmd *exec.Cmd, stdout *strings.Builder) {
		t.Helper()
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("hook: %v", err)
		}
		if reason := vibeDeny(t, stdout.String()); !strings.HasPrefix(reason, withheldFailed) || !strings.Contains(reason, "interrupted") {
			t.Errorf("reason = %q", reason)
		}
	}
	t.Run("before the event is read", func(t *testing.T) {
		vibeProject(t, "")
		cmd, stdin, stdout := start(t, "-")
		// The write ends only after the hook reads, and the hook installs the handler before that.
		if _, err := io.WriteString(stdin, strings.Repeat(" ", 1<<20)); err != nil {
			t.Fatal(err)
		}
		interrupted(t, cmd, stdout)
	})
	t.Run("during the scan", func(t *testing.T) {
		called, done := make(chan struct{}), make(chan struct{})
		serveHandler(t, func(sidecar.Request, []byte, policy.FS) sidecar.Response {
			close(called)
			<-done
			return sidecar.Response{}
		})
		t.Cleanup(func() { close(done) })
		cmd, stdin, stdout := start(t, os.Getenv(sandbox.SidecarSocketEnvVar))
		_, _ = io.WriteString(stdin, vibePost(t, "mcp_a.b", "output", nil))
		_ = stdin.Close()
		<-called
		interrupted(t, cmd, stdout)
	})
}

func TestVibePromptSecret(t *testing.T) {
	t.Run("user", func(t *testing.T) {
		vibeProject(t, "")
		t.Setenv(sandbox.PresenceAckEnvVar, "1")
		ev := vibePrompt(t, "user", "key "+promptAWSKey)
		code, stdout, _ := runHook(t, ev, "user-prompt-submit", "--agent", "vibe")
		if reason := vibeDeny(t, stdout); code != policy.ExitAllow || !strings.Contains(reason, "AWS access key id") || strings.Contains(reason, promptAWSKey) {
			t.Errorf("exit %d, reason %q", code, reason)
		}
		if code, stdout, _ := runHook(t, ev, "user-prompt-submit", "--agent", "vibe"); code != policy.ExitAllow || stdout != "" {
			t.Errorf("same prompt again: exit %d, stdout %q", code, stdout)
		}
	})
	t.Run("context", func(t *testing.T) {
		vibeProject(t, "")
		t.Setenv(sandbox.PresenceAckEnvVar, "")
		ev := vibePrompt(t, "context", "key "+promptAWSKey)
		if code, stdout, stderr := runHook(t, ev, "user-prompt-submit", "--agent", "vibe"); code != policy.ExitAllow || stdout != "" || stderr != "" {
			t.Errorf("exit %d, stdout %q, stderr %q; want no answer", code, stdout, stderr)
		}
	})
	t.Run("dead sidecar", func(t *testing.T) {
		vibeProject(t, "")
		deadSidecar(t)
		_, stdout, _ := runHook(t, vibePrompt(t, "user", "key "+promptAWSKey), "user-prompt-submit", "--agent", "vibe")
		if reason := vibeDeny(t, stdout); !strings.Contains(reason, "AWS access key id") {
			t.Errorf("reason = %q", reason)
		}
	})
}

func TestVibePresenceWarning(t *testing.T) {
	prompt := func(t *testing.T, ev string) string {
		t.Helper()
		code, stdout, _ := runHook(t, ev, "user-prompt-submit", "--agent", "vibe")
		if code != policy.ExitAllow {
			t.Errorf("exit %d, want %d", code, policy.ExitAllow)
		}
		return stdout
	}
	t.Run("once for each session", func(t *testing.T) {
		vibeProject(t, "")
		if got := prompt(t, vibePrompt(t, "context", "x")); got != "" {
			t.Errorf("input that no person sent: %q, want no warning", got)
		}
		reason := vibeDeny(t, prompt(t, vibePrompt(t, "user", "hello")))
		if !strings.Contains(reason, "this Vibe session is NOT sandboxed") || !strings.Contains(reason, "relaunch with:  corral run vibe\n") || strings.Contains(reason, "Claude") {
			t.Errorf("reason = %q", reason)
		}
		if got := prompt(t, vibePrompt(t, "user", "hello")); got != "" {
			t.Errorf("second prompt: %q, want no warning", got)
		}
	})
	t.Run("acknowledged", func(t *testing.T) {
		_, proj := vibeProject(t, "")
		t.Setenv(sandbox.PresenceAckEnvVar, "1")
		if got := prompt(t, vibePrompt(t, "user", "hello")); got != "" {
			t.Errorf("stdout = %q, want no warning", got)
		}
		_, stdout, _ := runHook(t, vibePre(t, proj, "process.start", fields{"command": "rm -rf ~"}), "pre-tool-use", "--agent", "vibe")
		vibeDeny(t, stdout)
	})
	t.Run("inside the sandbox", func(t *testing.T) {
		home, proj := vibeProject(t, "")
		startTestSidecar(t, home, proj)
		if got := prompt(t, vibePrompt(t, "user", "hello")); got != "" {
			t.Errorf("stdout = %q, want no warning", got)
		}
	})
	// An event that cannot be decoded gives the same result as a malformed Claude Code event.
	t.Run("malformed event", func(t *testing.T) {
		for _, ev := range []string{"{", vibePrompt(t, "other", "key "+promptAWSKey)} {
			vibeProject(t, "")
			if reason := vibeDeny(t, prompt(t, ev)); !strings.Contains(reason, "NOT sandboxed") {
				t.Errorf("reason = %q", reason)
			}
			if got := prompt(t, ev); got != "" {
				t.Errorf("second event: %q, want an allow", got)
			}
		}
	})
}

func TestClaudePresenceWarningText(t *testing.T) {
	const want = "⚠  corral: this Claude session is NOT sandboxed — it was started without `corral run`.\n" +
		"   Filesystem isolation and the credential masks (~/.ssh, ~/.gnupg, ~/.aws, ~/.kube,\n" +
		"   ~/.config/gcloud, ~/.azure) are OFF; only the policy hook is active. To sandbox it,\n" +
		"   exit and relaunch with:  corral run\n" +
		"   To continue unsandboxed, just resubmit your prompt (this warning fires once per session).\n" +
		"   Deliberately running under another sandbox? CORRAL_PRESENCE_ACK=1 silences this warning\n" +
		"   and keeps the policy hook on; CORRAL_DISABLE_HOOKS=1 disables corral entirely."
	if got := presenceWarning(claudeHooks.title, claudeHooks.launch); got != want {
		t.Errorf("warning = %q\nwant      %q", got, want)
	}
}

func TestVibeSessionStart(t *testing.T) {
	bareSession(t)
	ev := vibeEvent(t, "session_start", fields{"source": "clear", "agent_name": "default", "model": "m"})
	if code, stdout, stderr := runHook(t, ev, "session-start", "--agent", "vibe"); code != policy.ExitAllow || stdout != "" || stderr != "" {
		t.Errorf("outside the sandbox: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	t.Setenv(sandbox.SandboxEnvVar, "1")
	t.Setenv(sandbox.ProviderNotesEnvVar, "provider: a <provider> note")
	code, stdout, _ := runHook(t, ev, "session-start", "--agent", "vibe")
	var got map[string]map[string]string
	if err := json.Unmarshal([]byte(stdout), &got); err != nil || code != policy.ExitAllow || len(got) != 1 {
		t.Fatalf("exit %d, stdout %q: %v", code, stdout, err)
	}
	_, claudeOut, _ := runHook(t, "{}", "session-start")
	var want map[string]map[string]string
	if err := json.Unmarshal([]byte(claudeOut), &want); err != nil {
		t.Fatal(err)
	}
	note := got["hook_specific_output"]["additional_context"]
	if note != want["hookSpecificOutput"]["additionalContext"] || !strings.Contains(note, "a <provider> note") {
		t.Errorf("note = %q\nwant   %q", note, want["hookSpecificOutput"]["additionalContext"])
	}
}

// A bare Vibe session uses Vibe's directories, although the config selects another agent.
func TestVibeBareSessionDirectories(t *testing.T) {
	home, proj := vibeProject(t, "agent: claude\n")
	vibeHome := filepath.Join(home, "data", "vibe")
	t.Setenv("VIBE_HOME", vibeHome)
	log := audit.DefaultPath(filepath.Join(home, ".local", "state"), vibeHome)

	_, stdout, _ := runHook(t, vibePre(t, proj, "file_system.write_file", fields{"file_path": vibeHome + "/hooks.toml", "content": "x"}), "pre-tool-use", "--agent", "vibe")
	vibeDeny(t, stdout)
	if data, err := os.ReadFile(log); err != nil || !strings.Contains(string(data), "hooks.toml") {
		t.Errorf("audit log of VIBE_HOME: %s (err %v)", data, err)
	}

	t.Setenv(sandbox.DisableHooksEnvVar, "1")
	if code, stdout, stderr := runHook(t, "{", "pre-tool-use", "--agent", "vibe"); code != policy.ExitAllow || stdout != "" || stderr != "" {
		t.Errorf("disabled: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if data, err := os.ReadFile(log); err != nil || !strings.Contains(string(data), `"hooks-disabled"`) {
		t.Errorf("audit log of VIBE_HOME has no hooks-disabled record: %s (err %v)", data, err)
	}
	if _, err := os.Stat(audit.DefaultPath(filepath.Join(home, ".local", "state"), filepath.Join(home, ".claude"))); !os.IsNotExist(err) {
		t.Errorf("Claude Code's audit log exists (err %v)", err)
	}
}
