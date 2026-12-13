package enforce

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-corral/corral/internal/config"
	"github.com/go-corral/corral/internal/policy"
)

func TestNewEnginePathExemptions(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	repo := filepath.Join(dir, "repo")
	checkout := filepath.Join(dir, "checkout")
	blockedDir := filepath.Join(home, "blocked")
	blockedFile := filepath.Join(home, "blocked.pem")
	for _, d := range []string{home, repo, blockedDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(repo, checkout); err != nil {
		t.Fatal(err)
	}
	const project = `---
policy:
  pathPattern:
    skipPaths: ["~", "."]
    includePaths: ["*.pem", "deploy/prod"]
`
	const local = `---
policy:
  pathPattern:
    skipPaths: ["deploy/prod"]
`
	for name, text := range map[string]string{".corral.yml": project, ".corral.local.yml": local, ".aiignore": "testdata/hidden.pem\n"} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, _, err := config.Load(config.LoadOptions{Home: home, ProjectDir: checkout})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Providers.Block.Directories = []string{blockedDir}
	cfg.Providers.Block.Files = []string{blockedFile}
	in := Inputs{Config: cfg, Home: home, Env: map[string]string{"HOME": home}, WorkDir: checkout, AuditPath: filepath.Join(home, "audit.jsonl")}
	eng, err := newEngine(in, readPolicyFiles(in), policy.OSFS{})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, tool, field, value, rule, pattern string
	}{
		{"home skip root", "Bash", "command", "cat " + home + "/key.pem", "", ""},
		{"always-blocked Bash path", "Bash", "command", "cat " + home + "/.ssh/id_rsa", "bash", ""},
		{"configured directory", "Bash", "command", "cat " + blockedDir + "/key.pem", "bash", ""},
		{"configured file", "Bash", "command", "cat " + blockedFile, "bash", ""},
		{"glob above blocked roots", "Glob", "pattern", home + "/**/*.pem", "path-pattern", ""},
		{"glob beside blocked roots", "Glob", "pattern", home + "/testdata/**/*.pem", "", ""},
		{"always-blocked file tool path", "Read", "file_path", home + "/.ssh/id_rsa", "always-blocked", ""},
		{"configured file tool path", "Read", "file_path", blockedFile, "blocked-path", ""},
		{"symlink checkout skip", "Read", "file_path", "testdata/key.pem", "", ""},
		{"ignore within skip root", "Read", "file_path", "testdata/hidden.pem", "ai-ignore", ""},
		{"allow Bash fixture input", "Bash", "command", "cat testdata/key.pem", "", ""},
		{"symlink checkout include", "Read", "file_path", "key.pem", "path-pattern", "/*.pem"},
		{"local skip does not override include", "Read", "file_path", "deploy/prod/key.pem", "path-pattern", "/deploy/prod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input, err := json.Marshal(map[string]string{tc.field: tc.value})
			if err != nil {
				t.Fatal(err)
			}
			d, err := eng.Evaluate(&policy.HookEvent{ToolName: tc.tool, ToolInput: input, Cwd: checkout})
			if err != nil || (d.Action == policy.Deny) != (tc.rule != "") || d.Rule != tc.rule {
				t.Fatalf("Evaluate = (%+v, %v), want rule %q", d, err, tc.rule)
			}
			if tc.pattern != "" && (!strings.Contains(d.Reason, "`policy.pathPattern.includePaths`") || !strings.Contains(d.Reason, tc.pattern+`"`)) {
				t.Errorf("deny reason lacks the include key or pattern: %q", d.Reason)
			}
		})
	}

	post, err := json.Marshal(map[string]any{
		"hook_event_name": "PostToolUse", "tool_name": "Bash",
		"tool_input":    map[string]string{"command": "cat testdata/key.pem"},
		"tool_response": map[string]string{"stdout": "-----BEGIN " + "PRIVATE KEY-----"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var out, stderr strings.Builder
	code := policy.RunPostToolUseHook(0, 0, nil, strings.NewReader(string(post)), policy.NewPostToolUseGate(&out), &stderr)
	if code != policy.ExitAllow || !strings.Contains(out.String(), "[hook:response-secret]") {
		t.Errorf("Bash output was not withheld: code %d, stdout %q, stderr %q", code, out.String(), stderr.String())
	}
}

func TestNewEngineExemptionsAreIndependent(t *testing.T) {
	repo, home := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, "testdata"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "testdata", "server.pem"), []byte("-----BEGIN "+"PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, sections, rule string
	}{
		{"no exemption", "{}", "path-pattern"},
		{"path check only", "{pathPattern: {skipPaths: [testdata]}}", "secret-scan"},
		{"content scan only", "{secretScan: {skipPaths: [testdata]}}", "path-pattern"},
		{"both", "{pathPattern: {skipPaths: [testdata]}, secretScan: {skipPaths: [testdata]}}", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(repo, ".corral.yml"), []byte("policy: "+tc.sections+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, _, err := config.Load(config.LoadOptions{Home: home, GlobalPath: filepath.Join(home, "none.yml"), ProjectDir: repo})
			if err != nil {
				t.Fatal(err)
			}
			in := Inputs{Config: cfg, Home: home, Env: map[string]string{"HOME": home}, WorkDir: repo, AuditPath: filepath.Join(home, "audit.jsonl")}
			eng, err := newEngine(in, readPolicyFiles(in), policy.OSFS{})
			if err != nil {
				t.Fatal(err)
			}
			d, err := eng.Evaluate(&policy.HookEvent{ToolName: "Read", ToolInput: []byte(`{"file_path":"testdata/server.pem"}`), Cwd: repo})
			if err != nil || (d.Action == policy.Deny) != (tc.rule != "") || d.Rule != tc.rule {
				t.Fatalf("Evaluate = (%+v, %v), want rule %q", d, err, tc.rule)
			}
		})
	}
}
