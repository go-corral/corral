package vibe

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-corral/corral/internal/agents/spec"
)

func writeVibeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readVibeTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func vibeSyncInput(home, binary string) spec.SyncInput {
	return spec.SyncInput{Home: home, Host: map[string]string{}, BinaryPath: binary}
}

func TestVibeSyncFreshRegistrationAndCurrent(t *testing.T) {
	home := t.TempDir()
	a := agent{}
	in := vibeSyncInput(home, testHooksBinary)
	report, err := a.Sync(in)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Changed || report.Diff == nil {
		t.Fatalf("fresh report = %+v, want a change and diff", report)
	}
	path := filepath.Join(home, ".vibe", "hooks.toml")
	data := readVibeTestFile(t, path)
	expected, err := renderHooks(testHooksBinary)
	if err != nil {
		t.Fatal(err)
	}
	state, err := checkHooks(data, expected)
	if err != nil || state != hookStateCurrent {
		t.Fatalf("state = %q, err = %v", state, err)
	}
	root, err := parseTOML(data)
	if err != nil {
		t.Fatal(err)
	}
	hooks, _ := root["hooks"].([]any)
	if len(hooks) != len(hookNames()) || !slices.Equal(corralHookNames(root), hookNames()) {
		t.Errorf("hooks = %v, want each corral hook once", hooks)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("new hooks.toml mode = %v, err = %v", info.Mode(), err)
	}

	report, err = a.Sync(in)
	if err != nil {
		t.Fatal(err)
	}
	if report.Changed || report.Diff != nil || !strings.Contains(strings.Join(report.Messages, "\n"), "already up to date") {
		t.Fatalf("current report = %+v", report)
	}
}

func TestVibeSyncPreservesBOM(t *testing.T) {
	bom := []byte{0xef, 0xbb, 0xbf}
	t.Run("user content", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, ".vibe", "hooks.toml")
		original := slices.Concat(bom, []byte("[[hooks]]\nname = \"user\"\ntype = \"pre_tool\"\ncommand = \"true\"\n"))
		writeVibeTestFile(t, path, original)
		a := agent{}
		if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
			t.Fatal(err)
		}
		if got := readVibeTestFile(t, path); !bytes.HasPrefix(got, bom) {
			t.Fatal("sync removed the byte order mark")
		}
		if _, err := a.Sync(spec.SyncInput{Home: home, Host: map[string]string{}, Remove: true}); err != nil {
			t.Fatal(err)
		}
		if got := readVibeTestFile(t, path); !bytes.Equal(got, original) {
			t.Fatalf("removed bytes = %q, want %q", got, original)
		}
	})

	t.Run("marked block", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, ".vibe", "hooks.toml")
		block := testRenderedHooks(t, testHooksBinary)
		writeVibeTestFile(t, path, slices.Concat(bom, block))
		if state, err := checkHooks(readVibeTestFile(t, path), block); err != nil || state != hookStateCurrent {
			t.Fatalf("BOM block state = %q, err = %v", state, err)
		}
		if _, err := (agent{}).Sync(spec.SyncInput{Home: home, Host: map[string]string{}, Remove: true}); err != nil {
			t.Fatal(err)
		}
		if got := readVibeTestFile(t, path); !bytes.Equal(got, bom) {
			t.Fatalf("removed bytes = %q, want the BOM", got)
		}
	})
}

func TestVibeSyncAcceptsCRLF(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".vibe", "hooks.toml")
	block := testRenderedHooks(t, testHooksBinary)
	crlf := bytes.ReplaceAll(block, []byte("\n"), []byte("\r\n"))
	writeVibeTestFile(t, path, crlf)
	report, err := (agent{}).Sync(vibeSyncInput(home, testHooksBinary))
	if err != nil || report.Changed || !bytes.Equal(readVibeTestFile(t, path), crlf) {
		t.Fatalf("CRLF sync = %+v, err = %v", report, err)
	}
}

func TestVibeSyncPreservesUserBytes(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".vibe", "hooks.toml")
	original := []byte("# user comment\n[[hooks]]\nname = \"user\"\ntype = \"pre_tool\"\ncommand = \"true\"\n")
	writeVibeTestFile(t, path, original)
	a := agent{}
	if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
		t.Fatal(err)
	}
	withBlock := readVibeTestFile(t, path)
	if !bytes.HasPrefix(withBlock, original) {
		t.Fatalf("sync changed user bytes:\n%s", withBlock)
	}
	report, err := a.Sync(spec.SyncInput{Home: home, Host: map[string]string{}, Remove: true})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Changed || !bytes.Equal(readVibeTestFile(t, path), original) {
		t.Fatalf("removal did not restore user bytes: %+v", report)
	}
}

func TestVibeSyncReplacesStaleBlock(t *testing.T) {
	home := t.TempDir()
	a := agent{}
	if _, err := a.Sync(vibeSyncInput(home, "/old/corral")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".vibe", "hooks.toml")
	oldData := readVibeTestFile(t, path)
	oldBlock, err := locateHooksBlock(oldData)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
		t.Fatal(err)
	}
	newData := readVibeTestFile(t, path)
	newBlock, err := locateHooksBlock(newData)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(newData[:newBlock.start], oldData[:oldBlock.start]) || !bytes.Equal(newData[newBlock.end:], oldData[oldBlock.end:]) {
		t.Fatal("stale replacement changed bytes outside the block")
	}
	expected, _ := renderHooks(testHooksBinary)
	state, err := checkHooks(newData, expected)
	if err != nil || state != hookStateCurrent {
		t.Fatalf("state = %q, err = %v", state, err)
	}
}

func TestVibeSyncDryRunDoesNotWrite(t *testing.T) {
	home := t.TempDir()
	in := vibeSyncInput(home, testHooksBinary)
	in.DryRun = true
	report, err := (agent{}).Sync(in)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Changed || report.Diff == nil || !strings.Contains(strings.Join(report.Messages, "\n"), "dry-run") {
		t.Fatalf("dry-run report = %+v", report)
	}
	path := filepath.Join(home, ".vibe", "hooks.toml")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("dry-run created %s", path)
	}
}

func TestVibeSyncRefusalsLeaveFileUnchanged(t *testing.T) {
	block := string(testRenderedHooks(t, testHooksBinary))
	const user = "[[hooks]]\nname = \"user\"\ntype = \"pre_tool\"\ncommand = \"true\"\n"
	const inline = "hooks = [{name = \"a\", type = \"post_agent\", command = \"true\"}]\n"
	tests := []struct {
		name, data, cause string
	}{
		{name: "invalid TOML", data: "[[hooks]]\nname = \"user\"\nthis is bad\n", cause: "line 3"},
		{name: "inline array", data: inline, cause: "inline array"},
		{name: "inline array with a block", data: inline + block, cause: "inline array"},
		{name: "key after the block", data: block + "match = \"main\"\n", cause: "changes another TOML value"},
		{name: "subtable after the block", data: user + block + "[hooks.extra]\nx = 1\n", cause: "changes another TOML value"},
		{name: "marker in array", data: "x = [\n# corral:begin\n# corral:end\n]\n", cause: "string or array"},
		{name: "unpaired begin marker", data: "# corral:begin\n", cause: "begin marker"},
		{name: "unpaired end marker", data: user + "# corral:end\n", cause: "line 5: corral block"},
		{name: "marker in string", data: "description = \"\"\"\n# corral:begin\n# corral:end\n\"\"\"\n", cause: "TOML string"},
		{name: "name collision", data: "[[hooks]]\nname = \"corral-pre-tool\"\ntype = \"pre_tool\"\ncommand = \"true\"\n", cause: "corral-pre-tool"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, ".vibe", "hooks.toml")
			original := []byte(tt.data)
			writeVibeTestFile(t, path, original)
			_, err := (agent{}).Sync(vibeSyncInput(home, testHooksBinary))
			if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), tt.cause) {
				t.Fatalf("error = %v, want path and %q", err, tt.cause)
			}
			if after := readVibeTestFile(t, path); !bytes.Equal(after, original) {
				t.Fatal("refused sync changed the file")
			}
		})
	}
}

func TestVibeSyncRemoveScenarios(t *testing.T) {
	t.Run("user hooks stay", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, ".vibe", "hooks.toml")
		original := []byte("[[hooks]]\nname = \"user\"\ntype = \"pre_tool\"\ncommand = \"true\"\n")
		writeVibeTestFile(t, path, original)
		a := agent{}
		if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Sync(spec.SyncInput{Home: home, Host: map[string]string{}, Remove: true}); err != nil {
			t.Fatal(err)
		}
		if after := readVibeTestFile(t, path); !bytes.Equal(after, original) {
			t.Fatalf("removed bytes = %q, want %q", after, original)
		}
	})

	t.Run("following hook stays on a separate line", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, ".vibe", "hooks.toml")
		before := []byte("[[hooks]]\nname = \"before\"\ntype = \"pre_tool\"\ncommand = \"true\"\n")
		after := []byte("[[hooks]]\nname = \"after\"\ntype = \"post_tool\"\ncommand = \"true\"\n")
		writeVibeTestFile(t, path, before)
		a := agent{}
		if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
			t.Fatal(err)
		}
		writeVibeTestFile(t, path, slices.Concat(readVibeTestFile(t, path), after))
		if _, err := a.Sync(spec.SyncInput{Home: home, Host: map[string]string{}, Remove: true}); err != nil {
			t.Fatal(err)
		}
		if got, want := readVibeTestFile(t, path), slices.Concat(before, after); !bytes.Equal(got, want) {
			t.Fatalf("removed bytes = %q, want %q", got, want)
		}
	})

	t.Run("nothing registered", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, ".vibe", "hooks.toml")
		original := []byte("[[hooks]]\nname = \"user\"\ntype = \"pre_tool\"\ncommand = \"true\"\n")
		writeVibeTestFile(t, path, original)
		report, err := (agent{}).Sync(spec.SyncInput{Home: home, Host: map[string]string{}, Remove: true})
		if err != nil || report.Changed || !strings.Contains(strings.Join(report.Messages, "\n"), "nothing to remove") {
			t.Fatalf("report = %+v, err = %v", report, err)
		}
		if after := readVibeTestFile(t, path); !bytes.Equal(after, original) {
			t.Fatal("no-op removal changed the file")
		}
	})

	t.Run("absent file", func(t *testing.T) {
		home := t.TempDir()
		report, err := (agent{}).Sync(spec.SyncInput{Home: home, Host: map[string]string{}, Remove: true})
		if err != nil || report.Changed || !strings.Contains(strings.Join(report.Messages, "\n"), "not present") {
			t.Fatalf("report = %+v, err = %v", report, err)
		}
		if _, err := os.Stat(filepath.Join(home, ".vibe", "hooks.toml")); !os.IsNotExist(err) {
			t.Fatal("removal created a file")
		}
	})

	t.Run("delete block only file", func(t *testing.T) {
		home := t.TempDir()
		a := agent{}
		if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(home, ".vibe", "hooks.toml")
		before := readVibeTestFile(t, path)
		dry := spec.SyncInput{Home: home, Host: map[string]string{}, Remove: true, DryRun: true}
		report, err := a.Sync(dry)
		if err != nil || !report.Changed || report.Diff == nil || !bytes.Equal(readVibeTestFile(t, path), before) {
			t.Fatalf("dry removal = %+v, err = %v", report, err)
		}
		report, err = a.Sync(spec.SyncInput{Home: home, Host: map[string]string{}, Remove: true})
		if err != nil || !report.Changed {
			t.Fatalf("remove = %+v, err = %v", report, err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("block-only hooks.toml was not deleted")
		}
	})

	t.Run("delete whitespace only file", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, ".vibe", "hooks.toml")
		writeVibeTestFile(t, path, slices.Concat(testRenderedHooks(t, testHooksBinary), []byte(" \n\t\n")))
		if _, err := (agent{}).Sync(spec.SyncInput{Home: home, Host: map[string]string{}, Remove: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("whitespace-only hooks.toml was not deleted")
		}
	})
}

func TestVibeSyncSettingsPathAndSymlink(t *testing.T) {
	home := t.TempDir()
	custom := filepath.Join(t.TempDir(), "custom", "hooks.toml")
	in := vibeSyncInput(home, testHooksBinary)
	in.SettingsPath = custom
	if _, err := (agent{}).Sync(in); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(custom); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".vibe", "hooks.toml")); !os.IsNotExist(err) {
		t.Fatal("SettingsPath was ignored")
	}

	target := filepath.Join(t.TempDir(), "target.toml")
	original := []byte("[[hooks]]\nname = \"user\"\ntype = \"pre_tool\"\ncommand = \"true\"\n")
	writeVibeTestFile(t, target, original)
	if err := os.Chmod(target, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "hooks.toml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	in.SettingsPath = link
	if _, err := (agent{}).Sync(in); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was replaced: %v", err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("target mode = %v, err = %v", info.Mode(), err)
	}
	expected, _ := renderHooks(testHooksBinary)
	if state, err := checkHooks(readVibeTestFile(t, target), expected); err != nil || state != hookStateCurrent {
		t.Fatalf("symlink target state = %q, err = %v", state, err)
	}
}
