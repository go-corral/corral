package vibe

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-corral/corral/internal/agents/spec"
	"github.com/go-corral/corral/internal/health"
)

func vibeStatus(home, self, workDir string) spec.StatusInput {
	return spec.StatusInput{Home: home, Host: map[string]string{}, Self: self, WorkDir: workDir}
}

func TestVibeDoctorRegistrationStates(t *testing.T) {
	home := t.TempDir()
	a := agent{managedDir: t.TempDir()}
	path := filepath.Join(home, ".vibe", "hooks.toml")
	check := func() health.Check {
		t.Helper()
		checks := a.Doctor(vibeStatus(home, testHooksBinary, ""))
		if len(checks) == 0 {
			t.Fatal("no user hooks check")
		}
		return checks[0]
	}

	if got := check(); got.State != health.Warn || got.Value != "not registered" || !strings.Contains(got.Reason, path) || got.Fix != "corral sync vibe" {
		t.Fatalf("absent check = %+v", got)
	}
	writeVibeTestFile(t, path, []byte("[[hooks]]\nname = \"user\"\ntype = \"pre_tool\"\ncommand = \"true\"\n"))
	if got := check(); got.State != health.Warn || got.Value != "not registered" {
		t.Fatalf("missing block check = %+v", got)
	}
	if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
		t.Fatal(err)
	}
	if got := check(); got.State != health.OK || got.Value != "registered for this binary" {
		t.Fatalf("current check = %+v", got)
	}
	if _, err := a.Sync(vibeSyncInput(home, "/old/corral")); err != nil {
		t.Fatal(err)
	}
	if got := check(); got.State != health.Warn || got.Value != "stale" {
		t.Fatalf("stale check = %+v", got)
	}
	writeVibeTestFile(t, path, []byte("[[hooks]]\nname = \"user\"\nthis is bad\n"))
	if got := check(); got.State != health.Warn || got.Value != "not loaded" || !strings.Contains(got.Reason, path) || !strings.Contains(got.Reason, "line 3") {
		t.Fatalf("invalid check = %+v", got)
	}
}

func TestVibeDoctorWithoutBinaryPathWarns(t *testing.T) {
	home := t.TempDir()
	a := agent{managedDir: t.TempDir()}
	if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
		t.Fatal(err)
	}
	checks := a.Doctor(vibeStatus(home, "", ""))
	if len(checks) != 1 || checks[0].State != health.Warn || checks[0].Value != "not verified" || !strings.Contains(checks[0].Reason, "must be absolute") {
		t.Fatalf("doctor checks = %+v, want an unverified registration", checks)
	}
}

func TestVibeDoctorRequiresEachHookOnce(t *testing.T) {
	for _, tt := range []struct {
		name, old, new string
	}{
		{name: "missing", old: "corral-post-tool", new: "user-post-tool"},
		{name: "duplicate", old: "corral-pre-agent", new: "corral-pre-tool"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := bytes.Replace(testRenderedHooks(t, testHooksBinary), []byte(tt.old), []byte(tt.new), 1)
			state, err := checkHooks(data, testRenderedHooks(t, testHooksBinary))
			if err != nil || state != hookStateStale {
				t.Fatalf("state = %q, err = %v", state, err)
			}
			home := t.TempDir()
			path := filepath.Join(home, ".vibe", "hooks.toml")
			writeVibeTestFile(t, path, data)
			a := agent{managedDir: t.TempDir()}
			for _, check := range a.Doctor(vibeStatus(home, testHooksBinary, "")) {
				if check.Label == "hooks" && check.Value == "stale" {
					return
				}
			}
			t.Fatal("doctor did not warn about an incomplete registration")
		})
	}
}

func TestVibeManagedAndProjectCollisions(t *testing.T) {
	home, managed, project := t.TempDir(), t.TempDir(), t.TempDir()
	a := agent{managedDir: managed}
	if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
		t.Fatal(err)
	}
	managedPath := filepath.Join(managed, "hooks.toml")
	projectPath := filepath.Join(project, ".vibe", "hooks.toml")
	writeVibeTestFile(t, managedPath, []byte("[[hooks]]\nname = \"corral-pre-tool\"\ntype = \"pre_tool\"\ncommand = \"true\"\n"))
	projectData := slices.Concat([]byte{0xef, 0xbb, 0xbf}, []byte("[[hooks]]\nname = \"corral-session-start\"\ntype = \"session_start\"\ncommand = \"true\"\n"))
	writeVibeTestFile(t, projectPath, projectData)
	in := vibeStatus(home, testHooksBinary, project)
	replaced := func(checks []health.Check, path, hook string) bool {
		return slices.ContainsFunc(checks, func(c health.Check) bool {
			return c.State == health.Warn && c.Reason == path+" replaces corral's "+hook
		})
	}
	for name, checks := range map[string][]health.Check{"doctor": a.Doctor(in), "launch": a.LaunchWarnings(in)} {
		if !replaced(checks, managedPath, "corral-pre-tool") || !replaced(checks, projectPath, "corral-session-start") {
			t.Errorf("%s must report both replaced hooks: %+v", name, checks)
		}
	}
}

func TestVibeManagedDropInCollisions(t *testing.T) {
	home, managed := t.TempDir(), t.TempDir()
	a := agent{managedDir: managed}
	if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
		t.Fatal(err)
	}
	hook := []byte("[[hooks]]\nname = \"corral-post-tool\"\ntype = \"post_tool\"\ncommand = \"true\"\n")
	dropIn := filepath.Join(managed, "hooks.d", "10-org.toml")
	writeVibeTestFile(t, dropIn, hook)
	writeVibeTestFile(t, filepath.Join(managed, "hooks.d", "ignored.conf"), hook)
	in := vibeStatus(home, testHooksBinary, "")
	for name, checks := range map[string][]health.Check{"doctor": a.Doctor(in)[1:], "launch": a.LaunchWarnings(in)} {
		if len(checks) != 1 || checks[0].Reason != dropIn+" replaces corral's corral-post-tool" {
			t.Errorf("%s must report only the drop-in: %+v", name, checks)
		}
	}
}

func TestVibeLaunchIgnoresUnreadableOtherFiles(t *testing.T) {
	home, managed, project := t.TempDir(), t.TempDir(), t.TempDir()
	a := agent{managedDir: managed}
	if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(managed, "hooks.toml"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeVibeTestFile(t, filepath.Join(project, ".vibe", "hooks.toml"), []byte("this is bad\n"))
	if warnings := a.LaunchWarnings(vibeStatus(home, testHooksBinary, project)); len(warnings) != 0 {
		t.Fatalf("launch warnings = %+v, want none for unreadable managed and invalid project files", warnings)
	}
}

func TestVibeLaunchWarningsRegistrationStates(t *testing.T) {
	home := t.TempDir()
	a := agent{managedDir: t.TempDir()}
	warnings := func() []health.Check { return a.LaunchWarnings(vibeStatus(home, testHooksBinary, "")) }
	if got := warnings(); len(got) != 1 || got[0].State != health.Warn || got[0].Fix != "corral sync vibe" {
		t.Fatalf("missing warnings = %+v", got)
	} else if !strings.Contains(got[0].Reason, "tool calls are not checked") {
		t.Fatalf("missing warning reason = %q", got[0].Reason)
	}
	if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
		t.Fatal(err)
	}
	if got := warnings(); len(got) != 0 {
		t.Fatalf("current warnings = %+v", got)
	}
	if _, err := a.Sync(vibeSyncInput(home, "/old/corral")); err != nil {
		t.Fatal(err)
	}
	if got := warnings(); len(got) != 1 || got[0].Value != "stale" {
		t.Fatalf("stale warnings = %+v", got)
	}
	writeVibeTestFile(t, filepath.Join(home, ".vibe", "hooks.toml"), []byte("this is bad\n"))
	if got := warnings(); len(got) != 1 || got[0].Value != "not loaded" || !strings.Contains(got[0].Reason, "Vibe loads no hook from") {
		t.Fatalf("invalid warnings = %+v", got)
	}
}

// The user's own file is not a project file when the session starts in the home directory.
func TestVibeOwnFileIsNoProjectFile(t *testing.T) {
	home := t.TempDir()
	a := agent{managedDir: t.TempDir()}
	if _, err := a.Sync(vibeSyncInput(home, testHooksBinary)); err != nil {
		t.Fatal(err)
	}
	if got := a.LaunchWarnings(vibeStatus(home, testHooksBinary, home)); len(got) != 0 {
		t.Errorf("warnings in the home directory = %+v, want none", got)
	}
}
