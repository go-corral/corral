package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

type vibeResult struct {
	code        int
	out, stderr string
	home        string
}

// vibeDryRun runs `corral run vibe --dry-run` with the given project config, host
// environment (set after the isolation helper cleared the reserved names), and arguments.
func vibeDryRun(t *testing.T, project string, hostEnv map[string]string, args ...string) vibeResult {
	t.Helper()
	home, proj := fakeRunProject(t, project)
	for k, v := range hostEnv {
		t.Setenv(k, v)
	}
	r := vibeResult{home: home}
	argv := append([]string{"vibe", "--dry-run", "--home", home, "--project", proj}, args...)
	r.stderr = captureStderr(t, func() {
		r.out = captureStdout(t, func() { r.code = cmdRun(argv, "dev") })
	})
	return r
}

// agentArgs returns the words after the last vibe binary word of the printed command line.
func (r vibeResult) agentArgs(t *testing.T) []string {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	words := strings.Fields(lines[len(lines)-1])
	for i := len(words) - 1; i >= 0; i-- {
		if filepath.Base(words[i]) == "vibe" {
			return words[i+1:]
		}
	}
	t.Fatalf("no vibe command on the last line:\n%s", r.out)
	return nil
}

func TestRunVibeDryRunEnv(t *testing.T) {
	r := vibeDryRun(t, "", nil)
	if r.code != 0 {
		t.Fatalf("exit=%d\n%s", r.code, r.stderr)
	}
	if got := envVal(r.out, "VIBE_EXPERIMENTAL_SHARED_APP_SERVER"); got != "0" {
		t.Errorf("VIBE_EXPERIMENTAL_SHARED_APP_SERVER = %q, want 0", got)
	}
	if got := envVal(r.out, "VIBE_ENABLE_AUTO_UPDATE"); got != "false" {
		t.Errorf("VIBE_ENABLE_AUTO_UPDATE = %q, want false", got)
	}
	if got := envVal(r.out, "VIBE_ENABLE_TELEMETRY"); got != "false" {
		t.Errorf("VIBE_ENABLE_TELEMETRY = %q, want false", got)
	}
}

func TestRunVibeDryRunTelemetryEnabled(t *testing.T) {
	r := vibeDryRun(t, "agents: {vibe: {telemetry: true}}", nil)
	if r.code != 0 {
		t.Fatalf("exit=%d\n%s", r.code, r.stderr)
	}
	if strings.Contains(r.out, "VIBE_ENABLE_TELEMETRY") {
		t.Errorf("VIBE_ENABLE_TELEMETRY must not be set with telemetry: true:\n%s", r.out)
	}
}

func TestRunClaudeDryRunNoVibeTelemetry(t *testing.T) {
	// Test that a Claude Code session does not get VIBE_ENABLE_TELEMETRY.
	home, proj := fakeRunProject(t, "agent: claude")

	var code int
	var out string
	stderr := captureStderr(t, func() {
		out = captureStdout(t, func() {
			code = cmdRun([]string{"claude", "--dry-run", "--home", home, "--project", proj}, "dev")
		})
	})
	if code != 0 {
		t.Fatalf("exit=%d\n%s", code, stderr)
	}
	if strings.Contains(out, "VIBE_ENABLE_TELEMETRY") {
		t.Errorf("Claude Code session must not get VIBE_ENABLE_TELEMETRY:\n%s", out)
	}
}

func TestRunVibeDryRunAutoUpdateOverride(t *testing.T) {
	r := vibeDryRun(t, "providers: {env: {set: [{name: VIBE_ENABLE_AUTO_UPDATE, value: true}]}}", nil)
	if r.code != 0 {
		t.Fatalf("exit=%d\n%s", r.code, r.stderr)
	}
	if got := envVal(r.out, "VIBE_ENABLE_AUTO_UPDATE"); got != "true" {
		t.Errorf("VIBE_ENABLE_AUTO_UPDATE = %q, want true (override)", got)
	}
	if want := `providers.env.set: "VIBE_ENABLE_AUTO_UPDATE" overrides a value corral already sets for the sandbox`; !strings.Contains(r.stderr, want) {
		t.Errorf("the override warning must show in the banner (%q):\n%s", want, r.stderr)
	}
}

func TestRunVibeDryRunConfigDirBind(t *testing.T) {
	r := vibeDryRun(t, "", nil)
	if r.code != 0 {
		t.Fatalf("exit=%d\n%s", r.code, r.stderr)
	}
	configDir := filepath.Join(r.home, ".vibe")
	if runtime.GOOS == "linux" && !strings.Contains(r.out, "--bind "+configDir+" "+configDir) {
		t.Errorf("config dir must be mounted read-write:\n%s", r.out)
	}
}

func TestRunVibeDryRunRelocatedConfigDir(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "vibe-custom")
	r := vibeDryRun(t, "", map[string]string{"VIBE_HOME": cfgDir})
	if r.code != 0 {
		t.Fatalf("exit=%d\n%s", r.code, r.stderr)
	}
	if got := envVal(r.out, "VIBE_HOME"); got != cfgDir {
		t.Errorf("VIBE_HOME = %q, want %q", got, cfgDir)
	}
	if runtime.GOOS == "linux" {
		if !strings.Contains(r.out, "--bind "+cfgDir+" "+cfgDir) {
			t.Errorf("relocated config dir must be mounted read-write:\n%s", r.out)
		}
		defaultDir := filepath.Join(r.home, ".vibe")
		if strings.Contains(r.out, "--bind "+defaultDir+" "+defaultDir) {
			t.Errorf("default ~/.vibe must not be bound when VIBE_HOME is set:\n%s", r.out)
		}
	}
}

func TestRunVibeDryRunArgs(t *testing.T) {
	r := vibeDryRun(t, "agents: {vibe: {args: [--approval-policy, ask]}}", nil, "--", "--continue")
	if r.code != 0 {
		t.Fatalf("exit=%d\n%s", r.code, r.stderr)
	}
	if got, want := r.agentArgs(t), []string{"--approval-policy", "ask", "--continue"}; !slices.Equal(got, want) {
		t.Errorf("agent arguments = %v, want %v", got, want)
	}
}

func TestRunVibeDryRunProjectHookWarning(t *testing.T) {
	home, proj := fakeRunProject(t, "")
	hookPath := filepath.Join(proj, ".vibe", "hooks.toml")
	if err := os.MkdirAll(filepath.Dir(hookPath), 0o755); err != nil {
		t.Fatal(err)
	}
	hook := []byte("\xef\xbb\xbf[[hooks]]\nname = \"corral-pre-tool\"\ntype = \"pre_tool\"\ncommand = \"true\"\n")
	if err := os.WriteFile(hookPath, hook, 0o644); err != nil {
		t.Fatal(err)
	}
	var code int
	stderr := captureStderr(t, func() {
		_ = captureStdout(t, func() {
			code = cmdRun([]string{"vibe", "--dry-run", "--home", home, "--project", proj}, "dev")
		})
	})
	if code != 0 {
		t.Fatalf("exit=%d\n%s", code, stderr)
	}
	for _, want := range []string{hookPath, "replaced", "corral-pre-tool"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("launch warning must contain %q:\n%s", want, stderr)
		}
	}
}

func TestRunVibeDryRunRejectsAgentSocket(t *testing.T) {
	r := vibeDryRun(t, "", nil, "--", "-p", "hi", "--agent-socket", "/tmp/a.sock")
	if r.code == 0 {
		t.Fatal("expected error for --agent-socket flag")
	}
	if !strings.Contains(r.stderr, "--agent-socket") {
		t.Errorf("error = %q, want it to name --agent-socket", r.stderr)
	}
	if !strings.Contains(r.stderr, "outside the sandbox") {
		t.Errorf("error = %q, want it to mention sandbox", r.stderr)
	}
}

func TestRunVibeDryRunConfigArgRejectsAgentSocket(t *testing.T) {
	r := vibeDryRun(t, "agents: {vibe: {args: [--agent-socket=/tmp/a.sock]}}", nil, "--", "-p", "hello")
	if r.code == 0 {
		t.Fatal("expected error for --agent-socket in config args")
	}
	if !strings.Contains(r.stderr, "--agent-socket") {
		t.Errorf("error = %q, want it to name --agent-socket", r.stderr)
	}
}
