package sandbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/go-corral/corral/internal/pathutil"
)

func TestInsideCorralWhenEnvSet(t *testing.T) {
	t.Setenv(SandboxEnvVar, "1")
	if !InsideCorral() {
		t.Error("InsideCorral() must return true when CORRAL_SANDBOX is set")
	}
}

func TestInsideCorralWhenEnvUnset(t *testing.T) {
	t.Setenv(SandboxEnvVar, "")
	if InsideCorral() {
		t.Error("InsideCorral() must return false when CORRAL_SANDBOX is unset")
	}
}

func TestDefaultSpecAgentConfigDirOverride(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}

	custom := "/custom/claude"
	spec := DefaultSpec(DefaultParams{
		Home:           home,
		ProjectDir:     proj,
		AgentConfigDir: custom,
	})

	if got := spec.Tokens["AGENT_CONFIG_DIR"]; got != custom {
		t.Errorf("AGENT_CONFIG_DIR token = %q, want %q", got, custom)
	}
}

func TestMountTargetWithDst(t *testing.T) {
	m := Mount{Src: "/a", Dst: "/b"}
	if got := MountTarget(m); got != "/b" {
		t.Errorf("MountTarget with Dst = %q, want /b", got)
	}
}

func TestMountTargetNoDst(t *testing.T) {
	m := Mount{Src: "/a", Dst: ""}
	if got := MountTarget(m); got != "/a" {
		t.Errorf("MountTarget with empty Dst = %q, want /a", got)
	}
}

func TestWithinPrefixSafety(t *testing.T) {
	if pathutil.AtOrUnder("/usr-local/bin", "/usr") {
		t.Error("containment must be prefix-safe; /usr-local/bin is not truly within /usr")
	}
}

func TestWithinRootSpecialCase(t *testing.T) {
	cases := []string{"/any/path", "/", "/usr/bin", "/home"}
	for _, path := range cases {
		if !pathutil.AtOrUnder(path, "/") {
			t.Errorf("AtOrUnder(%q, /) must be true; everything is under root", path)
		}
	}
}

// BaselineRules() returns the shared package global directly (no copy), so there is
// no immutability contract to lock; asserting the shared backing array would only
// cement a footgun.

func TestDefaultSpecNoProjectDir(t *testing.T) {
	home := t.TempDir()

	spec := DefaultSpec(DefaultParams{
		Home:       home,
		ProjectDir: "",
	})

	if len(spec.Mounts) != 0 {
		t.Errorf("DefaultSpec with empty ProjectDir must not create project mount; got %v", spec.Mounts)
	}
}

func TestDefaultSpecNetDefault(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}

	spec := DefaultSpec(DefaultParams{
		Home:       home,
		ProjectDir: proj,
		Net:        "",
	})

	if spec.Net != NetOpen {
		t.Errorf("Net default = %q, want %q", spec.Net, NetOpen)
	}
}

func TestDefaultSpecHostnameDefault(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}

	spec := DefaultSpec(DefaultParams{
		Home:       home,
		ProjectDir: proj,
		Hostname:   "",
	})

	if spec.Hostname != "corral" {
		t.Errorf("Hostname default = %q, want corral", spec.Hostname)
	}
}

func TestExpandPathLiteral(t *testing.T) {
	path := "/usr/bin"
	got, ok := ExpandPath(path, map[string]string{})
	if !ok || got != path {
		t.Errorf("ExpandPath(%q, {}) = (%q, %v), want (%q, true)", path, got, ok, path)
	}
}

func TestArchForGOOSUnsupported(t *testing.T) {
	if got := archForGOOS("windows"); got != "" {
		t.Errorf("archForGOOS(windows) = %q, want empty string", got)
	}
}

func TestArchForGOOSLinux(t *testing.T) {
	if got := archForGOOS("linux"); got != "linux" {
		t.Errorf("archForGOOS(linux) = %q, want linux", got)
	}
}

func TestArchForGOOSDarwin(t *testing.T) {
	if got := archForGOOS("darwin"); got != "macos" {
		t.Errorf("archForGOOS(darwin) = %q, want macos", got)
	}
}

func TestRenderPermissionsDocEmptyFlags(t *testing.T) {
	rules := []Rule{
		{
			Path:            "/bin",
			Description:     "system binaries",
			Writeable:       false,
			Optional:        false,
			Recursive:       nil,
			Regex:           false,
			Create:          false,
			ResolveSymlinks: false,
		},
	}

	doc := RenderPermissionsDoc(rules)

	// The table row format is: | `path` | access | flags | description |
	// Note: RenderPermissionsDoc renders the rule for each arch, so search the entire doc.
	expectedRow := "| `" + rules[0].Path + "` | ro | — | system binaries |"
	if !stringInLines(splitLines(doc), expectedRow) {
		t.Errorf("RenderPermissionsDoc with no flags must show em-dash (—) in row %q; not found in doc", expectedRow)
	}
}

func TestRenderPermissionsDocMultipleFlags(t *testing.T) {
	falseVal := false
	rules := []Rule{
		{
			Path:            "/var/run/example",
			Description:     "test rule",
			Writeable:       false,
			Optional:        true,
			Recursive:       &falseVal, // false => "node"
			Regex:           false,
			Create:          true,
			ResolveSymlinks: false,
		},
	}

	doc := RenderPermissionsDoc(rules)

	// Note: RenderPermissionsDoc renders the rule for each arch, so search the entire doc.
	expectedRow := "| `" + rules[0].Path + "` | ro | optional, node, create | test rule |"
	if !stringInLines(splitLines(doc), expectedRow) {
		t.Errorf("RenderPermissionsDoc with optional+node+create must show comma-separated flags in row %q; not found in doc", expectedRow)
	}
}

// TestDefaultSpecCreatesAgentConfigDir verifies DefaultSpec creates
// the AgentConfigDir (with mode 0o700) if it does not exist, so a first run
// with a non-existent ~/.claude does not fail the bind.
func TestDefaultSpecCreatesAgentConfigDir(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}

	configDir := filepath.Join(home, "nonexistent", "nested", ".claude")

	spec := DefaultSpec(DefaultParams{
		Home:           home,
		ProjectDir:     proj,
		AgentConfigDir: configDir,
	})

	fi, err := os.Stat(configDir)
	if err != nil {
		t.Fatalf("DefaultSpec must create AgentConfigDir; stat failed: %v", err)
	}
	if !fi.IsDir() {
		t.Errorf("AgentConfigDir must be a directory")
	}
	mode := fi.Mode().Perm()
	if mode != 0o700 {
		t.Errorf("AgentConfigDir mode = 0o%o, want 0o700", mode)
	}

	if spec.Tokens["AGENT_CONFIG_DIR"] != configDir {
		t.Errorf("AGENT_CONFIG_DIR token = %q, want %q", spec.Tokens["AGENT_CONFIG_DIR"], configDir)
	}
}

func TestBaselineRulesNonEmpty(t *testing.T) {
	rules := BaselineRules()
	if len(rules) == 0 {
		t.Fatal("BaselineRules must return a non-empty slice")
	}
}

func stringInLines(lines []string, want string) bool {
	for _, line := range lines {
		if line == want {
			return true
		}
	}
	return false
}

func splitLines(doc string) []string {
	var lines []string
	var current string
	for _, ch := range doc {
		if ch == '\n' {
			lines = append(lines, current)
			current = ""
		} else {
			current += string(ch)
		}
	}
	if current != "" {
		lines = append(lines, current)
	}
	return lines
}
