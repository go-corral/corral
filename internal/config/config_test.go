package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-corral/corral/internal/providers/env"
	"github.com/go-corral/corral/internal/providers/gitlab"
	"github.com/go-corral/corral/internal/providers/kubernetes"
)

// loadFrom is a test helper: write the given layer contents (empty = absent) and
// load with everything pointed at temp paths so the real ~/.config is untouched.
func loadFrom(t *testing.T, home, global, project, local string, profiles ...string) (*Config, []Source, error) {
	t.Helper()
	dir := t.TempDir()
	globalPath := filepath.Join(dir, "global.yml")
	projDir := filepath.Join(dir, "proj")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if global != "" {
		writeFile(t, globalPath, global)
	}
	if project != "" {
		writeFile(t, filepath.Join(projDir, ".corral.yml"), project)
	}
	if local != "" {
		writeFile(t, filepath.Join(projDir, ".corral.local.yml"), local)
	}
	if home == "" {
		home = dir
	}
	return Load(LoadOptions{Home: home, GlobalPath: globalPath, ProjectDir: projDir, Profiles: profiles})
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, _, err := loadFrom(t, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Net != NetOpen {
		t.Errorf("default net = %q, want open", cfg.Net)
	}
	if cfg.Hostname != "corral" {
		t.Errorf("default hostname = %q", cfg.Hostname)
	}
	if !containsStr(cfg.Providers.Env.Passthrough, "TERM") {
		t.Errorf("default passthrough missing TERM: %v", cfg.Providers.Env.Passthrough)
	}
}

func TestAlwaysBlockedSetEnforced(t *testing.T) {
	home := "/home/u"
	cfg, _, err := loadFrom(t, home, "", "providers: {block: {directories: [/data/secrets]}}", "")
	if err != nil {
		t.Fatal(err)
	}
	eff := cfg.EffectiveBlockedPaths(home)
	for _, must := range []string{home + "/.ssh", home + "/.gnupg", home + "/.aws"} {
		if !containsStr(eff, must) {
			t.Errorf("always-blocked path %q missing from %v", must, eff)
		}
	}
	if !containsStr(eff, "/data/secrets") {
		t.Errorf("config blocked path not added: %v", eff)
	}
}

func TestAlwaysBlockedDedupAndExpansion(t *testing.T) {
	home := "/home/alice"
	// Config replicates floor paths in mixed notation (tilde + expanded).
	cfg, _, err := loadFrom(t, home, "", "providers: {block: {directories: [~/.ssh, /home/alice/.gnupg]}}", "")
	if err != nil {
		t.Fatal(err)
	}
	eff := cfg.EffectiveBlockedPaths(home)
	if len(eff) != 6 {
		t.Errorf("expected 6 deduped paths (always-blocked set only), got %d: %v", len(eff), eff)
	}
}

func TestScalarOverrideAndListMerge(t *testing.T) {
	home := "/home/u"
	global := "hostname: global-host\nproviders:\n  paths:\n    ro: [/a, /b]\n"
	project := "hostname: proj-host\n"
	local := "providers:\n  paths:\n    ro: [/c, /a]\n" // /a repeated — must de-dupe
	cfg, _, err := loadFrom(t, home, global, project, local)
	if err != nil {
		t.Fatal(err)
	}
	// Scalars: the later layer wins.
	if cfg.Hostname != "proj-host" {
		t.Errorf("hostname = %q, want proj-host (project overrides global)", cfg.Hostname)
	}
	// Lists: append-unique across layers (base order first, new entries appended,
	// duplicates dropped). paths.ro defaults to [], so this is clean.
	if strings.Join(cfg.Providers.Paths.RO, ",") != "/a,/b,/c" {
		t.Errorf("paths.ro = %v, want [/a /b /c] (append-unique merge)", cfg.Providers.Paths.RO)
	}
}

func TestAgentArgsConcatenateAcrossLayers(t *testing.T) {
	home := "/home/u"
	global := "agents:\n  claude:\n    args: [--model, opus]\n"
	project := "agents:\n  claude:\n    args: [--add-dir, /a, --add-dir, /b]\n"
	local := "profiles:\n  fast:\n    agents:\n      claude:\n        args: [--model, haiku]\n"
	for _, tc := range []struct {
		profiles []string
		want     []string
	}{
		{nil, []string{"--model", "opus", "--add-dir", "/a", "--add-dir", "/b"}},
		{[]string{"fast"}, []string{"--model", "opus", "--add-dir", "/a", "--add-dir", "/b", "--model", "haiku"}},
	} {
		cfg, _, err := loadFrom(t, home, global, project, local, tc.profiles...)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cfg.AgentArgs(), tc.want) {
			t.Errorf("profiles %v: agents.claude.args = %v, want %v (concatenated, not deduplicated)", tc.profiles, cfg.AgentArgs(), tc.want)
		}
	}
}

func TestPiArgsConcatenateAcrossLayers(t *testing.T) {
	home := "/home/u"
	global := "agent: pi\nagents:\n  pi:\n    args: [--model, opus]\n"
	local := "agents:\n  pi:\n    args: [--model, sonnet]\n"
	cfg, _, err := loadFrom(t, home, global, "", local)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--model", "opus", "--model", "sonnet"}
	if !slices.Equal(cfg.AgentArgs(), want) {
		t.Errorf("agents.pi.args = %v, want %v", cfg.AgentArgs(), want)
	}
}

func TestProfileAgentArgsConcatenateAcrossLayers(t *testing.T) {
	home := "/home/u"
	global := "profiles:\n  p:\n    agents:\n      claude:\n        args: [--add-dir, /a]\n"
	local := "profiles:\n  p:\n    agents:\n      claude:\n        args: [--add-dir, /b]\n"
	cfg, _, err := loadFrom(t, home, global, "", local, "p")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--add-dir", "/a", "--add-dir", "/b"}
	if !slices.Equal(cfg.AgentArgs(), want) {
		t.Errorf("agents.claude.args = %v, want %v", cfg.AgentArgs(), want)
	}
}

func TestEnvPassthroughAppendUnique(t *testing.T) {
	home := "/home/u"
	global := "providers:\n  env:\n    passthrough: [FOO_GLOBAL]\n"
	local := "providers:\n  env:\n    passthrough: [BAR_LOCAL, FOO_GLOBAL]\n" // FOO_GLOBAL repeated
	cfg, _, err := loadFrom(t, home, global, "", local)
	if err != nil {
		t.Fatal(err)
	}
	// Both layers' vars are present (append-unique union).
	if !containsStr(cfg.Providers.Env.Passthrough, "FOO_GLOBAL") || !containsStr(cfg.Providers.Env.Passthrough, "BAR_LOCAL") {
		t.Errorf("passthrough should union all layers: %v", cfg.Providers.Env.Passthrough)
	}
	// The built-in defaults still apply (additive — defaults are never dropped).
	if !containsStr(cfg.Providers.Env.Passthrough, "TERM") {
		t.Errorf("default passthrough TERM must persist under append-unique merge: %v", cfg.Providers.Env.Passthrough)
	}
	// De-duplicated: FOO_GLOBAL appears once despite being in two layers.
	n := 0
	for _, p := range cfg.Providers.Env.Passthrough {
		if p == "FOO_GLOBAL" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("append-unique must de-dupe FOO_GLOBAL, got %d copies: %v", n, cfg.Providers.Env.Passthrough)
	}
}

func TestEnvPassthroughNameValidation(t *testing.T) {
	// Names that cannot be real env vars are rejected at load time (else they would
	// silently never match and never forward).
	bad := []string{
		"providers:\n  env:\n    passthrough: [\"MY VAR\"]\n", // embedded space
		"providers:\n  env:\n    passthrough: [AWS_*]\n",      // wildcard
		"providers:\n  env:\n    passthrough: [\"1ABC\"]\n",   // leading digit
		"providers:\n  env:\n    passthrough: [\"\"]\n",       // empty
	}
	for _, g := range bad {
		if _, _, err := loadFrom(t, "/home/u", g, "", ""); err == nil {
			t.Errorf("expected validation error for invalid passthrough name in %q", g)
		}
	}
	// A valid name (and the digits-after-first case) passes.
	if _, _, err := loadFrom(t, "/home/u", "providers:\n  env:\n    passthrough: [MY_VAR2]\n", "", ""); err != nil {
		t.Errorf("valid passthrough name rejected: %v", err)
	}
}

func TestEnvSetDecode(t *testing.T) {
	cfg, _, err := loadFrom(t, "/home/u", "providers:\n  env:\n    set:\n      - {name: FOO, value: bar}\n      - {name: BAZ, value: qux}\n", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Providers.Env.Set) != 2 {
		t.Fatalf("env.set should decode 2 entries, got %d: %v", len(cfg.Providers.Env.Set), cfg.Providers.Env.Set)
	}
	if cfg.Providers.Env.Set[0] != (env.Var{Name: "FOO", Value: "bar"}) || cfg.Providers.Env.Set[1] != (env.Var{Name: "BAZ", Value: "qux"}) {
		t.Errorf("env.set decoded wrong: %+v", cfg.Providers.Env.Set)
	}
}

func TestEnvSetNameValidation(t *testing.T) {
	bad := []string{
		"providers:\n  env:\n    set:\n      - {name: \"MY VAR\", value: x}\n", // embedded space
		"providers:\n  env:\n    set:\n      - {name: \"1ABC\", value: x}\n",   // leading digit
		"providers:\n  env:\n    set:\n      - {name: \"\", value: x}\n",       // empty
	}
	for _, g := range bad {
		if _, _, err := loadFrom(t, "/home/u", g, "", ""); err == nil {
			t.Errorf("expected validation error for invalid env.set name in %q", g)
		}
	}
	if _, _, err := loadFrom(t, "/home/u", "providers:\n  env:\n    set:\n      - {name: MY_VAR2, value: x}\n", "", ""); err != nil {
		t.Errorf("valid env.set name rejected: %v", err)
	}
}

func TestEnvSetReservedRejected(t *testing.T) {
	// corral-controlled vars must not be settable, so a config typo can never unset the
	// sandbox marker or flip the connector kill switch.
	for _, name := range []string{"CORRAL_SANDBOX", "CORRAL_GLOBAL_CONFIG", "CORRAL_PROFILES", "CORRAL_AUDIT_PATH", "CORRAL_PROVIDER_NOTES", "CORRAL_BACKEND_NOTES", "ENABLE_CLAUDEAI_MCP_SERVERS"} {
		g := "providers:\n  env:\n    set:\n      - {name: " + name + ", value: x}\n"
		if _, _, err := loadFrom(t, "/home/u", g, "", ""); err == nil {
			t.Errorf("expected reserved env.set name %q to be rejected", name)
		}
	}
}

func TestEnvSetPassthroughConflict(t *testing.T) {
	// A name may be forwarded or set, never both.
	g := "providers:\n  env:\n    passthrough: [MY_VAR]\n    set:\n      - {name: MY_VAR, value: x}\n"
	if _, _, err := loadFrom(t, "/home/u", g, "", ""); err == nil {
		t.Error("expected conflict error when a name is in both env.passthrough and env.set")
	}
	// Conflict with a default passthrough name (TERM) is caught too — the default list is
	// always merged in.
	g2 := "providers:\n  env:\n    set:\n      - {name: TERM, value: x}\n"
	if _, _, err := loadFrom(t, "/home/u", g2, "", ""); err == nil {
		t.Error("expected conflict error against the default passthrough (TERM)")
	}
}

func TestEnvSetDuplicateRejected(t *testing.T) {
	// Same name twice in one layer.
	g := "providers:\n  env:\n    set:\n      - {name: FOO, value: a}\n      - {name: FOO, value: b}\n"
	if _, _, err := loadFrom(t, "/home/u", g, "", ""); err == nil {
		t.Error("expected duplicate env.set name to be rejected")
	}
	// Same name, conflicting value across layers: unionAny keeps both entries → duplicate.
	global := "providers:\n  env:\n    set:\n      - {name: FOO, value: a}\n"
	local := "providers:\n  env:\n    set:\n      - {name: FOO, value: b}\n"
	if _, _, err := loadFrom(t, "/home/u", global, "", local); err == nil {
		t.Error("expected conflicting same-name env.set values across layers to be rejected")
	}
}

func TestEnvSetLayeredMerge(t *testing.T) {
	home := "/home/u"
	// Identical entry in two layers collapses to one (no duplicate error); a second layer
	// adds a new entry.
	global := "providers:\n  env:\n    set:\n      - {name: FOO, value: bar}\n"
	local := "providers:\n  env:\n    set:\n      - {name: FOO, value: bar}\n      - {name: BAZ, value: qux}\n"
	cfg, _, err := loadFrom(t, home, global, "", local)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Providers.Env.Set) != 2 {
		t.Fatalf("identical entry should collapse and the new one append: got %v", cfg.Providers.Env.Set)
	}
	var foo, baz int
	for _, e := range cfg.Providers.Env.Set {
		switch e.Name {
		case "FOO":
			foo++
		case "BAZ":
			baz++
		}
	}
	if foo != 1 || baz != 1 {
		t.Errorf("merged env.set should be FOO=1,BAZ=1, got FOO=%d,BAZ=%d: %v", foo, baz, cfg.Providers.Env.Set)
	}
}

func TestProfileCanAddEnvSet(t *testing.T) {
	home := "/home/u"
	global := "profiles:\n  stub:\n    providers:\n      env:\n        set:\n          - {name: API_URL, value: http://stub}\n"
	cfg, _, err := loadFrom(t, home, global, "", "", "stub")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Providers.Env.Set) != 1 || cfg.Providers.Env.Set[0] != (env.Var{Name: "API_URL", Value: "http://stub"}) {
		t.Errorf("profile should add the env.set entry: %v", cfg.Providers.Env.Set)
	}
}

// A line repeated within one layer collapses to one. This depends on the default key:
// unionAny only merges append-unique when both layers carry it.
func TestNotesLinesDuplicateCollapses(t *testing.T) {
	home := "/home/u"
	local := "providers:\n  notes:\n    agent: [\"A\", \"A\"]\n"
	cfg, _, err := loadFrom(t, home, "", "", local)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Providers.Notes.Agent; len(got) != 1 || got[0] != "A" {
		t.Errorf("providers.notes.agent = %v, want [A]", got)
	}
}

// The layer merge dedups raw values only, so the same line with different
// surrounding whitespace in two layers collapses at trim time, not in the merge.
func TestNotesLinesWhitespaceVariantCollapses(t *testing.T) {
	home := "/home/u"
	global := "providers:\n  notes:\n    agent: [\"A\"]\n"
	local := "providers:\n  notes:\n    agent: [\"  A  \"]\n"
	cfg, _, err := loadFrom(t, home, "", global, local)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Providers.Notes.Lines(); len(got) != 1 || got[0] != "A" {
		t.Errorf("providers.notes.agent lines = %v, want [A]", got)
	}
}

// A validation error from the notes provider surfaces from Load, naming the field.
func TestNotesLinesValidationErrorSurfacesFromLoad(t *testing.T) {
	home := "/home/u"
	project := "providers:\n  notes:\n    agent: [\"   \"]\n"
	if _, _, err := loadFrom(t, home, "", project, ""); err == nil || !strings.Contains(err.Error(), "providers.notes.agent") {
		t.Errorf("Load() = %v, want an error naming providers.notes.agent", err)
	}
}

func TestClaudeaiConnectorsDefaultsOff(t *testing.T) {
	cfg, _, err := loadFrom(t, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agents.Claude.ClaudeaiConnectors {
		t.Error("claude.ai connectors must default to false (deny-by-default)")
	}
}

func TestClaudeaiConnectorsOptIn(t *testing.T) {
	cfg, _, err := loadFrom(t, "/home/u", "agents:\n  claude:\n    claudeaiConnectors: true", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Agents.Claude.ClaudeaiConnectors {
		t.Error("agents.claude.claudeaiConnectors: true should enable connectors")
	}
}

// The phone-home knobs default to the hardened (disabled) value; attributionHeader defaults on
// (Claude's own default). AgentEnv must mirror the config, so the sandbox sets the right kill
// switches: hardened defaults set the three DISABLE_* vars and omit CLAUDE_CODE_ATTRIBUTION_HEADER.
func TestClaudePrivacyDefaults(t *testing.T) {
	cfg, _, err := loadFrom(t, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Agents.Claude
	if c.Telemetry || c.ErrorReporting || c.FeedbackSurvey {
		t.Errorf("phone-home knobs must default false (hardened), got telemetry=%v errorReporting=%v feedbackSurvey=%v",
			c.Telemetry, c.ErrorReporting, c.FeedbackSurvey)
	}
	if !c.AttributionHeader {
		t.Error("attributionHeader must default true (Claude's own default)")
	}
	env := cfg.AgentEnv()
	for _, name := range []string{"DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"} {
		if env[name] != "1" {
			t.Errorf("AgentEnv must carry the hardened phone-home defaults, got %+v", env)
		}
	}
	if _, ok := env["CLAUDE_CODE_ATTRIBUTION_HEADER"]; ok {
		t.Error("AgentEnv must omit CLAUDE_CODE_ATTRIBUTION_HEADER for the true attributionHeader default")
	}
	if c.AgentView {
		t.Error("agentView must default false")
	}
	if env["CLAUDE_CODE_DISABLE_AGENT_VIEW"] != "1" {
		t.Errorf("AgentEnv must set CLAUDE_CODE_DISABLE_AGENT_VIEW=1 for the false agentView default, got %+v", env)
	}
}

func TestClaudePrivacyOptIn(t *testing.T) {
	cfg, _, err := loadFrom(t, "/home/u",
		"agents:\n  claude:\n    telemetry: true\n    errorReporting: true\n    feedbackSurvey: true\n    attributionHeader: false\n    agentView: true", "", "")
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Agents.Claude
	if !c.Telemetry || !c.ErrorReporting || !c.FeedbackSurvey {
		t.Errorf("privacy knobs set true must decode true, got %+v", c)
	}
	if c.AttributionHeader {
		t.Error("attributionHeader: false must decode false")
	}
	if !c.AgentView {
		t.Error("agentView: true must decode true")
	}
	if _, ok := cfg.AgentEnv()["CLAUDE_CODE_DISABLE_AGENT_VIEW"]; ok {
		t.Error("AgentEnv must omit CLAUDE_CODE_DISABLE_AGENT_VIEW when agentView is true")
	}
}

func TestProfileCanOptInExtraEnv(t *testing.T) {
	// With append-unique merge, a profile only needs to list the extra var; it
	// unions with the base passthrough rather than replacing it.
	home := "/home/u"
	global := "profiles:\n  vault:\n    providers:\n      env:\n        passthrough: [ANSIBLE_VAULT_PASSWORD]\n"
	cfg, _, err := loadFrom(t, home, global, "", "", "vault")
	if err != nil {
		t.Fatal(err)
	}
	if !containsStr(cfg.Providers.Env.Passthrough, "ANSIBLE_VAULT_PASSWORD") {
		t.Errorf("profile should add the vault var to passthrough: %v", cfg.Providers.Env.Passthrough)
	}
	if !containsStr(cfg.Providers.Env.Passthrough, "TERM") {
		t.Errorf("profile must extend (not replace) the base passthrough: %v", cfg.Providers.Env.Passthrough)
	}
}

func TestProfileOverlay(t *testing.T) {
	home := "/home/u"
	global := "hostname: base\nprofiles:\n  alt:\n    hostname: alt-host\n"
	cfg, srcs, err := loadFrom(t, home, global, "", "", "alt")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hostname != "alt-host" {
		t.Errorf("profile not applied: hostname = %q", cfg.Hostname)
	}
	if cfg.Profiles != nil {
		t.Errorf("effective config should not carry profiles: %v", cfg.Profiles)
	}
	if !hasSource(srcs, "profile") {
		t.Errorf("profile source not recorded: %v", srcs)
	}
}

// Repeating --profile stacks the named profiles as successive merge layers in CLI order:
// a scalar takes the last profile that set it, a list append-uniques across the base and
// every profile, and each profile is recorded as its own source in application order.
func TestProfileStacking(t *testing.T) {
	home := "/home/u"
	global := "hostname: base\n" +
		"providers:\n  paths:\n    ro: [/base]\n" +
		"profiles:\n" +
		"  one:\n    hostname: one-host\n    providers:\n      paths:\n        ro: [/one]\n" +
		"  two:\n    hostname: two-host\n    providers:\n      paths:\n        ro: [/two, /base]\n"
	cfg, srcs, err := loadFrom(t, home, global, "", "", "one", "two")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hostname != "two-host" {
		t.Errorf("later profile must win the scalar: hostname = %q, want two-host", cfg.Hostname)
	}
	if got := strings.Join(cfg.Providers.Paths.RO, ","); got != "/base,/one,/two" {
		t.Errorf("paths.ro = %v, want [/base /one /two] (append-unique across base + both profiles)", cfg.Providers.Paths.RO)
	}
	var applied []string
	for _, s := range srcs {
		if s.Kind == "profile" {
			applied = append(applied, s.Path)
		}
	}
	if strings.Join(applied, ",") != "one,two" {
		t.Errorf("profile sources = %v, want [one two] in selection order", applied)
	}
}

// A bad name anywhere in the stack fails the whole load, naming the offender.
func TestProfileStackingUnknownName(t *testing.T) {
	global := "profiles:\n  one:\n    hostname: one-host\n"
	_, _, err := loadFrom(t, "/home/u", global, "", "", "one", "nope")
	if err == nil || !strings.Contains(err.Error(), "not found") || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("expected not-found error naming \"nope\", got %v", err)
	}
}

// Selecting the same profile twice is a mistake, not a no-op: a repeated name means the
// user expected two different overlays.
func TestProfileStackingDuplicate(t *testing.T) {
	global := "profiles:\n  one:\n    hostname: one-host\n"
	_, _, err := loadFrom(t, "/home/u", global, "", "", "one", "one")
	if err == nil || !strings.Contains(err.Error(), "selected more than once") {
		t.Fatalf("expected duplicate-selection error, got %v", err)
	}
}

func TestProfileNotFound(t *testing.T) {
	_, _, err := loadFrom(t, "/home/u", "hostname: base", "", "", "nope")
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected profile-not-found error, got %v", err)
	}
}

// The yaml line numbers must point into the file that has the key, not into the merged config.
func TestUnknownKeyErrorNamesFileAndLine(t *testing.T) {
	global := "hostname: global-host\n"
	project := "hostname: proj-host\nproviders:\n  paths:\n    rwx: [/a]\n"
	_, _, err := loadFrom(t, "/home/u", global, project, "")
	if err == nil {
		t.Fatal("unknown key should fail closed, got nil error")
	}
	for _, want := range []string{filepath.Join("proj", ".corral.yml"), "line 4"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q; got:\n%v", want, err)
		}
	}
}

func TestUnknownKeyInUnselectedProfileFailsClosed(t *testing.T) {
	global := "profiles:\n  k8s:\n    hostnmae: k8s-host\n"
	_, _, err := loadFrom(t, "/home/u", global, "", "")
	if err == nil {
		t.Fatal("unknown key in an unselected profile should fail closed, got nil error")
	}
	if !strings.Contains(err.Error(), "global.yml") {
		t.Errorf("error should name the global file; got:\n%v", err)
	}
}

func TestBlankLayerFilesLoad(t *testing.T) {
	for name, content := range map[string]string{
		"whitespace":   " \n\t\n",
		"comment-only": "# nothing here\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, srcs, err := loadFrom(t, "", content, content, content)
			if err != nil {
				t.Fatalf("Load() = %v, want no error", err)
			}
			if len(srcs) != 4 {
				t.Errorf("sources = %+v, want defaults plus three file layers", srcs)
			}
		})
	}
}

func TestYAMLListAtRootRejected(t *testing.T) {
	if _, _, err := loadFrom(t, "/home/u", "- a\n- b\n", "", ""); err == nil {
		t.Fatal("expected error when a config layer is a YAML list, got nil")
	}
}

func TestNetValidation(t *testing.T) {
	if _, _, err := loadFrom(t, "/home/u", "net: bogus", "", ""); err == nil {
		t.Error("expected error for invalid net value")
	}
	if _, _, err := loadFrom(t, "/home/u", "net: none", "", ""); err == nil {
		t.Error("expected error for net: none (not implemented)")
	}
}

func TestMachValidation(t *testing.T) {
	const base = "sandbox:\n  seatbelt:\n    mach:\n      "
	if _, _, err := loadFrom(t, "/home/u", base+"lookup: strict\n", "", ""); err != nil {
		t.Errorf("mach.lookup: strict should be valid, got %v", err)
	}
	if _, _, err := loadFrom(t, "/home/u", base+"lookup: bogus\n", "", ""); err == nil {
		t.Error("expected error for invalid mach.lookup value")
	}
	if _, _, err := loadFrom(t, "/home/u", base+"allow: [\"com.apple.foo\", \"bad name\"]\n", "", ""); err == nil {
		t.Error("expected error for mach.allow entry with whitespace")
	}
	if _, _, err := loadFrom(t, "/home/u", base+"allow: [\"*\"]\n", "", ""); err == nil {
		t.Error("expected error for bare '*' mach.allow entry (matches every Mach service)")
	}
	if _, _, err := loadFrom(t, "/home/u", base+"allow: [\"com.apple.foo\", \"com.apple.bar.*\"]\n", "", ""); err != nil {
		t.Errorf("valid mach.allow should pass, got %v", err)
	}
}

// The default (no config) mach posture is strict — deny-default mach-lookup. An explicit
// lookup: open is the opt-out.
func TestMachDefaultsToStrict(t *testing.T) {
	cfg, _, err := loadFrom(t, "/home/u", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Sandbox.Seatbelt.Mach.Strict() {
		t.Errorf("default mach posture should be strict, got lookup=%q", cfg.Sandbox.Seatbelt.Mach.Lookup)
	}

	open, _, err := loadFrom(t, "/home/u", "sandbox:\n  seatbelt:\n    mach:\n      lookup: open\n", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if open.Sandbox.Seatbelt.Mach.Strict() {
		t.Error("lookup: open must opt out of strict")
	}
}

// The default (no config) keeps the macOS per-user temp directory denied; grantUserTemp: true
// is the opt-in.
func TestGrantUserTempDefaultsToFalse(t *testing.T) {
	cfg, _, err := loadFrom(t, "/home/u", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sandbox.Seatbelt.GrantUserTemp {
		t.Error("grantUserTemp should default to false")
	}

	on, _, err := loadFrom(t, "/home/u", "sandbox:\n  seatbelt:\n    grantUserTemp: true\n", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !on.Sandbox.Seatbelt.GrantUserTemp {
		t.Error("sandbox.seatbelt.grantUserTemp: true must load")
	}
}

func TestMountOverlapAlwaysBlockedRejected(t *testing.T) {
	if _, _, err := loadFrom(t, "/home/u", "providers:\n  paths:\n    rw: [~/.ssh]\n", "", ""); err == nil ||
		!strings.Contains(err.Error(), "always-blocked path") {
		t.Fatalf("expected always-blocked overlap rejection, got %v", err)
	}
	// A nested path under a floor dir is also rejected.
	if _, _, err := loadFrom(t, "/home/u", "providers:\n  paths:\n    ro: [~/.ssh/sub]\n", "", ""); err == nil {
		t.Fatal("expected rejection of a mount under an always-blocked path")
	}
	// Mounting an ancestor of the floor (the home dir) is allowed (re-masked).
	if _, _, err := loadFrom(t, "/home/u", "providers:\n  paths:\n    rw: [/home/u]\n", "", ""); err != nil {
		t.Errorf("mounting an ancestor of the floor should be allowed, got %v", err)
	}
}

func TestPolicySecretScanDefaults(t *testing.T) {
	cfg, _, err := loadFrom(t, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.SecretScan.EntropyThreshold != 0 {
		t.Errorf("default entropyThreshold = %v, want 0 (off)", cfg.Policy.SecretScan.EntropyThreshold)
	}
	if len(cfg.Policy.SecretScan.SkipPaths) != 0 {
		t.Errorf("default skipPaths = %v, want empty", cfg.Policy.SecretScan.SkipPaths)
	}
}

func TestPolicySecretScanConfig(t *testing.T) {
	home := "/home/alice"
	global := "policy:\n  secretScan:\n    entropyThreshold: 4.3\n    skipPaths: [~/vault, /srv/secrets]\n"
	cfg, _, err := loadFrom(t, home, global, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.SecretScan.EntropyThreshold != 4.3 {
		t.Errorf("entropyThreshold = %v, want 4.3", cfg.Policy.SecretScan.EntropyThreshold)
	}
	if cfg.Policy.SecretScan.SkipPaths[0] != "/home/alice/vault" {
		t.Errorf("skipPaths[0] = %q, want ~ expanded", cfg.Policy.SecretScan.SkipPaths[0])
	}
}

func TestPolicyPathListsLoadAndMerge(t *testing.T) {
	cfg, _, err := loadFrom(t, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Policy.SecretScan.SkipPaths) != 0 || len(cfg.Policy.SecretScan.IncludePaths) != 0 ||
		len(cfg.Policy.PathPattern.SkipPaths) != 0 || len(cfg.Policy.PathPattern.IncludePaths) != 0 {
		t.Errorf("default policy path lists must be empty, got secretScan=%+v pathPattern=%+v",
			cfg.Policy.SecretScan, cfg.Policy.PathPattern)
	}

	global := "policy:\n" +
		"  secretScan:\n" +
		"    skipPaths: [/g/skip]\n" +
		"    includePaths: [/g/inc]\n" +
		"  pathPattern:\n" +
		"    skipPaths: [/g/pskip]\n" +
		"    includePaths: [/g/pinc]\n"
	project := "policy:\n" +
		"  secretScan:\n" +
		"    skipPaths: [/g/skip, /p/skip]\n" +
		"    includePaths: [/p/inc]\n" +
		"  pathPattern:\n" +
		"    skipPaths: [/g/pskip, /p/pskip]\n" +
		"    includePaths: [/p/pinc]\n"
	local := "policy:\n" +
		"  secretScan:\n" +
		"    skipPaths: [/p/skip, /l/skip]\n" +
		"    includePaths: [/g/inc, /l/inc]\n" +
		"  pathPattern:\n" +
		"    skipPaths: [/p/pskip, /l/pskip]\n" +
		"    includePaths: [/l/pinc]\n"
	cfg, _, err = loadFrom(t, "/home/u", global, project, local)
	if err != nil {
		t.Fatal(err)
	}
	check := func(key string, got, want []string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
	check("policy.secretScan.skipPaths", cfg.Policy.SecretScan.SkipPaths, []string{"/g/skip", "/p/skip", "/l/skip"})
	check("policy.secretScan.includePaths", cfg.Policy.SecretScan.IncludePaths, []string{"/g/inc", "/p/inc", "/l/inc"})
	check("policy.pathPattern.skipPaths", cfg.Policy.PathPattern.SkipPaths, []string{"/g/pskip", "/p/pskip", "/l/pskip"})
	check("policy.pathPattern.includePaths", cfg.Policy.PathPattern.IncludePaths, []string{"/g/pinc", "/p/pinc", "/l/pinc"})
}

func TestPolicyRelativeEntriesResolvePerFile(t *testing.T) {
	dir := t.TempDir()
	globalPath := filepath.Join(dir, "global.yml")
	projDir := filepath.Join(dir, "app")
	subDir := filepath.Join(projDir, "cmd")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	projFile := filepath.Join(projDir, ".corral.yml")

	t.Run("dot and bare entry in the project file", func(t *testing.T) {
		writeFile(t, globalPath, "")
		writeFile(t, projFile, "policy:\n  secretScan:\n    skipPaths: [\".\", testdata]\n")
		cfg, _, err := Load(LoadOptions{Home: dir, GlobalPath: globalPath, ProjectDir: projDir})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{projDir, filepath.Join(projDir, "testdata")}
		if !slices.Equal(cfg.Policy.SecretScan.SkipPaths, want) {
			t.Errorf("skipPaths = %v, want %v", cfg.Policy.SecretScan.SkipPaths, want)
		}
	})

	t.Run("start from a subdirectory", func(t *testing.T) {
		writeFile(t, globalPath, "")
		writeFile(t, projFile, "policy:\n  secretScan:\n    skipPaths: [testdata]\n")
		cfg, _, err := Load(LoadOptions{Home: dir, GlobalPath: globalPath, ProjectDir: subDir})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{filepath.Join(projDir, "testdata")}
		if !slices.Equal(cfg.Policy.SecretScan.SkipPaths, want) {
			t.Errorf("skipPaths = %v, want %v", cfg.Policy.SecretScan.SkipPaths, want)
		}
	})

	t.Run("same entry in two files", func(t *testing.T) {
		writeFile(t, globalPath, "policy:\n  secretScan:\n    skipPaths: [keys]\n")
		writeFile(t, projFile, "policy:\n  secretScan:\n    skipPaths: [keys]\n")
		cfg, _, err := Load(LoadOptions{Home: dir, GlobalPath: globalPath, ProjectDir: projDir})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{filepath.Join(dir, "keys"), filepath.Join(projDir, "keys")}
		if !slices.Equal(cfg.Policy.SecretScan.SkipPaths, want) {
			t.Errorf("skipPaths = %v, want %v", cfg.Policy.SecretScan.SkipPaths, want)
		}
	})

	t.Run("entry in a selected profile", func(t *testing.T) {
		writeFile(t, globalPath, "profiles:\n  crypto:\n    policy:\n      pathPattern:\n        skipPaths: [keys]\n")
		writeFile(t, projFile, "")
		cfg, _, err := Load(LoadOptions{Home: dir, GlobalPath: globalPath, ProjectDir: projDir, Profiles: []string{"crypto"}})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{filepath.Join(dir, "keys")}
		if !slices.Equal(cfg.Policy.PathPattern.SkipPaths, want) {
			t.Errorf("skipPaths = %v, want %v", cfg.Policy.PathPattern.SkipPaths, want)
		}
	})
}

func TestPolicyIncludePathsEscapeGlobChars(t *testing.T) {
	dir := t.TempDir()
	checkout := filepath.Join(dir, "app[1]")
	globalPath := filepath.Join(dir, "global.yml")
	if err := os.MkdirAll(checkout, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, globalPath, "")
	writeFile(t, filepath.Join(checkout, ".corral.yml"),
		"policy:\n  pathPattern:\n    skipPaths: [keys]\n    includePaths: [prod/*.pem]\n")
	cfg, _, err := Load(LoadOptions{Home: dir, GlobalPath: globalPath, ProjectDir: checkout})
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "app[1]", "keys"); cfg.Policy.PathPattern.SkipPaths[0] != want {
		t.Errorf("skipPaths[0] = %q, want the literal %q", cfg.Policy.PathPattern.SkipPaths[0], want)
	}
	if want := dir + `/app\[1]/prod/*.pem`; cfg.Policy.PathPattern.IncludePaths[0] != want {
		t.Errorf("includePaths[0] = %q, want %q", cfg.Policy.PathPattern.IncludePaths[0], want)
	}
}

func TestPolicyIncludePathsTildeExpand(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "app[1]")
	global := "policy:\n  pathPattern:\n    includePaths: [~/vault/*.pem]\n"
	cfg, _, err := loadFrom(t, home, global, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if want := dir + `/app\[1]/vault/*.pem`; cfg.Policy.PathPattern.IncludePaths[0] != want {
		t.Errorf("includePaths[0] = %q, want %q", cfg.Policy.PathPattern.IncludePaths[0], want)
	}
}

func TestPolicyPathListValidation(t *testing.T) {
	cases := []struct {
		name  string
		yml   string
		wants []string
	}{
		{
			name:  "malformed pattern",
			yml:   "policy:\n  pathPattern:\n    includePaths: [\"prod/[a\"]\n",
			wants: []string{"policy.pathPattern.includePaths", "prod/[a"},
		},
		{
			name:  "empty entry",
			yml:   "policy:\n  secretScan:\n    skipPaths: [\"\"]\n",
			wants: []string{"policy.secretScan.skipPaths", `""`},
		},
		{
			name:  "home of another user",
			yml:   "policy:\n  secretScan:\n    skipPaths: [~bob/keys]\n",
			wants: []string{"policy.secretScan.skipPaths", "~bob/keys"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := loadFrom(t, "/home/u", c.yml, "", "")
			if err == nil {
				t.Fatalf("%s must be rejected", c.name)
			}
			for _, w := range c.wants {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q must name %q", err, w)
				}
			}
		})
	}
}

func TestPolicyPathEntryTypes(t *testing.T) {
	for _, section := range []string{"secretScan", "pathPattern"} {
		for _, key := range []string{"skipPaths", "includePaths"} {
			for _, value := range []string{"2024", "~"} {
				for _, profile := range []bool{false, true} {
					name := section + "/" + key + "/" + value
					if profile {
						name += "/profile"
					}
					t.Run(name, func(t *testing.T) {
						yml := "policy:\n  " + section + ":\n    " + key + ": [" + value + "]\n"
						if profile {
							yml = "profiles:\n  unused:\n    " + strings.ReplaceAll(strings.TrimSuffix(yml, "\n"), "\n", "\n    ") + "\n"
						}
						_, _, err := loadFrom(t, "", yml, "", "")
						if err == nil {
							t.Fatal("expected error")
						}
						for _, want := range []string{"global.yml", "policy." + section + "." + key, value, "quotes"} {
							if !strings.Contains(err.Error(), want) {
								t.Errorf("error %q lacks %q", err, want)
							}
						}
					})
				}
			}
		}
	}
}

func TestPolicyPathErrorMessage(t *testing.T) {
	for _, section := range []string{"secretScan", "pathPattern"} {
		for _, key := range []string{"skipPaths", "includePaths"} {
			for _, value := range []string{`""`, "~bob/keys"} {
				yml := "policy:\n  " + section + ":\n    " + key + ": [" + value + "]\n"
				_, _, err := loadFrom(t, "", yml, "", "")
				if err == nil || !strings.Contains(err.Error(), "relative") || strings.Contains(err.Error(), "must be an absolute or ~-prefixed path") {
					t.Errorf("%s.%s %s: %v", section, key, value, err)
				}
			}
		}
	}
}

func TestPolicyNegativeEntropyRejected(t *testing.T) {
	if _, _, err := loadFrom(t, "/home/u", "policy:\n  secretScan:\n    entropyThreshold: -1\n", "", ""); err == nil {
		t.Fatal("negative entropyThreshold must be rejected")
	}
}

func TestKubernetesConfigParsesPermissions(t *testing.T) {
	yml := `providers:
  kubernetes:
    enabled: true
    tokenLifetime: 10h
    as: cluster-admin
    serviceAccountNamespace: my-ns
    permissions:
      - clusterWide: true
        clusterRole: view
      - namespaceSelector:
          matchLabels: {team: platform}
          matchExpressions:
            - {key: env, operator: In, values: [staging, dev]}
        clusterRole: edit
      - namespaceSelector:
          matchLabels: {kubernetes.io/metadata.name: app}
        role: deployer
`
	cfg, _, err := loadFrom(t, "/home/u", yml, "", "")
	if err != nil {
		t.Fatal(err)
	}
	k := cfg.Providers.Kubernetes
	if !k.Enabled || k.As != "cluster-admin" || k.ServiceAccountNamespace != "my-ns" {
		t.Errorf("kubernetes scalars wrong: %+v", k)
	}
	if k.EffectiveTokenLifetime() != 10*time.Hour {
		t.Errorf("tokenLifetime = %v, want 10h", k.EffectiveTokenLifetime())
	}
	perms := k.EffectivePermissions()
	if len(perms) != 3 {
		t.Fatalf("want 3 permissions, got %d", len(perms))
	}
	if !perms[0].ClusterWide || perms[0].ClusterRole != "view" {
		t.Errorf("perm[0] wrong: %+v", perms[0])
	}
	if perms[1].NamespaceSelector == nil || perms[1].NamespaceSelector.MatchLabels["team"] != "platform" {
		t.Errorf("perm[1] selector wrong: %+v", perms[1])
	}
	if len(perms[1].NamespaceSelector.MatchExpressions) != 1 ||
		perms[1].NamespaceSelector.MatchExpressions[0].Operator != "In" {
		t.Errorf("perm[1] matchExpressions wrong: %+v", perms[1].NamespaceSelector)
	}
	if perms[2].Role != "deployer" || perms[2].NamespaceSelector == nil {
		t.Errorf("perm[2] wrong: %+v", perms[2])
	}
}

func TestKubernetesDefaultsApplyInCode(t *testing.T) {
	// Enabled with no explicit permissions/tokenLifetime → in-code defaults.
	cfg, _, err := loadFrom(t, "/home/u", "providers:\n  kubernetes:\n    enabled: true\n", "", "")
	if err != nil {
		t.Fatal(err)
	}
	perms := cfg.Providers.Kubernetes.EffectivePermissions()
	if len(perms) != 1 || !perms[0].ClusterWide || perms[0].ClusterRole != "view" {
		t.Errorf("default permissions = one cluster-wide bind to view, got %+v", perms)
	}
	if cfg.Providers.Kubernetes.EffectiveTokenLifetime() != 8*time.Hour {
		t.Errorf("default tokenLifetime = %v, want 8h (from defaultsYAML)", cfg.Providers.Kubernetes.EffectiveTokenLifetime())
	}
	// mode and serviceAccountNamespace are deliberately absent from defaultsYAML so
	// preProvisioned mode can require the namespace explicitly: the raw key stays empty
	// after the merge, while the in-code accessors still default.
	k := cfg.Providers.Kubernetes
	if k.Mode != "" || k.ServiceAccountNamespace != "" {
		t.Errorf("defaultsYAML must not set mode/serviceAccountNamespace (an unset namespace must stay detectable), got mode=%q ns=%q", k.Mode, k.ServiceAccountNamespace)
	}
	if k.EffectiveMode() != kubernetes.ModeManaged || k.EffectiveServiceAccountNamespace() != "corral" {
		t.Errorf("in-code defaults must still apply: mode=%q ns=%q", k.EffectiveMode(), k.EffectiveServiceAccountNamespace())
	}
}

// The preProvisioned mode config contract, through the real config layers: the key parses,
// and its two honesty rules are enforced by config.Validate even with the provider off.
func TestKubernetesPreProvisionedMode(t *testing.T) {
	cfg, _, err := loadFrom(t, "/home/u", "providers:\n  kubernetes:\n    enabled: true\n    mode: preProvisioned\n    serviceAccountNamespace: corral-team-a\n", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Providers.Kubernetes.EffectiveMode(); got != kubernetes.ModePreProvisioned {
		t.Errorf("mode should parse as preProvisioned, got %q", got)
	}

	for _, tc := range []struct {
		name string
		yml  string
	}{
		{"permissions are not corral's to manage", "providers:\n  kubernetes:\n    enabled: true\n    mode: preProvisioned\n    serviceAccountNamespace: corral-team-a\n    permissions:\n      - clusterWide: true\n        clusterRole: view\n"},
		{"the namespace must be explicit", "providers:\n  kubernetes:\n    enabled: true\n    mode: preProvisioned\n"},
		{"unknown mode", "providers:\n  kubernetes:\n    enabled: true\n    mode: managed-ish\n"},
		// Strict validation regardless of enabled (as for tokenLifetime): a malformed
		// block is caught before it is switched on.
		{"disabled still validates", "providers:\n  kubernetes:\n    mode: preProvisioned\n"},
	} {
		if _, _, err := loadFrom(t, "/home/u", tc.yml, "", ""); err == nil {
			t.Errorf("%s: config should be rejected", tc.name)
		}
	}
}

func TestKubernetesTokenLifetimeBounds(t *testing.T) {
	for _, tc := range []struct {
		lifetime string
		ok       bool
	}{
		{"8h", true}, {"24h", true}, {"90m", true},
		{"24h1m", false}, {"48h", false}, {"0h", false}, {"banana", false},
	} {
		yml := "providers:\n  kubernetes:\n    enabled: true\n    tokenLifetime: " + tc.lifetime + "\n"
		_, _, err := loadFrom(t, "/home/u", yml, "", "")
		if tc.ok && err != nil {
			t.Errorf("tokenLifetime %q should be accepted, got %v", tc.lifetime, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("tokenLifetime %q should be rejected", tc.lifetime)
		}
	}
}

// A cluster kubeconfig's ~ expands at load; a relative path stays relative and resolves against
// the directory the caller passes.
func TestKubernetesClusterKubeconfigPath(t *testing.T) {
	yml := "providers:\n  kubernetes:\n    clusters:\n      a:\n        kubeconfig:\n          path: ~/.kube/a\n      dev:\n        kubeconfig:\n          path: kube/dev.yml\n"
	cfg, _, err := loadFrom(t, "/home/u", yml, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cl := cfg.Providers.Kubernetes.Clusters
	if got := cl["a"].Kubeconfig.Path; got != "/home/u/.kube/a" {
		t.Errorf("~ must expand at load, got %q", got)
	}
	if got := cl["dev"].Kubeconfig.ResolvedPath("/src/app"); got != "/src/app/kube/dev.yml" {
		t.Errorf("a relative path must resolve against the given directory, got %q", got)
	}
}

func TestKubernetesTopLevelKubeconfigRejected(t *testing.T) {
	_, _, err := loadFrom(t, "/home/u", "providers:\n  kubernetes:\n    kubeconfig:\n      path: ~/.kube/a\n", "", "")
	if err == nil || !strings.Contains(err.Error(), "field kubeconfig not found") {
		t.Fatalf("providers.kubernetes.kubeconfig must fail as an unknown key, got %v", err)
	}
}

func TestGitlabValidation(t *testing.T) {
	for _, yml := range []string{
		"providers:\n  gitlab:\n    enabled: true\n    expiryDays: 7\n",                                              // unknown key
		"providers:\n  gitlab:\n    enabled: true\n    grants:\n      - project: org/app\n        group: org\n",      // two targets in one grant
		"providers:\n  gitlab:\n    enabled: true\n    grants:\n      - project: org/app\n        role: developer\n", // unknown key in a grant
		"providers:\n  gitlab:\n    enabled: true\n    grants:\n      - project: org/app\n        preset: admin\n",   // unknown preset
	} {
		if _, _, err := loadFrom(t, "/home/u", yml, "", ""); err == nil {
			t.Errorf("config should be rejected:\n%s", yml)
		}
	}
	yml := "providers:\n  gitlab:\n    enabled: true\n    host: gl.example.com\n    grants:\n" +
		"      - permissions: [download_code, push_code]\n" +
		"      - project: org/app\n        preset: write\n" +
		"      - group: org/libs\n        permissions: [download_code]\n"
	cfg, _, err := loadFrom(t, "/home/u", yml, "", "")
	if err != nil {
		t.Fatal(err)
	}
	gl := cfg.Providers.Gitlab
	want := []gitlab.Grant{
		{Permissions: []string{"download_code", "push_code"}},
		{Project: "org/app", Preset: gitlab.PresetWrite},
		{Group: "org/libs", Permissions: []string{"download_code"}},
	}
	if gl.Host != "gl.example.com" || !reflect.DeepEqual(gl.TokenGrants, want) {
		t.Errorf("gitlab config not parsed correctly: %+v", gl)
	}
}

func TestGitlabTokenLifetimeDays(t *testing.T) {
	cfg, _, err := loadFrom(t, "/home/u", "providers:\n  gitlab:\n    enabled: true\n", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Providers.Gitlab.EffectiveTokenLifetimeDays(); got != 1 {
		t.Errorf("default tokenLifetimeDays = %d, want 1", got)
	}

	if _, _, err := loadFrom(t, "/home/u", "providers:\n  gitlab:\n    enabled: false\n    tokenLifetimeDays: 0\n", "", ""); err == nil || !strings.Contains(err.Error(), "providers.gitlab.tokenLifetimeDays") {
		t.Errorf("tokenLifetimeDays 0 while disabled: want an error naming providers.gitlab.tokenLifetimeDays, got %v", err)
	}
}

// Grants from two layers accumulate append-unique; the provider merges entries on the same target
// at mint time.
func TestGitlabGrantsMergeAcrossLayers(t *testing.T) {
	global := "providers:\n  gitlab:\n    grants:\n      - project: org/app\n        permissions: [download_code]\n"
	project := "providers:\n  gitlab:\n    grants:\n      - project: org/app\n        permissions: [push_code]\n"
	cfg, _, err := loadFrom(t, "/home/u", global, project, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []gitlab.Grant{
		{Project: "org/app", Permissions: []string{"download_code"}},
		{Project: "org/app", Permissions: []string{"push_code"}},
	}
	if got := cfg.Providers.Gitlab.TokenGrants; !reflect.DeepEqual(got, want) {
		t.Errorf("grants = %+v, want both layers' entries %+v", got, want)
	}
}

// --- session hooks (providers.hooks) layer merge ---
//
// The session-hooks maps must deep-merge across config layers so .corral.local.yml can
// override a single field of a repo-defined entry — the reason the feature uses a named map
// rather than the append-unique [{name,…}] list convention. These pin the locked semantics
// against the merge machinery (mergeMap recurses into nested maps field-by-field).

// A later layer overrides one field of an entry while the rest survive from the earlier layer.
func TestHooksLayerFieldLevelOverride(t *testing.T) {
	repo := "providers:\n  hooks:\n    preStart:\n      10-a:\n        exec: ./repo.sh\n        optional: false\n"
	local := "providers:\n  hooks:\n    preStart:\n      10-a:\n        optional: true\n" // only optional
	cfg, _, err := loadFrom(t, "/home/u", "", repo, local)
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.Providers.Hooks.PreStart["10-a"]
	if h.Exec != "./repo.sh" {
		t.Errorf("script must survive from the repo layer, got %q (deep field-level merge broken)", h.Exec)
	}
	if !h.Optional {
		t.Errorf("the local layer must override only optional, got optional=%v", h.Optional)
	}
}

// The tombstone: .corral.local.yml disables a repo-defined hook with just enabled:false, and
// the repo layer's run survives (a map merge can never remove the key).
func TestHooksLayerEnabledFalseTombstone(t *testing.T) {
	repo := "providers:\n  hooks:\n    preStart:\n      10-a:\n        exec: ./repo.sh\n"
	local := "providers:\n  hooks:\n    preStart:\n      10-a:\n        enabled: false\n"
	cfg, _, err := loadFrom(t, "/home/u", "", repo, local)
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.Providers.Hooks.PreStart["10-a"]
	if h.Exec != "./repo.sh" {
		t.Errorf("script must survive the tombstone merge, got %q", h.Exec)
	}
	if h.IsEnabled() {
		t.Error("enabled: false in the local layer must disable the repo-defined hook")
	}
	if cfg.Providers.Hooks.Enabled() {
		t.Error("a config whose only hook is tombstoned must be inert")
	}
}

// A later layer appends a new key without disturbing the earlier layer's entries.
func TestHooksLayerNewKeyAppend(t *testing.T) {
	repo := "providers:\n  hooks:\n    preStart:\n      10-a:\n        exec: ./a.sh\n"
	local := "providers:\n  hooks:\n    preStart:\n      20-b:\n        exec: ./b.sh\n"
	cfg, _, err := loadFrom(t, "/home/u", "", repo, local)
	if err != nil {
		t.Fatal(err)
	}
	pre := cfg.Providers.Hooks.PreStart
	if len(pre) != 2 || pre["10-a"].Exec != "./a.sh" || pre["20-b"].Exec != "./b.sh" {
		t.Errorf("a new-key append must keep both entries, got %+v", pre)
	}
}

// An explicit enabled:false must survive a merge with a layer that does not mention enabled —
// the nil-vs-false distinction must not silently re-enable a disabled hook (the reason Enabled
// is a *bool). Here the repo layer disables the hook and the local layer only edits run.
func TestHooksLayerExplicitFalseSurvivesNilOther(t *testing.T) {
	repo := "providers:\n  hooks:\n    preStart:\n      10-a:\n        exec: ./repo.sh\n        enabled: false\n"
	local := "providers:\n  hooks:\n    preStart:\n      10-a:\n        exec: ./local.sh\n" // no enabled key
	cfg, _, err := loadFrom(t, "/home/u", "", repo, local)
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.Providers.Hooks.PreStart["10-a"]
	if h.Exec != "./local.sh" {
		t.Errorf("the local layer must override script, got %q", h.Exec)
	}
	if h.IsEnabled() {
		t.Error("an explicit enabled:false must survive a merge with a nil-Enabled layer (no silent re-enable)")
	}
}

// Args lists merge append-unique across layers like every config list (unionAny): a local
// layer can add args to a repo-defined hook but can never replace or remove one. That is a
// deliberate, documented consequence of the shared list-merge rule — to change a repo hook's
// args, disable the entry (enabled: false) and define your own. This test characterizes the
// behavior so a merge-machinery change cannot alter it silently.
func TestHooksLayerArgsAppendUnique(t *testing.T) {
	repo := "providers:\n  hooks:\n    preStart:\n      10-a:\n        exec: ./a.sh\n        args: [--fast, --v1]\n"
	local := "providers:\n  hooks:\n    preStart:\n      10-a:\n        args: [--v1, --local]\n" // --v1 duplicate
	cfg, _, err := loadFrom(t, "/home/u", "", repo, local)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(cfg.Providers.Hooks.PreStart["10-a"].Args, " ")
	if got != "--fast --v1 --local" {
		t.Errorf("args = %q, want the append-unique union %q", got, "--fast --v1 --local")
	}
}

// A hook script's ~ expands at load — so the trust gate and the provider hash and exec the
// same file — while relative paths stay relative: they resolve against the session workdir
// (hooks.ResolveExec), which config does not know.
func TestHooksExecTildeExpansion(t *testing.T) {
	global := "providers:\n  hooks:\n    postEnd:\n      report:\n        exec: ~/bin/report.sh\n"
	repo := "providers:\n  hooks:\n    preStart:\n      10-a:\n        exec: ./scripts/a.sh\n"
	cfg, _, err := loadFrom(t, "/home/u", global, repo, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Providers.Hooks.PostEnd["report"].Exec; got != "/home/u/bin/report.sh" {
		t.Errorf("~ must expand at load, got %q", got)
	}
	if got := cfg.Providers.Hooks.PreStart["10-a"].Exec; got != "./scripts/a.sh" {
		t.Errorf("a relative script must stay relative (workdir-resolved later), got %q", got)
	}
}

// A typo'd field inside a hook entry must be rejected by strict decode (KnownFields), not
// silently ignored — the same fail-closed rule the rest of the config enforces.
func TestHooksUnknownEntryFieldRejected(t *testing.T) {
	bad := "providers:\n  hooks:\n    preStart:\n      10-a:\n        exec: ./a.sh\n        optionel: true\n" // typo
	if _, _, err := loadFrom(t, "/home/u", bad, "", ""); err == nil {
		t.Fatal("an unknown field inside a hook entry must fail closed (KnownFields)")
	}
}

// A malformed hooks block (empty run on an enabled entry) is caught at load via config.Validate.
func TestHooksValidateWiredIntoLoad(t *testing.T) {
	bad := "providers:\n  hooks:\n    preStart:\n      10-a:\n        optional: true\n" // enabled, no run
	if _, _, err := loadFrom(t, "/home/u", bad, "", ""); err == nil ||
		!strings.Contains(err.Error(), "providers.hooks.preStart.10-a") {
		t.Fatalf("config.Validate must reject an enabled hook with no run, got %v", err)
	}
}

func TestEnvBlockNoLongerSupported(t *testing.T) {
	// A config still using
	// env.block must fail closed as an unknown key, not be silently ignored.
	if _, _, err := loadFrom(t, "/home/u", "providers:\n  env:\n    block: [FOO]\n", "", ""); err == nil {
		t.Fatal("env.block must be rejected as an unknown key now that it is removed")
	}
}

func TestTildeExpansion(t *testing.T) {
	home := "/home/alice"
	cfg, _, err := loadFrom(t, home, "providers:\n  paths:\n    rw: [~/work, /abs]\n", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Providers.Paths.RW[0] != "/home/alice/work" {
		t.Errorf("~ not expanded: %v", cfg.Providers.Paths.RW)
	}
	if cfg.Providers.Paths.RW[1] != "/abs" {
		t.Errorf("absolute path altered: %v", cfg.Providers.Paths.RW)
	}
}

func TestTrailingSlashCleaned(t *testing.T) {
	cfg, _, err := loadFrom(t, "/home/u", "providers: {block: {directories: [/data/vault/]}}", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Providers.Block.Directories[0] != "/data/vault" {
		t.Errorf("trailing slash not cleaned: %q", cfg.Providers.Block.Directories[0])
	}
}

func TestFindProjectFilesWalksUp(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".corral.yml"), []byte("hostname: x"), 0o644); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(root, "a", "b", "c")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	dir, proj, _ := findProjectFiles(deep)
	if dir != root || proj == "" {
		t.Errorf("walk-up failed: dir=%q proj=%q (root=%q)", dir, proj, root)
	}
}

func TestCloneMapSliceAliasing(t *testing.T) {
	base := map[string]any{"env": map[string]any{"passthrough": []any{"TERM"}}}
	clone := cloneMap(base)
	clone["env"].(map[string]any)["passthrough"].([]any)[0] = "CHANGED"
	if got := base["env"].(map[string]any)["passthrough"].([]any)[0]; got != "TERM" {
		t.Errorf("cloneMap aliased the slice; base mutated to %q", got)
	}
}

// --- helpers ---

func containsStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func hasSource(srcs []Source, kind string) bool {
	for _, s := range srcs {
		if s.Kind == kind {
			return true
		}
	}
	return false
}

func sourceByKind(srcs []Source, kind string) (Source, bool) {
	for _, s := range srcs {
		if s.Kind == kind {
			return s, true
		}
	}
	return Source{}, false
}

// TestSourceSHA256MatchesParsedBytes pins the trust-gate provenance: each file layer's
// Source carries the hex sha256 of the exact bytes on disk, and non-file layers carry
// none. The gate keys approval on this hash, so drift here would silently mis-key it.
func TestSourceSHA256MatchesParsedBytes(t *testing.T) {
	project := "hostname: proj-host\n"
	local := "net: open\n"
	_, srcs, err := loadFrom(t, "/home/u", "", project, local)
	if err != nil {
		t.Fatal(err)
	}

	want := func(content string) string {
		sum := sha256.Sum256([]byte(content))
		return hex.EncodeToString(sum[:])
	}
	for _, tc := range []struct{ kind, content string }{
		{"project", project},
		{"local", local},
	} {
		s, ok := sourceByKind(srcs, tc.kind)
		if !ok {
			t.Fatalf("%s source missing: %v", tc.kind, srcs)
		}
		if s.SHA256 != want(tc.content) {
			t.Errorf("%s SHA256 = %q, want %q", tc.kind, s.SHA256, want(tc.content))
		}
	}

	// The defaults layer is not a file — no hash to key on.
	if s, ok := sourceByKind(srcs, "defaults"); !ok || s.SHA256 != "" {
		t.Errorf("defaults source must carry no SHA256, got %+v (ok=%v)", s, ok)
	}
}
