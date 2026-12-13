// Package config loads corral's layered YAML configuration — global defaults,
// a committed project file, and a gitignored per-user override — deep-merged,
// later layers winning.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/go-corral/corral/internal/agents"
	"github.com/go-corral/corral/internal/agents/claude"
	"github.com/go-corral/corral/internal/agents/opencode"
	"github.com/go-corral/corral/internal/agents/pi"
	"github.com/go-corral/corral/internal/alwaysblocked"

	"github.com/go-corral/corral/internal/audit"
	"github.com/go-corral/corral/internal/pathutil"
	"github.com/go-corral/corral/internal/providers/aiignore"
	"github.com/go-corral/corral/internal/providers/block"
	"github.com/go-corral/corral/internal/providers/docker"
	"github.com/go-corral/corral/internal/providers/env"
	"github.com/go-corral/corral/internal/providers/gitlab"
	"github.com/go-corral/corral/internal/providers/home"
	"github.com/go-corral/corral/internal/providers/hooks"
	"github.com/go-corral/corral/internal/providers/kubernetes"
	"github.com/go-corral/corral/internal/providers/notes"
	"github.com/go-corral/corral/internal/providers/paths"
	"github.com/go-corral/corral/internal/providers/ssh"
	"github.com/go-corral/corral/internal/sandbox"
	"github.com/go-corral/corral/internal/sandbox/bwrap"
	"github.com/go-corral/corral/internal/sandbox/seatbelt"
	"github.com/go-corral/corral/internal/selfupdate"
	"go.yaml.in/yaml/v3"
)

type Net string

const (
	NetOpen Net = "open"
	// NetNone is reserved but unimplemented; Validate rejects it.
	NetNone Net = "none"
)

// Sandbox holds backend-specific sandbox tuning. Each field is the owning
// backend package's config type; the node for whichever backend isn't running
// is ignored.
type Sandbox struct {
	Seatbelt seatbelt.Config `yaml:"seatbelt"`
	Bwrap    bwrap.Config    `yaml:"bwrap"`
}

func (s Sandbox) Validate() error {
	if err := s.Seatbelt.Validate(); err != nil {
		return err
	}
	return s.Bwrap.Validate()
}

type Config struct {
	Net       Net               `yaml:"net"`
	Sandbox   Sandbox           `yaml:"sandbox"`
	Hostname  string            `yaml:"hostname"`
	Agent     string            `yaml:"agent"`
	Agents    Agents            `yaml:"agents"`
	Providers Providers         `yaml:"providers"`
	Policy    Policy            `yaml:"policy"`
	Update    selfupdate.Config `yaml:"update"`
	Profiles  map[string]Config `yaml:"profiles"`
}

func (c *Config) EffectiveAgent() string {
	if c.Agent != "" {
		return c.Agent
	}
	return agents.Default
}

func (c *Config) agent() agents.Agent {
	return agents.LookupOrDefault(c.EffectiveAgent())
}

func (c *Config) agentConfig() agents.AgentConfig {
	switch c.EffectiveAgent() {
	case "pi":
		return c.Agents.Pi
	case "opencode":
		return c.Agents.Opencode
	default:
		return c.Agents.Claude
	}
}

func (c *Config) AgentConfigDir(home string, host map[string]string) string {
	return c.agent().ConfigDir(home, host)
}

func (c *Config) AgentLaunch() agents.Launch {
	return c.agent().Launch()
}

func (c *Config) AgentEnv() map[string]string {
	return c.agentConfig().SandboxEnv()
}

func (c *Config) AgentArgs() []string {
	return c.agentConfig().LaunchArgs()
}

func (c *Config) AgentValidationFields() []agents.BannerField {
	return c.agentConfig().ValidationFields()
}

func (c *Config) AgentConfigPaths() []agents.ConfigPath {
	return c.agent().ConfigPaths()
}

// Agents holds per-agent configuration. Each field is the owning agent package's
// Config type. Adding an agent adds a sibling field here.
type Agents struct {
	Claude   claude.Config   `yaml:"claude"`
	Pi       pi.Config       `yaml:"pi"`
	Opencode opencode.Config `yaml:"opencode"`
}

// Providers configures corral's config sections and feature providers. Each field
// is the owning package's Config type — a typed struct, not map[string]any, so
// strict decode rejects a typo'd key. Field order is apply order: the config
// sections (block through notes), then the feature providers in registry order
// (collision attribution, LIFO cleanup).
type Providers struct {
	Block      block.Config      `yaml:"block"`
	AIIgnore   aiignore.Config   `yaml:"aiignore"`
	Paths      paths.Config      `yaml:"paths"`
	Env        env.Config        `yaml:"env"`
	Notes      notes.Config      `yaml:"notes"`
	Hooks      hooks.Config      `yaml:"hooks"`
	Docker     docker.Config     `yaml:"docker"`
	SSH        ssh.Config        `yaml:"ssh"`
	Home       home.Config       `yaml:"home"`
	Kubernetes kubernetes.Config `yaml:"kubernetes"`
	Gitlab     gitlab.Config     `yaml:"gitlab"`
}

type Policy struct {
	SecretScan  SecretScan   `yaml:"secretScan"`
	PathPattern PathPattern  `yaml:"pathPattern"`
	Audit       audit.Config `yaml:"audit"`
}

type SecretScan struct {
	EntropyThreshold float64  `yaml:"entropyThreshold"`
	SkipPaths        []string `yaml:"skipPaths"`
	IncludePaths     []string `yaml:"includePaths"`
}

type PathPattern struct {
	SkipPaths    []string `yaml:"skipPaths"`
	IncludePaths []string `yaml:"includePaths"`
}

var reservedEnvNames = buildReservedEnvNames()

func buildReservedEnvNames() map[string]bool {
	m := make(map[string]bool, len(sandbox.ReservedEnvNames))
	for _, n := range sandbox.ReservedEnvNames {
		m[n] = true
	}
	for _, n := range agents.AllReservedEnv() {
		m[n] = true
	}
	return m
}

const defaultsYAML = `
net: open
hostname: corral
# Backend-specific sandbox tuning, keyed by backend; the node for whichever backend isn't
# running is ignored. seatbelt (macOS): mach.lookup defaults to "strict" — deny-default
# mach-lookup, re-allowing only the curated allowlist plus mach.allow (a trailing "*" in an
# allow entry is a name prefix). Set "open" to fall back to allow-default mach-lookup with
# just the scoped sandbox-escape denies. bwrap (Linux) has no knobs yet.
# grantUserTemp: true also grants the per-user temp directory (/var/folders/…/T), which is
# shared with every program of the user on the host; see docs/reference/config.md.
sandbox:
  seatbelt:
    mach:
      lookup: strict
      allow: []
    grantUserTemp: false
  bwrap: {}
# Which coding agent corral sandboxes ("claude", "pi", or "opencode"); see docs/reference/agents.md.
agent: claude
# Per-agent configuration. claude.ai account connectors (Context7/Atlassian/Zoom,
# auto-injected by a Claude subscription login) are OFF inside the sandbox by default —
# deny-by-default, like the rest of corral. Set true to let the sandboxed Claude load them.
# The telemetry/errorReporting/feedbackSurvey knobs disable Claude Code's "phone-home"
# traffic by default (they set DISABLE_TELEMETRY=1 / DISABLE_ERROR_REPORTING=1 /
# CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1); set any true to allow it. attributionHeader defaults
# true (Claude's own default); set false to drop the system-prompt attribution block
# (CLAUDE_CODE_ATTRIBUTION_HEADER=0) — useful for a local LLM / LLM gateway. agentView
# defaults false (CLAUDE_CODE_DISABLE_AGENT_VIEW=1): its background sessions cannot outlive
# the sandbox.
agents:
  claude:
    claudeaiConnectors: false
    telemetry: false
    errorReporting: false
    feedbackSurvey: false
    attributionHeader: true
    agentView: false
    args: []
  pi:
    args: []
  opencode:
    args: []
providers:
  # --- built-in providers: always active, applied before the feature providers ---
  # Paths the sandbox masks and the hook denies, split by kind: directories are masked
  # recursively; files are masked by a read-only stub (bwrap) / literal deny (Seatbelt).
  # Both ADD to the always-blocked paths (~/.ssh, ~/.gnupg, cloud/kube credential
  # dirs — the full list lives in code); neither can weaken them.
  block: {directories: [], files: []}
  # Repo AI-exclusion sources: filenames corral walks up the repo tree for (.aiignore /
  # .aiexclude are built in; config ADDS to this list). Each file's patterns become hook
  # denies + launcher FS masks. Adding a general-purpose file like .gitignore is allowed but
  # over-approximates — corral drops "!" negations, so it may mask more than the file intends
  # (the launcher warns when a source carries negations); only the native defaults are
  # self-protected from the agent's own edits.
  aiignore: {sources: [.aiignore, .aiexclude]}
  # Extra host paths granted into the sandbox (rw / read-only).
  paths: {rw: [], ro: []}
  env:
    # SSH_AUTH_SOCK is intentionally not here: the ssh provider injects it only when it
    # also forwards the matching socket. GPG_TTY must be added explicitly when needed.
    # CLAUDE_CONFIG_DIR / PI_CODING_AGENT_DIR / PI_CODING_AGENT_SESSION_DIR / OPENCODE_CONFIG_DIR
    # are agent config-dir relocators: forwarded so the agent inside the sandbox uses the same dir
    # corral resolved, bound rw, and write-protects. The pi pair and OPENCODE_CONFIG_DIR are also
    # reserved (reservedEnvNames) so env.set cannot relocate the agent's config/sessions out from
    # under that protection.
    passthrough: [TERM, COLORTERM, NO_COLOR, EDITOR, VISUAL, PAGER, TMPDIR, LANG, CLAUDE_CONFIG_DIR, PI_CODING_AGENT_DIR, PI_CODING_AGENT_SESSION_DIR, OPENCODE_CONFIG_DIR]
    # set fixes vars to literal values inside the sandbox (a name may be in passthrough OR
    # set, not both). Overriding a value corral already sets warns + prompts at startup.
    # set: [{name: FOO, value: bar}]
  # Fixed lines added to the agent's session-start note, one bullet per entry.
  notes: {agent: []}
  # --- feature providers ---
  # Session hooks are host-side executables around the agent lifecycle. preStart runs
  # before the agent and can abort the launch; postEnd runs after the session or a later
  # launch abort and only warns on failure. They are unrelated to the corral hook enforcer.
  # Keys run in lexical order. exec is invoked directly in the workdir with args appended;
  # optional applies to preStart, and enabled:false disables a lower-layer entry. No entries
  # are defaulted because a map default would merge into every user config.
  # hooks:
  #   preStart:
  #     10-update-datasources: {exec: ./scripts/update-datasources.sh, args: [--fast]}
  #   postEnd:
  #     session-report: {exec: ./scripts/session-report.sh}
  # Socket-brokers / feature providers: enabled turns the whole feature on.
  docker:
    enabled: false
  ssh:
    enabled: false
  # Private $HOME: default ON. Redirects HOME to a sandbox-private dir (path below; empty =
  # ~/.cache/corral/home-<hash>, one per agent config dir) and symlinks the allowed-under-home
  # host paths into it, so tools that write to ~ (and home-relative caches: npm, go, pip, uv,
  # yarn, pnpm) are isolated there and persist across sessions. Set enabled:false to use the
  # real $HOME.
  home:
    enabled: true
    path: ""
  # Credential-minter (M5c). Per-session ServiceAccount + RBAC + a short-lived token,
  # all minted OUTSIDE the sandbox; a minimal kubeconfig is bound in. permissions is left
  # unset here on purpose (the in-code default is one cluster-wide bind to the view
  # ClusterRole); a YAML default would force-union into any user list (append-unique merge).
  # mode (managed | preProvisioned) and serviceAccountNamespace are likewise unset here:
  # both have in-code defaults (managed, corral), and a YAML default for the namespace
  # would make the key never-empty — preProvisioned mode requires it explicitly.
  # clusters has no default here: a later layer cannot remove a map key, so a default
  # cluster would stay in every config. The implicit current cluster is built in code.
  kubernetes:
    enabled: false
    tokenLifetime: 8h
  # Credential-minter: a short-lived GitLab fine-grained personal access token, minted
  # OUTSIDE the sandbox and injected as env. grants is left unset here on purpose (the in-code
  # default is the read-only permission set on the origin project); a YAML default would
  # force-union into any user list (append-unique merge).
  gitlab:
    enabled: false
    tokenLifetimeDays: 1
policy:
  secretScan:
    entropyThreshold: 0
    skipPaths: []
    includePaths: []
  pathPattern:
    skipPaths: []
    includePaths: []
  # The audit log is always on — tool-call decisions are unconditionally logged, so there
  # is no enable switch. Rotation is TIME-based: the live log is rolled to a timestamped
  # backup once it is older than rotateInterval, backups older than retention are pruned,
  # and each backup is gzip'd. Durations accept d/w/mo/y on top of Go's h/m/s.
  audit:
    path: ""
    rotateInterval: 1w
    retention: 6mo
    gzip: true
# Self-update. checkOnStart prints a throttled (once/day, cached under ~/.cache/corral),
# best-effort "newer version available" notice on 'corral run'; set false to disable all
# launch-time version checks. The release source is fixed at compile time (the module path)
# and intentionally not configurable.
update:
  checkOnStart: true
`

type LoadOptions struct {
	Home       string
	GlobalPath string
	ProjectDir string
	Profiles   []string
}

type Source struct {
	Kind string
	Path string
	// SHA256 is the hex content hash of the exact bytes parsed for a file layer,
	// computed at read time so it is TOCTOU-free. The repo-config trust gate keys
	// approval on this hash.
	SHA256 string
}

// Load resolves the standard layer paths, merges them, applies the selected
// profiles, and validates. Returns the merged config, the contributing sources,
// and an error.
func Load(opt LoadOptions) (*Config, []Source, error) {
	home := opt.Home
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, nil, fmt.Errorf("resolve home: %w", err)
		}
		home = h
	}
	globalPath := opt.GlobalPath
	if globalPath == "" {
		globalPath = defaultGlobalPath(home)
	}
	projectDir := opt.ProjectDir
	if projectDir == "" {
		if wd, err := os.Getwd(); err == nil {
			projectDir = wd
		}
	}

	merged, err := parseYAMLMap([]byte(defaultsYAML))
	if err != nil {
		return nil, nil, fmt.Errorf("internal: bad default config: %w", err)
	}
	sources := []Source{{Kind: "defaults"}}

	_, projFile, localFile := findProjectFiles(projectDir)
	fileLayers := []struct {
		kind, path string
	}{
		{"global", globalPath},
		{"project", projFile},
		{"local", localFile},
	}
	for _, fl := range fileLayers {
		if fl.path == "" {
			continue
		}
		data, err := os.ReadFile(fl.path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, nil, fmt.Errorf("read %s config %s: %w", fl.kind, fl.path, err)
		}
		m, err := parseYAMLMap(data)
		if err != nil {
			return nil, nil, fmt.Errorf("parse %s config %s: %w", fl.kind, fl.path, err)
		}
		// An empty layer has no keys to check, and yaml.v3 rejects a tab-only
		// file that parseYAMLMap accepts.
		if len(m) > 0 {
			dec := yaml.NewDecoder(bytes.NewReader(data))
			dec.KnownFields(true)
			if err := dec.Decode(&Config{}); err != nil {
				return nil, nil, fmt.Errorf("invalid %s config %s: %w", fl.kind, fl.path, err)
			}
			resolvePolicyPaths(m, filepath.Dir(fl.path))
		}
		merged = mergeMap(merged, m)
		sum := sha256.Sum256(data)
		sources = append(sources, Source{Kind: fl.kind, Path: fl.path, SHA256: hex.EncodeToString(sum[:])})
	}

	if len(opt.Profiles) > 0 {
		seen := make(map[string]bool, len(opt.Profiles))
		for _, name := range opt.Profiles {
			if seen[name] {
				return nil, nil, fmt.Errorf("profile %q selected more than once", name)
			}
			seen[name] = true
		}
		profiles, _ := merged["profiles"].(map[string]any)
		base := cloneMap(merged)
		delete(base, "profiles")
		for _, name := range opt.Profiles {
			prof, ok := profiles[name].(map[string]any)
			if !ok {
				return nil, nil, fmt.Errorf("profile %q not found", name)
			}
			base = mergeMap(base, prof)
			sources = append(sources, Source{Kind: "profile", Path: name})
		}
		merged = base
	} else {
		delete(merged, "profiles")
	}

	cfg, err := decodeStrict(merged)
	if err != nil {
		return nil, nil, err
	}
	cfg.expandPaths(home)
	if err := cfg.Validate(home); err != nil {
		return nil, nil, err
	}
	return cfg, sources, nil
}

// Validate performs semantic validation beyond the schema, after path expansion
// — a still-relative path is a misconfiguration rejected here, since unexpanded
// it would silently fail to block or mount anything (fail-open).
func (c *Config) Validate(home string) error {
	switch c.Net {
	case NetOpen, "":
	case NetNone:
		return fmt.Errorf("net: none is not implemented (egress filtering is out of scope); only net: open is supported")
	default:
		return fmt.Errorf("net: %q is not one of open|none", c.Net)
	}

	if err := c.Sandbox.Validate(); err != nil {
		return err
	}

	if c.Agent != "" && !slices.Contains(agents.Known(), c.Agent) {
		return fmt.Errorf("agent: %q is not a supported agent (%s)", c.Agent, strings.Join(agents.Known(), "|"))
	}

	floor := alwaysblocked.For(home)

	if err := c.Providers.Block.Validate(floor); err != nil {
		return err
	}
	if err := c.Providers.AIIgnore.Validate(); err != nil {
		return err
	}
	if err := c.Providers.Paths.Validate(floor); err != nil {
		return err
	}
	if err := c.Providers.Env.Validate(sandbox.ReservedEnvNames, reservedEnvNames); err != nil {
		return err
	}
	if err := c.Providers.Notes.Validate(); err != nil {
		return err
	}
	if err := c.Providers.Hooks.Validate(); err != nil {
		return err
	}

	for _, p := range c.Policy.SecretScan.SkipPaths {
		if err := pathutil.RequireAbs("policy.secretScan.skipPaths", p); err != nil {
			return err
		}
	}
	for _, p := range c.Policy.SecretScan.IncludePaths {
		if err := pathutil.RequireAbs("policy.secretScan.includePaths", p); err != nil {
			return err
		}
		if err := validatePattern("policy.secretScan.includePaths", p); err != nil {
			return err
		}
	}
	for _, p := range c.Policy.PathPattern.SkipPaths {
		if err := pathutil.RequireAbs("policy.pathPattern.skipPaths", p); err != nil {
			return err
		}
	}
	for _, p := range c.Policy.PathPattern.IncludePaths {
		if err := pathutil.RequireAbs("policy.pathPattern.includePaths", p); err != nil {
			return err
		}
		if err := validatePattern("policy.pathPattern.includePaths", p); err != nil {
			return err
		}
	}
	if c.Policy.SecretScan.EntropyThreshold < 0 {
		return fmt.Errorf("policy.secretScan.entropyThreshold must be >= 0, got %v", c.Policy.SecretScan.EntropyThreshold)
	}
	if p := c.Policy.Audit.Path; p != "" {
		if err := pathutil.RequireAbs("policy.audit.path", p); err != nil {
			return err
		}
	}
	if err := c.Policy.Audit.Validate(); err != nil {
		return err
	}

	if err := c.Providers.Home.Validate(); err != nil {
		return err
	}

	if err := c.Providers.Kubernetes.Validate(); err != nil {
		return err
	}
	if err := c.Providers.Gitlab.Validate(); err != nil {
		return err
	}

	return nil
}

func expandDedup(home string, lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range lists {
		for _, p := range list {
			e := expandTilde(p, home)
			if e != "" && !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	return out
}

// ConfigBlockedDirs returns config-added blocked directories, ~-expanded and
// deduped. The always-blocked set is excluded (DefaultSpec bakes it in).
func (c *Config) ConfigBlockedDirs(home string) []string {
	return expandDedup(home, c.Providers.Block.Directories)
}

// ConfigBlockedFiles returns config block.files, ~-expanded and deduped.
func (c *Config) ConfigBlockedFiles(home string) []string {
	return expandDedup(home, c.Providers.Block.Files)
}

// EffectiveBlockedPaths returns every path the policy denies: always-blocked,
// blocked dirs, and blocked files, for diagnostics.
func (c *Config) EffectiveBlockedPaths(home string) []string {
	return expandDedup(home, alwaysblocked.For(home).Dirs(), c.Providers.Block.Directories, c.Providers.Block.Files)
}

func (c *Config) expandPaths(home string) {
	exp := func(ss []string) {
		for i := range ss {
			if ss[i] != "" { // Clean turns an empty entry into ".", which hides it in the error
				ss[i] = filepath.Clean(expandTilde(ss[i], home))
			}
		}
	}
	expPat := func(ss []string) {
		for i := range ss {
			if ss[i] != "" {
				ss[i] = filepath.Clean(expandTildePattern(ss[i], home))
			}
		}
	}
	exp(c.Providers.Paths.RW)
	exp(c.Providers.Paths.RO)
	exp(c.Providers.Block.Directories)
	exp(c.Providers.Block.Files)
	exp(c.Policy.SecretScan.SkipPaths)
	expPat(c.Policy.SecretScan.IncludePaths)
	exp(c.Policy.PathPattern.SkipPaths)
	expPat(c.Policy.PathPattern.IncludePaths)
	if c.Policy.Audit.Path != "" {
		c.Policy.Audit.Path = filepath.Clean(expandTilde(c.Policy.Audit.Path, home))
	}
	if c.Providers.Home.Path != "" {
		c.Providers.Home.Path = filepath.Clean(expandTilde(c.Providers.Home.Path, home))
	}
	for _, m := range []map[string]hooks.Hook{c.Providers.Hooks.PreStart, c.Providers.Hooks.PostEnd} {
		for k, h := range m {
			if h.Exec != "" {
				h.Exec = expandTilde(h.Exec, home)
				m[k] = h
			}
		}
	}
	for k, cl := range c.Providers.Kubernetes.Clusters {
		cl.Kubeconfig.Path = expandTilde(cl.Kubeconfig.Path, home)
		c.Providers.Kubernetes.Clusters[k] = cl
	}
}

func defaultGlobalPath(home string) string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "corral", "config.yml")
	}
	return filepath.Join(home, ".config", "corral", "config.yml")
}

func findProjectFiles(start string) (dir, projFile, localFile string) {
	if start == "" {
		return "", "", ""
	}
	cur := start
	for {
		proj := filepath.Join(cur, ".corral.yml")
		local := filepath.Join(cur, ".corral.local.yml")
		hasProj := fileExists(proj)
		hasLocal := fileExists(local)
		if hasProj || hasLocal {
			if !hasProj {
				proj = ""
			}
			if !hasLocal {
				local = ""
			}
			return cur, proj, local
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", "", ""
		}
		cur = parent
	}
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

func expandTilde(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

// expandTildePattern expands ~ for an includePaths pattern. Glob characters in
// the home directory it prepends are escaped, so they match only themselves;
// the glob characters of the pattern itself stay.
func expandTildePattern(p, home string) string {
	if p == "~" {
		return escapeGlob(home)
	}
	if strings.HasPrefix(p, "~/") {
		return escapeGlob(home) + "/" + p[2:]
	}
	return p
}

// escapeGlob puts a backslash before the characters path.Match reads as glob
// syntax, so a directory name matches literally in a pattern.
func escapeGlob(dir string) string {
	var b strings.Builder
	for i := 0; i < len(dir); i++ {
		if c := dir[i]; c == '*' || c == '?' || c == '[' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(dir[i])
	}
	return b.String()
}

// resolvePolicyPaths rewrites the relative entries of the policy path lists in
// one file's map against dir, at the top level and in each profile, before the
// layers merge. Absolute entries, entries that start with ~, and empty entries
// stay unchanged: ~ expands after the merge, and an empty entry must stay
// invalid instead of becoming dir.
func resolvePolicyPaths(m map[string]any, dir string) {
	resolvePolicySection(m, dir)
	profiles, _ := m["profiles"].(map[string]any)
	for _, p := range profiles {
		if pm, ok := p.(map[string]any); ok {
			resolvePolicySection(pm, dir)
		}
	}
}

func resolvePolicySection(section map[string]any, dir string) {
	policy, _ := section["policy"].(map[string]any)
	if policy == nil {
		return
	}
	resolvePathList(policy, "secretScan", "skipPaths", dir, false)
	resolvePathList(policy, "secretScan", "includePaths", dir, true)
	resolvePathList(policy, "pathPattern", "skipPaths", dir, false)
	resolvePathList(policy, "pathPattern", "includePaths", dir, true)
}

// resolvePathList rewrites the relative string entries of one list in place.
// A pattern list gets dir with its glob characters escaped; a literal list
// gets dir joined as a plain path.
func resolvePathList(policy map[string]any, section, key, dir string, pattern bool) {
	sec, _ := policy[section].(map[string]any)
	if sec == nil {
		return
	}
	list, _ := sec[key].([]any)
	for i, it := range list {
		s, ok := it.(string)
		if !ok || s == "" || filepath.IsAbs(s) || strings.HasPrefix(s, "~") {
			continue
		}
		if pattern {
			list[i] = filepath.Join(escapeGlob(dir), s)
		} else {
			list[i] = filepath.Join(dir, s)
		}
	}
}

// validatePattern reports whether p is a well-formed path.Match pattern.
func validatePattern(key, p string) error {
	for _, seg := range strings.Split(p, "/") {
		if _, err := path.Match(seg, ""); err != nil {
			return fmt.Errorf("%s: %q is not a valid pattern", key, p)
		}
	}
	return nil
}

func parseYAMLMap(data []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

// mergeMap deep-merges over onto base: nested maps recurse, lists merge
// append-unique, scalars are replaced. base is not mutated. Append-unique is
// deliberate: a higher layer can extend a list but never drop what a lower
// layer set, so the built-in defaults always apply.
func mergeMap(base, over map[string]any) map[string]any {
	return mergeMapAt(nil, base, over)
}

func mergeMapAt(path []string, base, over map[string]any) map[string]any {
	out := cloneMap(base)
	for k, ov := range over {
		kp := append(slices.Clone(path), k)
		if bv, ok := out[k]; ok {
			if bm, ok1 := bv.(map[string]any); ok1 {
				if om, ok2 := ov.(map[string]any); ok2 {
					out[k] = mergeMapAt(kp, bm, om)
					continue
				}
			}
			if bl, ok1 := bv.([]any); ok1 {
				if ol, ok2 := ov.([]any); ok2 {
					if isArgvPath(kp) {
						out[k] = append(slices.Clone(bl), ol...)
					} else {
						out[k] = unionAny(bl, ol)
					}
					continue
				}
			}
		}
		out[k] = ov
	}
	return out
}

// isArgvPath reports whether path names an agents.<agent>.args list, at the top level or
// inside a profile. An argv repeats tokens (`--add-dir a --add-dir b`), so its layers
// concatenate instead of merging append-unique.
func isArgvPath(path []string) bool {
	if len(path) == 5 && path[0] == "profiles" {
		path = path[2:]
	}
	return len(path) == 3 && path[0] == "agents" && path[2] == "args"
}

// unionAny concatenates a then b, dropping duplicates by type+value, preserving
// first-seen order. Config lists are homogeneous strings, so this is the
// append-unique merge.
func unionAny(a, b []any) []any {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]any, 0, len(a)+len(b))
	for _, list := range [][]any{a, b} {
		for _, it := range list {
			key := fmt.Sprintf("%T\x00%v", it, it)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, it)
		}
	}
	return out
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch t := v.(type) {
		case map[string]any:
			out[k] = cloneMap(t)
		case []any:
			out[k] = append([]any(nil), t...)
		default:
			out[k] = v
		}
	}
	return out
}

// decodeStrict marshals the merged map and decodes it into a Config with unknown
// fields rejected, so a typo'd key is caught rather than silently ignored.
func decodeStrict(m map[string]any) (*Config, error) {
	b, err := yaml.Marshal(m)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return &cfg, nil
}
