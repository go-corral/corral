package policy

import (
	"fmt"
	"path/filepath"
	"strings"
)

// PathPatternRule denies credential-shaped paths by name over canonicalized paths. Writes also
// protect /etc and corral's config and runtime files from changes that could disable enforcement.
// BlockedPathRule handles always-blocked directories; this rule adds file and non-home cases.
type PathPatternRule struct {
	SelfProtect SelfProtect
	Exemption   Exemption
}

func (r *PathPatternRule) Name() string { return "path-pattern" }

func (r *PathPatternRule) Evaluate(ev *HookEvent) (Decision, bool, error) {
	switch classOf(ev.ToolName) {
	case toolMCP:
		return r.evalMCPPaths(ev)
	case toolRead, toolWrite:
		return r.evalPaths(ev)
	case toolSearch:
		return r.evalGlob(ev)
	}
	return Decision{}, false, nil
}

// evalMCPPaths is the tier-2 audit signal for MCP tools. A path argument whose name classifies as
// sensitive is recorded but not denied: MCP path-args frequently name remote resources, and a
// configured MCP server is a deliberate grant, so name-blocking would false-block legitimate calls.
// Paths under a blocked root are already denied by BlockedPathRule (which runs earlier). The
// returned Allow decision rides through the engine as an audit-only note.
func (r *PathPatternRule) evalMCPPaths(ev *HookEvent) (Decision, bool, error) {
	call := ev.resolved()
	paths, err := call.paths()
	if err != nil {
		return Decision{}, false, err
	}
	for _, raw := range paths {
		if reason, hit := classifySensitive(raw); hit {
			return Decision{
				Action: Allow,
				Rule:   "mcp-sensitive-path",
				Reason: fmt.Sprintf("%s referenced %s (%q); allowed and audited (MCP path arg)", ev.ToolName, reason, raw),
			}, true, nil
		}
	}
	return Decision{}, false, nil
}

func (r *PathPatternRule) evalPaths(ev *HookEvent) (Decision, bool, error) {
	call := ev.resolved()
	paths, err := call.paths()
	if err != nil {
		return Decision{}, false, err
	}
	write := call.class == toolWrite
	for _, raw := range paths {
		canon, err := call.canonical(raw)
		if err != nil {
			return Decision{}, false, err
		}
		if reason, hit := classifySensitive(canon); hit {
			if exempt, pattern := r.Exemption.checkFile(raw, canon, false); !exempt {
				return r.deny(fmt.Sprintf("%s is %s%s (resolved %q)", canon, reason, r.Exemption.includeSuffix(pattern), raw)), true, nil
			}
		}
		if write {
			if d, hit := r.writeGuards(canon); hit {
				return d, true, nil
			}
		}
	}
	return Decision{}, false, nil
}

// writeGuards adds write-only protections: no writing under /etc, and self-protection of corral's
// own hook configuration.
func (r *PathPatternRule) writeGuards(canon string) (Decision, bool) {
	// Match against the conventional /etc name: on macOS Canonicalize resolves /etc → /private/etc,
	// which would otherwise slip past this gate.
	if etc := logicalSysPath(canon); Within(etc, "/etc") {
		return r.deny(fmt.Sprintf("writing under /etc (%q)", canon)), true
	}
	if reason, ok := selfConfigMatch(canon, r.SelfProtect); ok {
		return r.deny(fmt.Sprintf("%q is %s; editing it would disable enforcement", canon, reason)), true
	}
	return Decision{}, false
}

func (r *PathPatternRule) evalGlob(ev *HookEvent) (Decision, bool, error) {
	candidates, err := ev.resolved().glob()
	if err != nil {
		return Decision{}, false, err
	}
	for _, c := range candidates {
		if reason, hit := classifySensitive(c.text); hit {
			exempt, pattern, err := r.searchExemption(ev, c)
			if err != nil {
				return Decision{}, false, err
			}
			if !exempt {
				return r.deny(fmt.Sprintf("%s targets %s%s", ev.ToolName, reason, r.Exemption.includeSuffix(pattern))), true, nil
			}
		}
	}
	return Decision{}, false, nil
}

func (r *PathPatternRule) searchExemption(ev *HookEvent, c searchCandidate) (bool, string, error) {
	if len(r.Exemption.SkipRoots) == 0 || c.multiFilter || (c.base != "" && !resolvableValue(c.base)) {
		return false, "", nil
	}
	if c.tree {
		if !resolvableValue(c.text) {
			return false, "", nil
		}
		return r.Exemption.checkTarget(ev.fs(), c.text, c.dir, true)
	}
	value := c.text
	if c.source != "" {
		value = c.source
	}
	fixed := searchFilterDir(value)
	if fixed == "" {
		return false, "", nil
	}
	if c.source != "" {
		fixed = filepath.Join(c.base, fixed)
	}
	return r.Exemption.checkTarget(ev.fs(), fixed, c.dir, true)
}

func searchFilterDir(value string) string {
	if !resolvableValue(value) || strings.Contains(filepath.Base(value), "..") {
		return ""
	}
	fixed, glob := splitExemptionPath(value)
	if glob == "" {
		if trimmed := strings.TrimRight(value, "/"); trimmed != "" {
			return filepath.Dir(trimmed)
		}
		return value
	}
	if fixed == "" {
		return "."
	}
	return fixed
}

func (r *PathPatternRule) deny(reason string) Decision {
	return Decision{Action: Deny, Rule: r.Name(), Reason: reason}
}
