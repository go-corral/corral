package vibe

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/go-corral/corral/internal/agents/spec"
	"github.com/go-corral/corral/internal/health"
)

func (a agent) Doctor(in spec.StatusInput) []health.Check {
	checks := []health.Check{a.userHookCheck(a.userHooksPath(in.Home, in.Host), in.Self)}
	return append(checks, a.otherHookChecks(in, false)...)
}

func (a agent) LaunchWarnings(in spec.StatusInput) []health.Check {
	check := a.userHookCheck(a.userHooksPath(in.Home, in.Host), in.Self)
	var checks []health.Check
	if check.State == health.Warn {
		checks = append(checks, check)
	}
	return append(checks, a.otherHookChecks(in, true)...)
}

func (a agent) userHooksPath(home string, host map[string]string) string {
	return filepath.Join(a.ConfigDir(home, host), "hooks.toml")
}

func (a agent) userHookCheck(path, self string) health.Check {
	check := health.Check{State: health.Warn, Label: "hooks", Fix: "corral sync vibe"}
	data, err := os.ReadFile(path)
	switch {
	case os.IsNotExist(err):
		check.Value, check.Reason = "not registered", "tool calls are not checked; "+path+" not present"
		return check
	case err != nil:
		check.Value, check.Reason, check.Fix = "unreadable", err.Error(), "check permissions on "+path
		return check
	}
	if _, err := parseTOML(data); err != nil {
		check.Value, check.Reason = "not loaded", "Vibe loads no hook from "+path+": "+hooksTOMLError(err).Error()
		check.Fix = "correct the file, then corral sync vibe"
		return check
	}
	state, err := registrationState(data, self)
	switch {
	case err != nil:
		check.Value, check.Reason = "invalid", path+": "+err.Error()
		check.Fix = "correct the file, then corral sync vibe"
	case state == hookStateCurrent:
		return health.Check{Label: "hooks", Value: "registered for this binary"}
	case state == hookStateMissing:
		check.Value, check.Reason = "not registered", "tool calls are not checked; "+path+" has no corral block"
	default:
		check.Value, check.Reason = "stale", path+" has an older shape, or a different corral binary"
	}
	return check
}

func registrationState(data []byte, self string) (hookState, error) {
	if self != "" {
		expected, err := renderHooks(self)
		if err != nil {
			return hookStateInvalid, err
		}
		return checkHooks(data, expected)
	}
	doc, err := parseHooks(data)
	if err != nil {
		return hookStateInvalid, err
	}
	if err := doc.validateOutsideCollisions(); err != nil {
		return hookStateInvalid, err
	}
	if doc.block == nil {
		return hookStateMissing, nil
	}
	blockRoot, err := parseTOML(doc.block.text)
	if err != nil {
		return hookStateInvalid, err
	}
	hooks, _ := blockRoot["hooks"].([]any)
	if len(hooks) != len(hookDefinitions) {
		return hookStateStale, nil
	}
	counts := hookNameCounts(blockRoot)
	for _, definition := range hookDefinitions {
		if counts[definition.name] != 1 {
			return hookStateStale, nil
		}
	}
	return hookStateCurrent, nil
}

// managedHookFiles lists the files that Vibe reads from its managed directory.
func (a agent) managedHookFiles() []string {
	dir := a.managedDir
	switch {
	case dir != "":
	case runtime.GOOS == "darwin":
		dir = "/Library/Application Support/MistralVibe"
	default:
		dir = "/etc/mistral-vibe"
	}
	// Glob fails only on a bad pattern.
	dropIns, _ := filepath.Glob(filepath.Join(dir, "hooks.d", "*.toml"))
	return append([]string{filepath.Join(dir, "hooks.toml")}, dropIns...)
}

func (a agent) otherHookChecks(in spec.StatusInput, launch bool) []health.Check {
	paths := a.managedHookFiles()
	if in.WorkDir != "" {
		paths = append(paths, filepath.Join(in.WorkDir, ".vibe", "hooks.toml"))
	}
	var checks []health.Check
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) || launch {
				continue
			}
			checks = append(checks, health.Check{State: health.Warn, Label: "hooks", Value: "unreadable", Reason: path + ": " + err.Error(), Fix: "check permissions on " + path})
			continue
		}
		root, err := parseTOML(data)
		if err != nil {
			if launch {
				continue
			}
			checks = append(checks, health.Check{State: health.Warn, Label: "hooks", Value: "invalid", Reason: path + ": " + err.Error(), Fix: "edit " + path + " to valid TOML"})
			continue
		}
		counts := hookNameCounts(root)
		var names []string
		for _, definition := range hookDefinitions {
			if counts[definition.name] > 0 {
				names = append(names, definition.name)
			}
		}
		if len(names) > 0 {
			checks = append(checks, health.Check{
				State: health.Warn, Label: "hooks", Value: "replaced",
				Reason: fmt.Sprintf("%s replaces corral's %s", path, strings.Join(names, ", ")),
				Fix:    "rename or remove the hook in " + path,
			})
		}
	}
	return checks
}
