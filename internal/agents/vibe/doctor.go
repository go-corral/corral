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
	expected, err := renderHooks(self)
	if err != nil {
		check.Value, check.Reason = "not verified", path+": "+err.Error()
		return check
	}
	state, err := checkHooks(data, expected)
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
		project := filepath.Join(in.WorkDir, ".vibe", "hooks.toml")
		if !sameFile(project, a.userHooksPath(in.Home, in.Host)) {
			paths = append(paths, project)
		}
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
		if names := corralHookNames(root); len(names) > 0 {
			checks = append(checks, health.Check{
				State: health.Warn, Label: "hooks", Value: "replaced",
				Reason: fmt.Sprintf("%s replaces corral's %s", path, strings.Join(names, ", ")),
				Fix:    "rename or remove the hook in " + path,
			})
		}
	}
	return checks
}

// sameFile reports whether the project file is the user's own file: in the home directory, or with
// VIBE_HOME inside the project.
func sameFile(a, b string) bool {
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fa, fb)
}
