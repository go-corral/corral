package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/go-corral/corral/internal/alwaysblocked"
	"github.com/go-corral/corral/internal/pathutil"
)

// fileName is the base name of a default audit log. Its lock file and rotated backups are
// siblings that start with it.
const fileName = "corral-audit.jsonl"

// DefaultPath is the default audit log of the agent config dir configDir, in the state
// directory stateDir, which the sandbox does not mount. configDir is uncanonicalized, as for
// the private home, so the launcher and a bare session with the same inputs resolve the same
// file.
func DefaultPath(stateDir, configDir string) string {
	return filepath.Join(stateDir, "corral", "audit", pathutil.ConfigDirKey(configDir), fileName)
}

// LegacyPath is the former default audit log, inside the agent config dir.
func LegacyPath(configDir string) string {
	return filepath.Join(configDir, fileName)
}

// Path is the log the config resolves to: policy.audit.path when set, else DefaultPath.
func Path(cfg Config, stateDir, configDir string) string {
	if p := cfg.Path; p != "" {
		return p
	}
	return DefaultPath(stateDir, configDir)
}

// SessionPath is the log of one hook session: the launcher's pin when non-empty, else Path.
func SessionPath(pin string, cfg Config, stateDir, configDir string) string {
	if pin != "" {
		return pin
	}
	return Path(cfg, stateDir, configDir)
}

// LockPath is the flock file of the log at path.
func LockPath(path string) string {
	return path + ".lock"
}

// Logs returns the live-log path of every key directory under <stateDir>/corral/audit that
// holds any audit file, in glob order and without duplicates. A directory that holds only
// backups or only the lock file counts, so callers can clean up what a live log no longer names.
func Logs(stateDir string) []string {
	found, _ := filepath.Glob(filepath.Join(stateDir, "corral", "audit", "*", fileName+"*"))
	var out []string
	for _, p := range found {
		out = append(out, filepath.Join(filepath.Dir(p), fileName))
	}
	return slices.Compact(out)
}

// PrepareDir checks and creates the directory of a custom policy.audit.path on the host. The
// self-protect gate guards the log's directory, so a directory that is or contains the home
// directory is refused.
func PrepareDir(cfg Config, home string, dryRun bool) error {
	p := cfg.Path
	if p == "" {
		return nil
	}
	dir := filepath.Dir(p)
	if pathutil.AtOrUnderClean(home, dir) {
		return fmt.Errorf("policy.audit.path %q: directory %q is or contains the home directory; use a dedicated directory", p, dir)
	}
	// Check where MkdirAll would create it: behind a symlinked ancestor, that can be an
	// always-blocked path.
	ov, err := alwaysblocked.For(home).Resolved(dir)
	if err != nil {
		return fmt.Errorf("policy.audit.path %q: %w", p, err)
	}
	switch ov.Kind {
	case alwaysblocked.Inside:
		return fmt.Errorf("policy.audit.path %q: directory %q overlaps the always-blocked path %q", p, dir, ov.Dir)
	case alwaysblocked.ResolvesTo, alwaysblocked.ResolvesInside:
		return fmt.Errorf("policy.audit.path %q: directory %q resolves into the always-blocked path %q", p, dir, ov.Dir)
	case alwaysblocked.ResolvesAbove:
		// The self-protect gate guards the resolved directory, so its target must not contain an
		// always-blocked path.
		return fmt.Errorf("policy.audit.path %q: directory %q resolves to %q, which contains the always-blocked path %q", p, dir, ov.Real, ov.Dir)
	}
	if dryRun {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("policy.audit.path %q: %w", p, err)
	}
	return nil
}
