package paths

import (
	"fmt"

	"github.com/go-corral/corral/internal/alwaysblocked"
	"github.com/go-corral/corral/internal/health"
	"github.com/go-corral/corral/internal/pathutil"
)

// Config grants extra filesystem access on top of the built-in system view
// (providers.paths), as rw/ro lists of host paths.
type Config struct {
	RW []string `yaml:"rw"`
	RO []string `yaml:"ro"`
}

// Validate checks providers.paths: every entry must be an absolute (or ~-prefixed)
// path and must not re-expose an always-blocked secret directory. Grants arrive
// ~-expanded and cleaned.
func (c Config) Validate(floor alwaysblocked.Set) error {
	for _, p := range c.RW {
		if err := pathutil.RequireAbs("providers.paths.rw", p); err != nil {
			return err
		}
	}
	for _, p := range c.RO {
		if err := pathutil.RequireAbs("providers.paths.ro", p); err != nil {
			return err
		}
	}

	// A path grant must not re-expose an always-blocked secret directory. Granting
	// an ancestor is fine because the always-blocked path is re-masked. This check
	// is lexical; the symlink-resolving half lives in ValidateResolved.
	for _, m := range append(append([]string{}, c.RW...), c.RO...) {
		if o := floor.Lexical(m); o.Kind == alwaysblocked.Inside {
			return overlapErr(m, o.Dir)
		}
	}
	return nil
}

func overlapErr(grant, dir string) error {
	return fmt.Errorf("providers.paths: %q overlaps the always-blocked path %q and cannot be granted", grant, dir)
}

// Warnings returns the advisory lints for providers.paths. A read-only entry at
// or under a read-write entry grants nothing: read-write wins where they overlap.
func (c Config) Warnings() []health.Check {
	var w []health.Check
	for _, ro := range c.RO {
		for _, rw := range c.RW {
			if pathutil.AtOrUnder(ro, rw) {
				w = append(w, health.Check{State: health.Warn, Label: "paths.ro", Value: fmt.Sprintf("%q is covered by %q", ro, rw),
					Reason: "read-write grants win where they overlap, so this grant has no effect"})
				break
			}
		}
	}
	return w
}

// ValidateResolved refuses a grant that overlaps an always-blocked directory by name or after
// symlink resolution: a grant that resolves to or into one, or through a symlink to a directory
// that contains one. A grant that does not exist yet is checked through its existing ancestors.
// It reads host state, so only the launcher runs it, in addition to Validate. Grants arrive
// ~-expanded and cleaned.
func (c Config) ValidateResolved(floor alwaysblocked.Set) error {
	for _, m := range append(append([]string{}, c.RW...), c.RO...) {
		o, err := floor.Resolved(m)
		if err != nil {
			return fmt.Errorf("providers.paths: %q: %w", m, err)
		}
		if o.Kind == alwaysblocked.None {
			continue
		}
		switch {
		case o.Kind == alwaysblocked.Inside:
			return overlapErr(m, o.Dir)
		case o.Kind == alwaysblocked.ResolvesAbove:
			return fmt.Errorf("providers.paths: %q is a symlink to %q, which contains the always-blocked path %q — "+
				"the always-blocked mask cannot cover it under the link's name; grant %q directly instead", m, o.Real, o.Dir, o.Real)
		case o.Real == m:
			return fmt.Errorf("providers.paths: %q is at or inside the symlink target of the always-blocked path %q and cannot be granted", m, o.Dir)
		case o.Kind == alwaysblocked.ResolvesTo:
			return fmt.Errorf("providers.paths: %q resolves to the always-blocked path %q and cannot be granted", m, o.Dir)
		default:
			return fmt.Errorf("providers.paths: %q resolves to %q, which is inside the always-blocked path %q and cannot be granted", m, o.Real, o.Dir)
		}
	}
	return nil
}
