// Package alwaysblocked owns the secret directories that corral blocks regardless of config,
// and the rule that decides whether a path overlaps one of them.
package alwaysblocked

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/go-corral/corral/internal/pathutil"
)

// Entry is one always-blocked directory.
type Entry struct {
	Path string // "~/"-prefixed
	What string // human-readable description
}

// Entries are the always-blocked directories, in mask order. An entry must meet the criterion
// in docs/explanation/threat-model.md.
var Entries = []Entry{
	{"~/.ssh", "an SSH key directory"},
	{"~/.gnupg", "a GPG key directory"},
	{"~/.aws", "an AWS credentials directory"},
	{"~/.kube", "a Kubernetes credentials directory"},
	{"~/.config/gcloud", "a Google Cloud credentials directory"},
	{"~/.azure", "an Azure credentials directory"},
}

// Set is the list of always-blocked directories for one home directory.
type Set struct{ dirs []string }

// For returns the Set for home. It does not read the host.
func For(home string) Set {
	dirs := make([]string, len(Entries))
	for i, e := range Entries {
		dirs[i] = filepath.Join(home, strings.TrimPrefix(e.Path, "~/"))
	}
	return Set{dirs: dirs}
}

// Dirs returns the ~-expanded, cleaned directories in list order. It does not read the host.
func (s Set) Dirs() []string {
	return slices.Clone(s.dirs)
}

// MaskPaths returns, for each directory in list order, the directory and then its resolved
// real path, without duplicates. It reads the host.
func (s Set) MaskPaths() []string {
	out := make([]string, 0, len(s.dirs))
	seen := make(map[string]bool, len(s.dirs))
	for _, p := range s.dirs {
		for _, q := range []string{p, pathutil.Resolve(p)} {
			if !seen[q] {
				seen[q] = true
				out = append(out, q)
			}
		}
	}
	return out
}

// Without returns a copy of s without dir.
func (s Set) Without(dir string) Set {
	return Set{dirs: slices.DeleteFunc(slices.Clone(s.dirs), func(d string) bool { return d == dir })}
}

// Kind is the way a path overlaps an always-blocked directory.
type Kind int

const (
	None           Kind = iota
	Inside              // p is at or under an always-blocked directory by name
	ResolvesTo          // p resolves to the real path of an always-blocked directory
	ResolvesInside      // p resolves to a path under the real path of one
	ResolvesAbove       // p resolves, through a symlink, to a directory that contains the real path of one
)

// Overlap is the result of an overlap check.
type Overlap struct {
	Kind Kind
	Dir  string // the always-blocked directory, ~-expanded
	Real string // p after resolution; set by Resolved only
}

// Lexical returns Inside for the first directory that p is at or under by name, else None.
// p must be absolute. It does not read the host.
func (s Set) Lexical(p string) Overlap {
	p = filepath.Clean(p)
	for _, dir := range s.dirs {
		if pathutil.AtOrUnder(p, dir) {
			return Overlap{Kind: Inside, Dir: dir}
		}
	}
	return Overlap{}
}

// Resolved compares p by name and after symlink resolution with each directory and its real
// path, in list order, and returns the first overlap. p must be absolute. The deepest existing
// ancestor of p is resolved and the missing rest is kept by name. When resolution is denied
// permission, p is compared by name only; any other resolution error is returned. It reads the
// host.
func (s Set) Resolved(p string) (Overlap, error) {
	p = filepath.Clean(p)
	real, err := pathutil.ResolveExistingPrefix(filepath.EvalSymlinks, p)
	if errors.Is(err, fs.ErrPermission) {
		real = p
	} else if err != nil {
		return Overlap{}, err
	}
	for _, dir := range s.dirs {
		resolvedDir := pathutil.Resolve(dir)
		switch {
		case pathutil.AtOrUnder(p, dir):
			return Overlap{Kind: Inside, Dir: dir, Real: real}, nil
		case real == resolvedDir:
			return Overlap{Kind: ResolvesTo, Dir: dir, Real: real}, nil
		case pathutil.Under(real, resolvedDir):
			return Overlap{Kind: ResolvesInside, Dir: dir, Real: real}, nil
		case real != p && pathutil.Under(resolvedDir, real):
			return Overlap{Kind: ResolvesAbove, Dir: dir, Real: real}, nil
		}
	}
	return Overlap{Real: real}, nil
}
