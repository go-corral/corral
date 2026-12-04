// Package pathutil holds path helpers that security-relevant path gates share.
package pathutil

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
)

// ConfigDirKey keys corral's per-agent-config-dir state, the private home and the audit log:
// the first 4 bytes of the SHA-256 of the cleaned, uncanonicalized dir, in hex.
func ConfigDirKey(agentConfigDir string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(agentConfigDir)))
	return hex.EncodeToString(sum[:4])
}

// CacheDir is corral's host cache directory under home.
func CacheDir(home string) string {
	return filepath.Join(home, ".cache", "corral")
}

func nestedUnder(p, dir string) bool {
	return len(p) > len(dir) &&
		p[:len(dir)] == dir &&
		p[len(dir):len(dir)+1] == string(filepath.Separator)
}

// AtOrUnder reports whether p equals or is nested under dir. Both arguments must be
// absolute and cleaned. Prefix-safe; "/" contains every absolute path.
func AtOrUnder(p, dir string) bool {
	if p == dir {
		return true
	}
	if dir == string(filepath.Separator) {
		return true
	}
	return nestedUnder(p, dir)
}

// Under reports whether p is strictly nested under dir (equal paths return false).
func Under(p, dir string) bool {
	if dir == string(filepath.Separator) {
		return strings.HasPrefix(p, dir) && p != dir
	}
	return nestedUnder(p, dir)
}

func AtOrUnderClean(p, dir string) bool {
	return AtOrUnder(filepath.Clean(p), filepath.Clean(dir))
}

// Resolve returns p's symlink-resolved real path, falling back to cleaned p when it cannot
// be resolved. A resolution failure is never an error: the lexical fallback is what the
// caller's own check already compared, so Resolve is used in addition to a lexical check,
// never instead of it.
func Resolve(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return filepath.Clean(p)
}

func RequireAbs(field, p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s: %q must be an absolute or ~-prefixed path", field, p)
	}
	return nil
}

// ResolveExistingPrefix resolves p with eval, which has the semantics of filepath.EvalSymlinks.
// It resolves the deepest ancestor of p that exists and appends the missing tail, cleaned but
// not resolved. Any eval error other than "does not exist" is returned.
func ResolveExistingPrefix(eval func(string) (string, error), p string) (string, error) {
	var tail []string // path components, deepest first
	cur := p
	for {
		resolved, err := eval(cur)
		if err == nil {
			out := resolved
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return out, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("canonicalize %q: %w", p, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("canonicalize %q: no existing ancestor", p)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}
