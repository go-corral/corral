package policy

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

// Exemption holds canonical roots for one policy check.
type Exemption struct {
	SkipRoots []string
	Includes  []IncludePattern
	Never     []string
	Setting   string
}

type IncludePattern struct {
	pattern string
	fixed   string
	glob    []string
}

func CompileIncludePattern(fsys FS, pattern string) (IncludePattern, error) {
	if !filepath.IsAbs(pattern) {
		return IncludePattern{}, fmt.Errorf("include pattern %q is not absolute", pattern)
	}
	for _, seg := range strings.Split(pattern, "/") {
		if _, err := path.Match(seg, ""); err != nil {
			return IncludePattern{}, fmt.Errorf("include pattern %q: %w", pattern, err)
		}
	}
	fixed, glob := splitExemptionPath(pattern)
	canon, err := CanonicalizeIn(fsys, fixed, "")
	if err != nil {
		return IncludePattern{}, err
	}
	segments := strings.FieldsFunc(glob, func(r rune) bool { return r == '/' })
	return IncludePattern{pattern: pattern, fixed: canon, glob: segments}, nil
}

// splitExemptionPath unescapes the literal prefix and keeps the glob text intact.
func splitExemptionPath(value string) (fixed, glob string) {
	var literal strings.Builder
	var start, prefixEnd int
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			i++
		case '*', '?', '[':
			return literal.String()[:prefixEnd], value[start:]
		case '/':
			start, prefixEnd = i+1, literal.Len()+1
		}
		literal.WriteByte(value[i])
	}
	return literal.String(), ""
}

// CheckCanonical checks a path that the caller already canonicalized.
func (e Exemption) CheckCanonical(canon string) (exempt bool, includedBy string) {
	return e.check(canon, false)
}

// CheckRaw resolves a value against an absolute search directory. The Bash caller handles expansions.
func (e Exemption) CheckRaw(fsys FS, value, searchDir string) (exempt bool, includedBy string, err error) {
	if len(e.SkipRoots) == 0 || value == "" || strings.HasPrefix(value, "~") || strings.ContainsAny(value, "{}\\\x00") {
		return false, "", nil
	}
	fixed, glob := splitExemptionPath(value)
	if strings.Contains(glob, "..") {
		return false, "", nil
	}
	if !filepath.IsAbs(value) && !filepath.IsAbs(searchDir) {
		return false, "", fmt.Errorf("relative value %q without an absolute search directory", value)
	}
	if fixed == "" {
		fixed = "."
	}
	canon, err := CanonicalizeIn(fsys, fixed, searchDir)
	if err != nil {
		return false, "", err
	}
	exempt, includedBy = e.check(canon, glob != "")
	return exempt, includedBy, nil
}

func (e Exemption) check(canon string, glob bool) (bool, string) {
	if !filepath.IsAbs(canon) || filepath.Clean(canon) != canon {
		return false, ""
	}
	for _, root := range e.Never {
		if Within(canon, root) || (glob && Within(root, canon)) {
			return false, ""
		}
	}
	for _, root := range e.SkipRoots {
		if !Within(canon, root) {
			continue
		}
		for _, inc := range e.Includes {
			if inc.matches(canon, glob) {
				return false, inc.pattern
			}
		}
		return true, ""
	}
	return false, ""
}

func (inc IncludePattern) matches(canon string, glob bool) bool {
	if glob {
		return Within(canon, inc.fixed) || Within(inc.fixed, canon)
	}
	if canon == inc.fixed {
		return segMatch(nil, inc.glob)
	}
	rel, ok := relUnder(canon, inc.fixed)
	return ok && (len(inc.glob) == 0 || matchAnyPrefix(strings.Split(rel, "/"), inc.glob))
}
