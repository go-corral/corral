package policy

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestExemptionCanonical(t *testing.T) {
	dir := mustCanon(t, t.TempDir())
	repo := filepath.Join(dir, "repo")
	if err := os.Mkdir(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(repo, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, target, include string
		want, reIncluded      bool
	}{
		{name: "at root", target: repo, want: true},
		{name: "under root", target: repo + "/key.pem", want: true},
		{name: "same prefix sibling", target: repo + "-prod/key.pem"},
		{name: "outside", target: dir + "/other/key.pem", include: dir + "/other"},
		{name: "include directory", target: repo + "/prod", include: repo + "/prod", reIncluded: true},
		{name: "include subtree", target: repo + "/prod/tls/key.pem", include: repo + "/prod", reIncluded: true},
		{name: "single level glob", target: repo + "/test/key.pem", include: repo + "/*.pem", want: true},
		{name: "recursive glob", target: repo + "/test/tls/key.pem", include: repo + "/**/*.pem", reIncluded: true},
		{name: "recursive glob uses zero segments", target: repo + "/key.pem", include: repo + "/**/*.pem", reIncluded: true},
		{name: "recursive glob matches root", target: repo, include: repo + "/**", reIncluded: true},
		{name: "glob matches ancestor directory", target: repo + "/prod1/tls/key.pem", include: repo + "/?rod[12]", reIncluded: true},
		{name: "escaped prefix", target: repo + `/[?*\]/key.pem`, include: repo + `/\[\?\*\\]/*.pem`, reIncluded: true},
		{name: "escaped literal include", target: repo + `/prod*/key.pem`, include: repo + `/prod\*`, reIncluded: true},
		{name: "symlinked directory", target: repo + "/prod/key.pem", include: link + "/prod/*.pem", reIncluded: true},
		{name: "at never root", target: repo + "/blocked"},
		{name: "under never root", target: repo + "/blocked/key.pem"},
		{name: "beside never root", target: repo + "/blocked-test/key.pem", want: true},
		{name: "empty canonical path"},
		{name: "relative canonical path", target: "key.pem"},
		{name: "unclean canonical path", target: repo + "/../key.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := Exemption{SkipRoots: []string{repo, repo + "/prod"}, Never: []string{repo + "/blocked"}}
			var wantPattern string
			if tc.include != "" {
				inc, err := CompileIncludePattern(OSFS{}, tc.include)
				if err != nil {
					t.Fatal(err)
				}
				e.Includes = []IncludePattern{inc}
				if tc.reIncluded {
					wantPattern = tc.include
				}
			}
			got, pattern := e.check(tc.target, false)
			if got != tc.want || pattern != wantPattern {
				t.Errorf("check(%q, false) = (%t, %q), want (%t, %q)", tc.target, got, pattern, tc.want, wantPattern)
			}
		})
	}
}

func TestExemptionRaw(t *testing.T) {
	const repo = "/repo"
	const prod = repo + "/deploy/prod"
	const blocked = repo + "/blocked"
	fsys := fakeFS{links: map[string]string{repo + "/linked.pem": "/outside/key.pem"}}
	inc, err := CompileIncludePattern(fsys, prod)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, value, dir string
		want, reIncluded bool
		wantErr          bool
	}{
		{name: "empty", dir: repo},
		{name: "literal", value: "key.pem", dir: repo, want: true},
		{name: "absolute", value: repo + "/key.pem", want: true},
		{name: "relative without search directory", value: "key.pem", wantErr: true},
		{name: "symlink outside", value: "linked.pem", dir: repo},
		{name: "tilde", value: "~/key.pem", dir: repo},
		{name: "brace", value: "test/{one,two}.pem", dir: repo},
		{name: "backslash", value: `test/key\.pem`, dir: repo},
		{name: "parent in first glob segment", value: "[..]/*.pem", dir: repo},
		{name: "parent after glob", value: "test/*/../key.pem", dir: repo},
		{name: "dot star can match parent", value: "test/.*/key.pem", dir: repo},
		{name: "dot question can match parent", value: "test/.?/key.pem", dir: repo},
		{name: "dot before negated class", value: "test/.[!a]*/key.pem", dir: repo},
		{name: "dot before POSIX class", value: "test/.[[:punct:]]/key.pem", dir: repo},
		{name: "later segment can match parent", value: "test/**/.[.]/key.pem", dir: repo},
		{name: "star cannot match parent", value: "test/*/key.pem", dir: repo, want: true},
		{name: "env glob cannot match parent", value: "test/.env*", dir: repo, want: true},
		{name: "parent before glob", value: "other/../*.pem", dir: repo + "/test", want: true},
		{name: "literal re-included", value: "deploy/prod/key.pem", dir: repo, reIncluded: true},
		{name: "above include", value: "**/*.pem", dir: repo + "/deploy", reIncluded: true},
		{name: "beside include", value: "**/*.pem", dir: repo + "/deploy/test", want: true},
		{name: "at include", value: "**/*.pem", dir: prod, reIncluded: true},
		{name: "inside include", value: "**/*.pem", dir: prod + "/tls", reIncluded: true},
		{name: "relative fixed directory", value: "test/**/*.pem", dir: repo, want: true},
		{name: "absolute fixed directory", value: repo + "/test/**/*.pem", dir: "/outside", want: true},
		{name: "fixed directory outside skip", value: "**/*.pem", dir: "/outside"},
		{name: "above never root", value: "**/*.pem", dir: repo},
		{name: "at never root", value: "**/*.pem", dir: blocked},
		{name: "inside never root", value: "**/*.pem", dir: blocked + "/tls"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := Exemption{SkipRoots: []string{repo}, Includes: []IncludePattern{inc}, Never: []string{blocked}}
			wantPattern := ""
			if tc.reIncluded {
				wantPattern = prod
			}
			got, pattern, err := e.checkRaw(fsys, tc.value, tc.dir, false)
			if got != tc.want || pattern != wantPattern || (err != nil) != tc.wantErr {
				t.Errorf("checkRaw(%q, %q) = (%t, %q, %v), want (%t, %q, error: %t)", tc.value, tc.dir, got, pattern, err, tc.want, wantPattern, tc.wantErr)
			}
		})
	}
}

type deniedExemptionFS struct{ fakeFS }

func (deniedExemptionFS) EvalSymlinks(string) (string, error) { return "", fs.ErrPermission }

func TestExemptionResolutionError(t *testing.T) {
	fsys := deniedExemptionFS{}
	e := Exemption{SkipRoots: []string{"/repo"}}
	if got, pattern, err := e.checkRaw(fsys, "*.pem", "/repo", false); got || pattern != "" || err == nil {
		t.Errorf("checkRaw with denied resolution = (%t, %q, %v)", got, pattern, err)
	}
	if inc, err := CompileIncludePattern(fsys, "/repo/*.pem"); err != nil || inc.fixed != "/repo" {
		t.Errorf("CompileIncludePattern with denied resolution = (%+v, %v), want the lexical directory", inc, err)
	}
}

func TestCompileIncludePatternInvalid(t *testing.T) {
	for _, pattern := range []string{"", "repo/*.pem", "/repo/[a", `/repo/trailing\`} {
		if _, err := CompileIncludePattern(fakeFS{}, pattern); err == nil {
			t.Errorf("CompileIncludePattern(%q) did not return an error", pattern)
		}
	}
}
