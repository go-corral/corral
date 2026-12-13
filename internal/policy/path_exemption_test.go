package policy

import (
	"strings"
	"testing"
)

func TestPathPatternExemptions(t *testing.T) {
	fsys := fakeFS{links: map[string]string{"/repo/testdata/link.pem": "/outside/key.pem"}}
	const pattern = "/repo/testdata/deploy/prod"
	inc, err := CompileIncludePattern(fsys, pattern)
	if err != nil {
		t.Fatal(err)
	}
	rule := &PathPatternRule{Exemption: Exemption{
		Setting: "policy.pathPattern", SkipRoots: []string{"/repo", "/etc", "/private/etc"}, Includes: []IncludePattern{inc},
	}}
	for _, tc := range []struct {
		name, tool string
		input      map[string]any
		deny       bool
		included   bool
	}{
		{"read fixture", "Read", map[string]any{"file_path": "testdata/key.pem"}, false, false},
		{"write fixture", "Write", map[string]any{"file_path": "testdata/new/key.pem"}, false, false},
		{"literal glob character", "Read", map[string]any{"file_path": "testdata/t[1]/key.pem"}, false, false},
		{"tilde", "Read", map[string]any{"file_path": "~/.ssh/id_rsa"}, true, false},
		{"brace", "Read", map[string]any{"file_path": "testdata/{a,b}.pem"}, true, false},
		{"outside", "Read", map[string]any{"file_path": "/repo-prod/key.pem"}, true, false},
		{"symlink out", "Read", map[string]any{"file_path": "testdata/link.pem"}, true, false},
		{"write config", "Write", map[string]any{"file_path": ".corral.yml"}, true, false},
		{"write under etc", "Write", map[string]any{"file_path": "/etc/ssl/key.pem"}, true, false},
		{"re-included read", "Read", map[string]any{"file_path": "testdata/deploy/prod/tls/key.pem"}, true, true},
		{"one multi-edit path outside", "MultiEdit", map[string]any{"edits": []any{
			map[string]any{"file_path": "testdata/.env"}, map[string]any{"file_path": "/outside/.env"},
		}}, true, false},
		{"glob in cwd", "Glob", map[string]any{"pattern": "samples/**/*.pem"}, false, false},
		{"glob above include", "Glob", map[string]any{"pattern": "**/*.pem", "path": "/repo/testdata"}, true, true},
		{"glob beside include", "Glob", map[string]any{"pattern": "*.pem", "path": "testdata/deploy/sample"}, false, false},
		{"search outside cwd", "Glob", map[string]any{"pattern": "**/*.pem", "path": "/srv/keys"}, true, false},
		{"grep search outside cwd", "Grep", map[string]any{"pattern": "value", "glob": "*.env", "path": "/srv/keys"}, true, false},
		{"tilde glob", "Glob", map[string]any{"pattern": "~/.ssh/*"}, true, false},
		{"tilde search directory", "Glob", map[string]any{"pattern": "*.pem", "path": "~/files"}, true, false},
		{"joined target", "Glob", map[string]any{"pattern": "credentials", "path": "/outside/.config/git"}, true, false},
		{"joined target relative to cwd", "Glob", map[string]any{"pattern": "credentials", "path": "testdata/deploy/prod/.config/git"}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := readEvent(t, tc.tool, tc.input, "/repo")
			ev.fsys = fsys
			d, hit, err := rule.Evaluate(ev)
			if err != nil || hit != tc.deny || (hit && d.Action != Deny) {
				t.Fatalf("Evaluate = (%+v, %t, %v), want deny %t", d, hit, err, tc.deny)
			}
			assertPathIncludeReason(t, d.Reason, pattern, tc.included)
		})
	}

	ev := readEvent(t, "mcp__fs__read", map[string]any{"path": "/repo/testdata/key.pem"}, "/repo")
	if d, hit, err := rule.Evaluate(ev); err != nil || !hit || d.Action != Allow || d.Rule != "mcp-sensitive-path" {
		t.Errorf("MCP path must be audited: (%+v, %t, %v)", d, hit, err)
	}
}

func TestBashPathExemptions(t *testing.T) {
	fsys := fakeFS{links: map[string]string{
		"/repo/testdata/canonical.pem": "/repo/testdata/control.pem",
		"/repo/testdata/samples/*.pem": "/outside/key.pem",
	}}
	const pattern = "/repo/testdata/deploy/prod"
	inc, err := CompileIncludePattern(fsys, pattern)
	if err != nil {
		t.Fatal(err)
	}
	rule := &BashRule{
		Exemption: Exemption{
			Setting: "policy.pathPattern", SkipRoots: []string{"/repo", "/home/alice"},
			Includes: []IncludePattern{inc}, Never: []string{"/home/alice/.ssh"},
		},
		SelfProtect: SelfProtect{ExtraPaths: map[string]string{
			"testdata/raw.pem": "a raw control path", "/repo/testdata/control.pem": "a canonical control path",
		}},
	}
	for _, tc := range []struct {
		cmd     string
		deny    bool
		include bool
	}{
		{"cat testdata/.env", false, false},
		{"ln -s .env /srv/app/config-link", true, false},
		{"ln -s /repo/.env /srv/app/config-link", true, false},
		{"ln -f /repo/testdata/.env /repo/deploy/prod", true, false},
		{"ln -s /repo/.env link.pem", true, false},
		{"echo x > testdata/.env", false, false},
		{"rm -r testdata/.ssh", false, false},
		{"cat testdata/.ssh/config", false, false},
		{"cat testdata/samples/**/*.pem", false, false},
		{"cat 'testdata/samples/*.pem'", true, false},
		{"cat ~/.ssh/id_rsa", true, false},
		{"cat $DIR/server.pem", true, false},
		{"cd /srv/app && cat .env", true, false},
		{`\cd /srv/app && cat .env`, true, false},
		{"cat testdata/.env; echo pushd", true, false},
		{"x=popd; cat testdata/.env", true, false},
		{"cd /tmp && cat /repo/testdata/server.pem", false, false},
		{"cat testdata/.env /outside/.env", true, false},
		{"find /srv -name '*.pem' -delete", true, false},
		{"cat -i/srv/keys/server.pem", true, false},
		{"$DD if=/srv/keys/server.pem of=/tmp/x", true, false},
		{"$SUDO find /srv -name '*.pem' -delete", true, false},
		{"$SUDO rm -rf testdata/.ssh", true, false},
		{"strings @/srv/keys/server.pem", true, false},
		{"cat testdata/link/../a.pem", true, false},
		{"echo x > /repo/testdata/link/../.env", true, false},
		{"cat ../repo/testdata/a.pem", true, false},
		{"cat ./testdata/a..b.pem", false, false},
		{"echo x > .corral.yml", true, false},
		{"echo x > testdata/raw.pem", true, false},
		{"echo x > testdata/canonical.pem", true, false},
		{"cat testdata/install.env | sh", true, false},
		{"cat /home/alice/.ssh/id_rsa", true, false},
		{"cat testdata/deploy/prod/server.pem", true, true},
		{"cat testdata/deploy/**/*.pem", true, true},
		{"echo x > testdata/deploy/prod/server.pem", true, true},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			ev := readEvent(t, "Bash", map[string]any{"command": tc.cmd}, "/repo")
			ev.fsys = fsys
			d, hit, err := rule.Evaluate(ev)
			if err != nil || hit != tc.deny || (hit && d.Action != Deny) {
				t.Fatalf("Evaluate = (%+v, %t, %v), want deny %t", d, hit, err, tc.deny)
			}
			assertPathIncludeReason(t, d.Reason, pattern, tc.include)
		})
	}
}

func TestSearchFilterExemptions(t *testing.T) {
	const pattern = "/repo/deploy/prod"
	fsys := fakeFS{}
	inc, err := CompileIncludePattern(fsys, pattern)
	if err != nil {
		t.Fatal(err)
	}
	base := Exemption{Setting: "policy.pathPattern", SkipRoots: []string{"/repo"}, Includes: []IncludePattern{inc}}
	joined := base
	joinedInc, err := CompileIncludePattern(fsys, "/repo/testdata/.config/git/prod")
	if err != nil {
		t.Fatal(err)
	}
	joined.Includes = []IncludePattern{joinedInc}
	blocked := Exemption{SkipRoots: []string{"/repo"}, Never: []string{"/repo/deploy/prod"}}
	fixtures := Exemption{SkipRoots: []string{"/repo/testdata", "/my repo/test data"}}
	for _, tc := range []struct {
		name, tool, cwd string
		input           map[string]any
		exemption       Exemption
		deny, included  bool
	}{
		{"bare glob above include", "Grep", "/repo", map[string]any{"glob": ".env"}, base, true, true},
		{"bare pattern above include", "Glob", "/repo", map[string]any{"pattern": ".env"}, base, true, true},
		{"joined filter above include", "Grep", "/repo", map[string]any{"glob": "credentials", "path": "testdata/.config/git"}, joined, true, true},
		{"bare glob above block", "Grep", "/repo", map[string]any{"glob": ".env"}, blocked, true, false},
		{"bare glob beside include", "Grep", "/repo", map[string]any{"glob": ".env", "path": "testdata"}, base, false, false},
		{"comma separated", "Grep", "/repo", map[string]any{"glob": "testdata/*.pem,*.pem"}, fixtures, true, false},
		{"space separated", "Grep", "/repo", map[string]any{"glob": "testdata/*.pem *.pem"}, fixtures, true, false},
		{"newline separated", "Grep", "/repo", map[string]any{"glob": "testdata/*.pem\n*.pem"}, fixtures, true, false},
		{"tab separated", "Grep", "/repo", map[string]any{"glob": "testdata/*.pem\t*.pem"}, fixtures, true, false},
		{"negated", "Grep", "/repo", map[string]any{"glob": "!testdata/*.pem"}, base, true, false},
		{"joined multi-filter", "Grep", "/repo", map[string]any{"glob": "other, /../credentials", "path": "testdata/.config/git"}, fixtures, true, false},
		{"spaces in cwd and path", "Grep", "/my repo", map[string]any{"glob": ".env", "path": "test data"}, fixtures, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := readEvent(t, tc.tool, tc.input, tc.cwd)
			ev.fsys = fsys
			rule := &PathPatternRule{Exemption: tc.exemption}
			d, hit, err := rule.Evaluate(ev)
			if err != nil || hit != tc.deny || (hit && d.Action != Deny) {
				t.Fatalf("Evaluate = (%+v, %t, %v), want deny %t", d, hit, err, tc.deny)
			}
			var wantPattern string
			if tc.included {
				wantPattern = tc.exemption.Includes[0].pattern
			}
			assertPathIncludeReason(t, d.Reason, wantPattern, tc.included)
		})
	}
}

func TestRecursivePathExemptions(t *testing.T) {
	const pattern = "/repo/testdata/.ssh/prod"
	fsys := fakeFS{}
	inc, err := CompileIncludePattern(fsys, pattern)
	if err != nil {
		t.Fatal(err)
	}
	base := Exemption{Setting: "policy.pathPattern", SkipRoots: []string{"/repo"}}
	included := base
	included.Includes = []IncludePattern{inc}
	blocked := base
	blocked.Never = []string{pattern}

	for _, tc := range []struct {
		name, tool string
		input      map[string]any
		exemption  Exemption
		deny       bool
		included   bool
	}{
		{"rm above include", "Bash", map[string]any{"command": "rm -rf testdata/.ssh"}, included, true, true},
		{"find above include", "Bash", map[string]any{"command": "find testdata/.ssh -delete"}, included, true, true},
		{"grep above include", "Grep", map[string]any{"pattern": "password", "path": "testdata/.ssh"}, included, true, true},
		{"glob above include", "Glob", map[string]any{"pattern": "*.txt", "path": "testdata/.ssh"}, included, true, true},
		{"cat beside include", "Bash", map[string]any{"command": "cat testdata/.ssh/config"}, included, false, false},
		{"rm exempt tree", "Bash", map[string]any{"command": "rm -rf testdata/.ssh"}, base, false, false},
		{"find exempt tree", "Bash", map[string]any{"command": "find testdata/.ssh -delete"}, base, false, false},
		{"grep exempt tree", "Grep", map[string]any{"pattern": "password", "path": "testdata/.ssh"}, base, false, false},
		{"rm above block", "Bash", map[string]any{"command": "rm -rf testdata/.ssh"}, blocked, true, false},
		{"find above block", "Bash", map[string]any{"command": "find testdata/.ssh -delete"}, blocked, true, false},
		{"grep above block", "Grep", map[string]any{"pattern": "password", "path": "testdata/.ssh"}, blocked, true, false},
		{"glob above block", "Glob", map[string]any{"pattern": "*.txt", "path": "testdata/.ssh"}, blocked, true, false},
		{"cat beside block", "Bash", map[string]any{"command": "cat testdata/.ssh/config"}, blocked, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := readEvent(t, tc.tool, tc.input, "/repo")
			ev.fsys = fsys
			eng := NewEngine(&BashRule{Exemption: tc.exemption}, &PathPatternRule{Exemption: tc.exemption})
			d, err := eng.Evaluate(ev)
			if err != nil || (d.Action == Deny) != tc.deny {
				t.Fatalf("Evaluate = (%+v, %v), want deny %t", d, err, tc.deny)
			}
			assertPathIncludeReason(t, d.Reason, pattern, tc.included)
		})
	}
}

func TestPathExemptionCanonicalizationErrors(t *testing.T) {
	e := Exemption{SkipRoots: []string{"/repo"}}
	for _, tc := range []struct {
		tool, field, value string
		rule               Rule
	}{
		{"Read", "file_path", "test.pem", &PathPatternRule{Exemption: e}},
		{"Glob", "pattern", "*.pem", &PathPatternRule{Exemption: e}},
		{"Bash", "command", "cat test.pem", &BashRule{Exemption: e}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			ev := readEvent(t, tc.tool, map[string]any{tc.field: tc.value}, "/repo")
			ev.fsys = deniedExemptionFS{}
			d, hit, err := tc.rule.Evaluate(ev)
			if tc.tool == "Bash" {
				if err != nil || !hit || d.Action != Deny {
					t.Fatalf("Bash should deny the raw word: (%+v, %t, %v)", d, hit, err)
				}
			} else if err == nil {
				t.Fatal("expected canonicalization error")
			}
		})
	}
}

func TestPathExemptionFixes(t *testing.T) {
	if fix := Fixes["bash"]; !strings.HasPrefix(fix, "None, by design.") || !strings.Contains(fix, "`policy.pathPattern.skipPaths`") ||
		!strings.Contains(fix, "If the directory is already there, name the file by an absolute path without `~`, `..`, a variable, or a glob.") ||
		!strings.Contains(fix, "does not help for `ln` or for a command whose name is a variable.") {
		t.Errorf("Bash fix = %q", fix)
	}
	for _, want := range []string{"`policy.pathPattern.skipPaths`", "`includePaths`", "If the directory is already there, use a literal path, or search a directory that has no blocked path below it.", "`/etc`", "corral's own files"} {
		if fix := Fixes["path-pattern"]; !strings.Contains(fix, want) {
			t.Errorf("path-pattern fix %q is missing %q", fix, want)
		}
	}
}

func assertPathIncludeReason(t *testing.T, reason, pattern string, included bool) {
	t.Helper()
	if strings.Contains(reason, "includePaths") != included {
		t.Errorf("reason %q, want include attribution: %t", reason, included)
	}
	if included && !strings.Contains(reason, "`policy.pathPattern.includePaths` pattern \""+pattern+"\"") {
		t.Errorf("reason %q does not name the config key and pattern", reason)
	}
}
