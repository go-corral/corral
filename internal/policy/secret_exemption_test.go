package policy

import (
	"strings"
	"testing"
)

func TestSecretScanExemptions(t *testing.T) {
	secret := "AKIA" + strings.Repeat("Q", 16)
	fsys := fakeFS{
		links: map[string]string{"/repo/testdata/link.txt": "/outside/a.txt"},
		files: map[string]string{
			"/repo/testdata/a.txt":    secret,
			"/repo/deploy/prod/a.txt": secret,
			"/outside/a.txt":          secret,
		},
	}
	const pattern = "/repo/deploy/prod"
	inc, err := CompileIncludePattern(fsys, pattern)
	if err != nil {
		t.Fatal(err)
	}
	rule := &SecretScanRule{Exemption: Exemption{
		Setting: "policy.secretScan", SkipRoots: []string{"/repo"}, Includes: []IncludePattern{inc},
	}}
	edits := func(paths ...string) map[string]any {
		var list []any
		for _, p := range paths {
			list = append(list, map[string]any{"file_path": p, "new_string": secret})
		}
		return map[string]any{"edits": list}
	}
	for _, tc := range []struct {
		name, tool string
		input      map[string]any
		deny       bool
		included   bool
	}{
		{"read under skip root", "Read", map[string]any{"file_path": "testdata/a.txt"}, false, false},
		{"read outside", "Read", map[string]any{"file_path": "/outside/a.txt"}, true, false},
		{"read through a symlink out", "Read", map[string]any{"file_path": "testdata/link.txt"}, true, false},
		{"read re-included", "Read", map[string]any{"file_path": "deploy/prod/a.txt"}, true, true},
		{"write under skip root", "Write", map[string]any{"file_path": "testdata/new.txt", "content": secret}, false, false},
		{"write outside", "Write", map[string]any{"file_path": "/outside/new.txt", "content": secret}, true, false},
		{"write re-included", "Write", map[string]any{"file_path": "deploy/prod/new.txt", "content": secret}, true, true},
		{"write to a tilde path", "Write", map[string]any{"file_path": "~/new.txt", "content": secret}, true, false},
		{"write without a path", "Write", map[string]any{"content": secret}, true, false},
		{"multi-edit under skip root", "MultiEdit", edits("testdata/a.txt", "testdata/b.txt"), false, false},
		{"multi-edit with one path outside", "MultiEdit", edits("testdata/a.txt", "/outside/a.txt"), true, false},
		{"mcp argument", "mcp__fs__write", map[string]any{"path": "/repo/testdata/a.txt", "content": secret}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := readEvent(t, tc.tool, tc.input, "/repo")
			ev.fsys = fsys
			d, hit, err := rule.Evaluate(ev)
			if err != nil || hit != tc.deny || (hit && d.Action != Deny) {
				t.Fatalf("Evaluate = (%+v, %t, %v), want deny %t", d, hit, err, tc.deny)
			}
			if strings.Contains(d.Reason, secret) {
				t.Error("the reason contains the secret")
			}
			if strings.Contains(d.Reason, "includePaths") != tc.included {
				t.Errorf("reason %q, want include attribution: %t", d.Reason, tc.included)
			}
			if tc.included && !strings.Contains(d.Reason, "`policy.secretScan.includePaths` pattern \""+pattern+"\"") {
				t.Errorf("reason %q does not name the config key and pattern", d.Reason)
			}
		})
	}
}

func TestSecretScanFix(t *testing.T) {
	for _, want := range []string{
		"`policy.secretScan.skipPaths`", "`includePaths`", "placeholder", "`policy.secretScan.entropyThreshold`",
	} {
		if fix := Fixes["secret-scan"]; !strings.Contains(fix, want) {
			t.Errorf("secret-scan fix %q is missing %q", fix, want)
		}
	}
}
