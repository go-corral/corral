package alwaysblocked

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Invariant: when a floor dir is itself a host symlink (dotfiles-managed ~/.ssh), the FS
// mask covers its real path too — otherwise an unrelated grant that reaches the target
// re-exposes the secrets under their real name, on both backends. The hook cannot cover
// this case (inside the sandbox the floor path is an empty tmpfs / denied, so there is no
// symlink left to follow), which makes the mask the authoritative layer here.

func TestAlwaysBlockedMaskFollowsSymlinkedDir(t *testing.T) {
	home := t.TempDir()
	real := filepath.Join(home, "dotfiles", "ssh")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(home, ".ssh")); err != nil {
		t.Fatal(err)
	}
	// t.TempDir can itself sit under a symlink (macOS /var/folders), so compare resolved.
	wantReal, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}

	mask := For(home).MaskPaths()
	if !slices.Contains(mask, filepath.Join(home, ".ssh")) {
		t.Errorf("mask must keep the lexical floor path; got %v", mask)
	}
	if !slices.Contains(mask, wantReal) {
		t.Errorf("mask must also cover the symlink target %q; got %v", wantReal, mask)
	}
	// The floor itself is never shortened — config can only add to it.
	for _, p := range For(home).Dirs() {
		if !slices.Contains(mask, p) {
			t.Errorf("mask dropped floor path %q; got %v", p, mask)
		}
	}
}

// A floor with no symlinks must produce exactly the lexical floor: the resolved form is
// de-duplicated away, so the generated bwrap argv / SBPL profile stays byte-identical for
// every normal home (this is what keeps the goldens from moving).
func TestAlwaysBlockedMaskIdenticalWhenNoSymlinks(t *testing.T) {
	// On macOS t.TempDir() sits under /var, a firmlink to /private/var, so the mask emits both
	// the lexical and resolved paths. Resolve the base to exercise the no-symlink case the test
	// name promises; on Linux EvalSymlinks is a no-op.
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{".ssh", ".gnupg", ".aws"} {
		if err := os.Mkdir(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := For(home).MaskPaths(), For(home).Dirs(); !slices.Equal(got, want) {
		t.Errorf("MaskPaths = %v, want the plain floor %v", got, want)
	}
}

// A floor dir that does not exist at all resolves to itself — no phantom entries, no
// duplicates (this is the common case for ~/.aws on most hosts).
func TestAlwaysBlockedMaskAbsentDirs(t *testing.T) {
	home := t.TempDir()
	if got, want := For(home).MaskPaths(), For(home).Dirs(); !slices.Equal(got, want) {
		t.Errorf("MaskPaths = %v, want the plain floor %v", got, want)
	}
}

// Invariant: For(home).Dirs() returns the full always-blocked set, absolute and expanded —
// SSH, GPG, the three cloud CLIs, and kubeconfig. Pinned as literals so an accidental
// removal from Entries fails loudly here.

func TestAlwaysBlockedExpansion(t *testing.T) {
	home := "/home/alice"
	floorPaths := For(home).Dirs()

	if len(floorPaths) != 6 {
		t.Fatalf("Dirs must return 6 paths, got %d: %v", len(floorPaths), floorPaths)
	}

	expected := []string{
		"/home/alice/.ssh",
		"/home/alice/.gnupg",
		"/home/alice/.aws",
		"/home/alice/.kube",
		"/home/alice/.config/gcloud",
		"/home/alice/.azure",
	}
	for _, exp := range expected {
		found := false
		for _, p := range floorPaths {
			if p == exp {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Dirs missing %q: %v", exp, floorPaths)
		}
	}
}

func TestAlwaysBlockedAbsolute(t *testing.T) {
	home := "/tmp/testcorral"
	floorPaths := For(home).Dirs()

	for _, p := range floorPaths {
		if !filepath.IsAbs(p) {
			t.Errorf("Dirs must return absolute paths, got %q", p)
		}
		if strings.Contains(p, "~") {
			t.Errorf("Dirs must expand tilde, got %q", p)
		}
	}
}

func TestWithout(t *testing.T) {
	home := "/home/alice"
	s := For(home)
	got := s.Without(filepath.Join(home, ".ssh")).Dirs()
	want := []string{
		"/home/alice/.gnupg",
		"/home/alice/.aws",
		"/home/alice/.kube",
		"/home/alice/.config/gcloud",
		"/home/alice/.azure",
	}
	if !slices.Equal(got, want) {
		t.Errorf("Without(~/.ssh).Dirs() = %v, want %v", got, want)
	}
	if len(s.Dirs()) != len(Entries) {
		t.Errorf("Without changed the original set: %v", s.Dirs())
	}
}

func TestOverlap(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := func(rel string) string { return filepath.Join(home, rel) }
	for _, d := range []string{".ssh/keys", "dotfiles/gnupg", "locked"} {
		if err := os.MkdirAll(at(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		".gnupg":      at("dotfiles/gnupg"),
		"abslink":     at(".ssh"),
		"sublink":     at(".ssh/keys"),
		"homelink":    home,
		"logs":        at(".ssh"),
		"loop":        at("loop"),
		"locked/link": at(".ssh"),
	} {
		if err := os.Symlink(target, at(link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(at("locked"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(at("locked"), 0o700) })

	for _, tc := range []struct {
		name       string
		lexical    bool   // call Lexical instead of Resolved
		without    string // entry removed from the set, relative to home
		unreadable bool   // needs a non-root user
		p          string // relative to home
		kind       Kind
		dir        string // relative to home; "" when kind is None
		real       string // relative to home; Resolved only
		wantErr    bool
	}{
		{name: "symlink to an entry", p: "abslink", kind: ResolvesTo, dir: ".ssh", real: ".ssh"},
		{name: "symlink into an entry", p: "sublink", kind: ResolvesInside, dir: ".ssh", real: ".ssh/keys"},
		{name: "symlink to the home directory", p: "homelink", kind: ResolvesAbove, dir: ".ssh", real: ""},
		{name: "plain home directory", p: "", kind: None, real: ""},
		{name: "plain parent of a symlinked entry's target", p: "dotfiles", kind: None, real: "dotfiles"},
		{name: "plain missing path", p: "not-created-yet", kind: None, real: "not-created-yet"},
		{name: "target of a symlinked entry", p: "dotfiles/gnupg", kind: ResolvesTo, dir: ".gnupg", real: "dotfiles/gnupg"},
		{name: "path under the target of a symlinked entry", p: "dotfiles/gnupg/keys", kind: ResolvesInside, dir: ".gnupg", real: "dotfiles/gnupg/keys"},
		{name: "missing path behind a symlink to an entry", p: "logs/sub", kind: ResolvesInside, dir: ".ssh", real: ".ssh/sub"},
		{name: "path through a symlink loop", p: "loop/x", wantErr: true},
		{name: "path under an entry", p: ".ssh/id_rsa", kind: Inside, dir: ".ssh", real: ".ssh/id_rsa"},
		{name: "path under a symlinked entry", p: ".gnupg/x", kind: Inside, dir: ".gnupg", real: "dotfiles/gnupg/x"},
		{name: "symlink to a removed entry", without: ".ssh", p: "abslink", kind: None, real: ".ssh"},
		{name: "path behind an unreadable directory", unreadable: true, p: "locked/link/sub", kind: None, real: "locked/link/sub"},
		{name: "lexical path under an entry", lexical: true, p: ".ssh/id_rsa", kind: Inside, dir: ".ssh"},
		{name: "lexical prefix sibling", lexical: true, p: ".ssh-backup", kind: None},
		{name: "lexical symlink to an entry", lexical: true, p: "abslink", kind: None},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.unreadable && os.Geteuid() == 0 {
				t.Skip("root reads a directory with mode 0")
			}
			s := For(home)
			if tc.without != "" {
				s = s.Without(at(tc.without))
			}
			var want Overlap
			if tc.kind != None {
				want = Overlap{Kind: tc.kind, Dir: at(tc.dir)}
			}
			var got Overlap
			if tc.lexical {
				got = s.Lexical(at(tc.p))
			} else {
				var err error
				got, err = s.Resolved(at(tc.p))
				if tc.wantErr {
					if err == nil {
						t.Fatalf("Resolved(%q) = %+v, want an error", tc.p, got)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				want.Real = at(tc.real)
			}
			if got != want {
				t.Errorf("got %+v, want %+v", got, want)
			}
		})
	}
}
