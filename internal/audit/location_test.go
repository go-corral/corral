package audit

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The audit path resolves in the order pin, policy.audit.path, default. Path ignores the pin,
// so a nested launch resolves from its own config.
func TestPathResolutionOrder(t *testing.T) {
	const (
		configDir   = "/home/u/.claude"
		pin         = "/pin/audit.jsonl"
		custom      = "/custom/audit.jsonl"
		wantDefault = "/state/corral/audit/99b1807e/corral-audit.jsonl"
	)
	withCustom := Config{Path: custom}

	for _, tc := range []struct {
		name        string
		pin         string
		cfg         Config
		wantPath    string
		wantSession string
	}{
		{"default", "", Config{}, wantDefault, wantDefault},
		{"policy.audit.path over the default", "", withCustom, custom, custom},
		{"pin over policy.audit.path", pin, withCustom, custom, pin},
		{"pin over the default", pin, Config{}, wantDefault, pin},
	} {
		if got := Path(tc.cfg, "/state", configDir); got != tc.wantPath {
			t.Errorf("%s: Path: got %q, want %q", tc.name, got, tc.wantPath)
		}
		if got := SessionPath(tc.pin, tc.cfg, "/state", configDir); got != tc.wantSession {
			t.Errorf("%s: SessionPath: got %q, want %q", tc.name, got, tc.wantSession)
		}
	}
}

func TestLegacyPath(t *testing.T) {
	if got, want := LegacyPath("/home/u/.claude"), "/home/u/.claude/corral-audit.jsonl"; got != want {
		t.Errorf("LegacyPath: got %q, want %q", got, want)
	}
}

func TestLockPath(t *testing.T) {
	if got, want := LockPath("/state/corral/audit/99b1807e/corral-audit.jsonl"), "/state/corral/audit/99b1807e/corral-audit.jsonl.lock"; got != want {
		t.Errorf("LockPath: got %q, want %q", got, want)
	}
}

// Logs must name every log the logger and the rotator can leave behind, including a key
// directory that holds only a backup or only the lock file.
func TestLogsNamesEveryKeyDir(t *testing.T) {
	state := t.TempDir()
	start := time.Unix(1700000000, 0).UTC()

	live := DefaultPath(state, filepath.Join(t.TempDir(), ".claude"))
	l := newLogger(live, time.Hour, 24*time.Hour, false)
	l.now = func() time.Time { return start }
	if err := l.Log(Record{Action: "allow"}); err != nil {
		t.Fatal(err)
	}
	l.now = func() time.Time { return start.Add(90 * time.Minute) }
	if err := l.Log(Record{Action: "allow"}); err != nil {
		t.Fatal(err)
	}

	auditDir := filepath.Dir(filepath.Dir(live))
	backupOnly := filepath.Join(auditDir, "00000001", fileName)
	lockOnly := filepath.Join(auditDir, "00000002", fileName)
	for _, dir := range []string{filepath.Dir(backupOnly), filepath.Dir(lockOnly)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, backupOnly+"."+start.Format(rotateStampLayout)+".gz", "rotated")
	writeFile(t, LockPath(lockOnly), "")

	got := Logs(state)
	want := []string{live, backupOnly, lockOnly}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("Logs: got %v, want %v", got, want)
	}

	named := map[string]bool{}
	for _, p := range got {
		for _, f := range append([]string{p, LockPath(p)}, Backups(p)...) {
			if _, err := os.Lstat(f); err == nil {
				named[f] = true
			}
		}
	}
	var names []string
	for f := range named {
		names = append(names, f)
	}
	slices.Sort(names)

	var onDisk []string
	err := filepath.WalkDir(auditDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			onDisk = append(onDisk, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(onDisk)
	if !slices.Equal(names, onDisk) {
		t.Errorf("Logs, LockPath and Backups name %v, the directory holds %v", names, onDisk)
	}
}

// PrepareDir creates a custom audit-log directory; a dry run creates nothing.
func TestPrepareAuditDir(t *testing.T) {
	home := t.TempDir()
	var cfg Config
	dir := filepath.Join(home, "state")
	cfg.Path = filepath.Join(dir, "audit.jsonl")
	if err := PrepareDir(cfg, home, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("dry run must not create the directory, stat err: %v", err)
	}

	if err := PrepareDir(cfg, home, false); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("directory must exist with mode 0700, got %v, err %v", fi, err)
	}
}

// PrepareDir refuses a directory that is or contains the home directory, one under an
// always-blocked path, and one that resolves into an always-blocked path through a symlinked
// ancestor, without creating it.
func TestPrepareAuditDirRefuses(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(home, "logs")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		filepath.Join(home, "audit.jsonl"),
		"/audit.jsonl",
		filepath.Join(home, ".ssh", "audit.jsonl"),
		filepath.Join(home, "logs", "sub", "audit.jsonl"),
	} {
		var cfg Config
		cfg.Path = p
		if err := PrepareDir(cfg, home, false); err == nil {
			t.Errorf("%s: want refusal", p)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh", "sub")); !os.IsNotExist(err) {
		t.Errorf("a refused directory must not be created, stat err: %v", err)
	}

	// A symlink to the home directory resolves to a directory that contains always-blocked paths.
	if err := os.Symlink(home, filepath.Join(home, "home-link")); err != nil {
		t.Fatal(err)
	}
	var cfg Config
	cfg.Path = filepath.Join(home, "home-link", "audit.jsonl")
	if err := PrepareDir(cfg, home, false); err == nil || !strings.Contains(err.Error(), "contains the always-blocked path") {
		t.Errorf("a symlink to the home directory: want a refusal naming the always-blocked path, got %v", err)
	}
}
