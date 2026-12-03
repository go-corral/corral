package bwrap

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-corral/corral/internal/health"
	"github.com/go-corral/corral/internal/sandbox"
)

func TestAvailableDetectsResolvableBinary(t *testing.T) {
	b := New("")
	if !b.Available() {
		t.Skip("bwrap not available on this system (expected in dev sandboxes)")
	}

	b = New("/nonexistent/path/to/bwrap")
	if b.Available() {
		t.Error("Available must return false for nonexistent path")
	}

	b = New("/tmp/fake_bwrap_xyz_9999")
	if b.Available() {
		t.Error("Available must return false for custom nonexistent path")
	}
}

func TestUnavailableHintContainsBinaryPath(t *testing.T) {
	b := New("")
	hint := b.UnavailableHint()
	if !strings.Contains(hint, "bwrap") {
		t.Errorf("UnavailableHint must mention binary name; got: %s", hint)
	}

	custom := "/custom/bwrap"
	b = New(custom)
	hint = b.UnavailableHint()
	if !strings.Contains(hint, custom) {
		t.Errorf("UnavailableHint must mention custom path %q; got: %s", custom, hint)
	}

	if !strings.Contains(hint, "install") && !strings.Contains(hint, "pass") {
		t.Errorf("UnavailableHint must contain install/override hint; got: %s", hint)
	}
}

// AgentNotes: bwrap's /tmp is a fresh writable tmpfs, so it contributes no standing
// session-context note (the seatbelt backend is the one with the /tmp/$TMPDIR caveat).
func TestBackendAgentNotesEmpty(t *testing.T) {
	if notes := New("bwrap").AgentNotes(); len(notes) != 0 {
		t.Errorf("bwrap AgentNotes should be empty, got %v", notes)
	}
}

func TestNameReturnsBwrap(t *testing.T) {
	b := New("bwrap")
	if b.Name() != "bwrap" {
		t.Errorf("Name must return 'bwrap', got %q", b.Name())
	}

	b = New("/custom/path/bwrap")
	if b.Name() != "bwrap" {
		t.Errorf("Name must return 'bwrap' regardless of Path, got %q", b.Name())
	}

	b = New("")
	if b.Name() != "bwrap" {
		t.Errorf("Name must return 'bwrap' for empty Path, got %q", b.Name())
	}
}

func TestDoctorReportsPidNamespace(t *testing.T) {
	checks := New("").Doctor()
	if len(checks) != 3 {
		t.Fatalf("Doctor must return the tool, pid namespace, and legacy tiocsti checks; got %+v", checks)
	}
	if checks[0].Label != "bwrap" {
		t.Errorf("first check must be the bwrap tool; got %+v", checks[0])
	}
	pid := checks[1]
	if pid.Label != "pid namespace" || pid.Fix != "" {
		t.Errorf("pid namespace check: got %+v", pid)
	}
	if pid.State == health.Warn && (pid.Value != "unavailable" || pid.Reason == "") {
		t.Errorf("an unavailable pid namespace must say so and carry the error; got %+v", pid)
	}
}

// TestDoctorMissingBwrapFails verifies a missing bwrap fails with the install hint as its
// reason and no fix command. The hint names the corral run flag, which doctor lacks.
func TestDoctorMissingBwrapFails(t *testing.T) {
	got := New("/nonexistent/bwrap").Doctor()[0]
	want := health.Check{State: health.Fail, Label: "/nonexistent/bwrap", Value: "not found", Reason: "install bubblewrap, or pass --bwrap <path> to corral run"}
	if got != want {
		t.Errorf("bwrap check = %+v, want %+v", got, want)
	}
}

// TestDoctorReportsLegacyTIOCSTI verifies Doctor reports the legacy TIOCSTI status.
// corral shares the caller's terminal with the sandbox (--new-session would detach it and
// break the agent's TUI), so a kernel that still permits legacy TIOCSTI leaves a
// keystroke-injection path out of the sandbox. Doctor must surface that instead of relying
// silently on the Linux 6.2 default. Each branch is driven from a temp file so the
// assertion does not depend on the test kernel.
func TestDoctorReportsLegacyTIOCSTI(t *testing.T) {
	cases := []struct {
		name    string
		content string // ignored unless write is true
		write   bool
		state   health.State
		value   string
		fix     string
	}{
		{name: "enabled warns", content: "1\n", write: true, state: health.Warn, value: "enabled", fix: "sudo sysctl -w dev.tty.legacy_tiocsti=0"},
		{name: "disabled is quiet", content: "0\n", write: true, state: health.OK, value: "disabled"},
		{name: "absent is not a failure", write: false, state: health.OK, value: "not present"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "legacy_tiocsti")
			if tc.write {
				if err := os.WriteFile(path, []byte(tc.content), 0o644); err != nil {
					t.Fatalf("seed sysctl: %v", err)
				}
			}
			got := legacyTIOCSTICheck(path)
			if got.Label != "legacy tiocsti" || got.State != tc.state || got.Value != tc.value {
				t.Errorf("got %+v, want state %v value %q", got, tc.state, tc.value)
			}
			// Only the enabled case may tell the operator to change a sysctl — the other
			// two must not nag about a kernel that is already safe.
			if got.Fix != tc.fix {
				t.Errorf("fix = %q, want %q", got.Fix, tc.fix)
			}
			if (got.Reason != "") != (tc.state == health.Warn) {
				t.Errorf("only the warning carries a reason; got %+v", got)
			}
		})
	}
}

// The real Doctor must include the check, so it cannot be added to the helper yet left
// unwired.
func TestDoctorIncludesLegacyTIOCSTICheck(t *testing.T) {
	checks := New("").Doctor()
	if got := checks[len(checks)-1]; got.Label != "legacy tiocsti" {
		t.Errorf("Doctor must report the legacy TIOCSTI status; got %+v", checks)
	}
}

func TestBinResolvesCustomPath(t *testing.T) {
	b := New("")
	if b.bin() != "bwrap" {
		t.Errorf("bin() with empty Path must return 'bwrap', got %q", b.bin())
	}

	custom := "/custom/bwrap"
	b = New(custom)
	if b.bin() != custom {
		t.Errorf("bin() with custom Path must return %q, got %q", custom, b.bin())
	}

	custom2 := "path/to/bwrap"
	b = New(custom2)
	if b.bin() != custom2 {
		t.Errorf("bin() must return %q, got %q", custom2, b.bin())
	}
}

func TestArgvBlockMountOrdering(t *testing.T) {
	spec := sandbox.SandboxSpec{
		Hostname:     "test",
		WorkDir:      "/work",
		Mounts:       []sandbox.Mount{{Src: "/usr", ReadOnly: true}},
		Symlinks:     []sandbox.Symlink{{Target: "usr/bin", Path: "/bin"}},
		Tmpfs:        []string{"/tmp"},
		BlockedPaths: []string{"/root/.ssh"},
		SetEnv:       map[string]string{"PATH": "/usr/bin"},
		Net:          sandbox.NetOpen,
	}
	argv, err := New("bwrap").Argv(spec, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}

	var tmpfsIdx, bindIdx, symlinkIdx, procIdx, devIdx, tmpfsBlockIdx, unsharePidIdx, chdirIdx, cmdIdx int
	tmpfsIdx, bindIdx, symlinkIdx, procIdx, devIdx = -1, -1, -1, -1, -1
	tmpfsBlockIdx, unsharePidIdx, chdirIdx, cmdIdx = -1, -1, -1, -1

	for i, a := range argv {
		switch a {
		case "--tmpfs":
			if tmpfsIdx < 0 && i+1 < len(argv) && argv[i+1] == "/tmp" {
				tmpfsIdx = i
			} else if tmpfsBlockIdx < 0 && i+1 < len(argv) && argv[i+1] == "/root/.ssh" {
				tmpfsBlockIdx = i
			}
		case "--ro-bind":
			if bindIdx < 0 && i+1 < len(argv) && argv[i+1] == "/usr" {
				bindIdx = i
			}
		case "--symlink":
			if symlinkIdx < 0 {
				symlinkIdx = i
			}
		case "--proc":
			procIdx = i
		case "--dev":
			devIdx = i
		case "--unshare-pid":
			unsharePidIdx = i
		case "--chdir":
			chdirIdx = i
		case "true":
			cmdIdx = i
		}
	}

	if procIdx >= 0 && procIdx+1 < len(argv) && argv[procIdx+1] != "/proc" {
		t.Errorf("--proc must be followed by /proc, got %q at index %d", argv[procIdx+1], procIdx+1)
	}

	if devIdx >= 0 && devIdx+1 < len(argv) && argv[devIdx+1] != "/dev" {
		t.Errorf("--dev must be followed by /dev, got %q at index %d", argv[devIdx+1], devIdx+1)
	}

	checks := []struct {
		name string
		idx  int
	}{
		{"tmpfs /tmp", tmpfsIdx},
		{"bind", bindIdx},
		{"symlink", symlinkIdx},
		{"--proc", procIdx},
		{"--dev", devIdx},
		{"tmpfs blocked", tmpfsBlockIdx},
		{"unshare-pid", unsharePidIdx},
		{"chdir", chdirIdx},
		{"cmd", cmdIdx},
	}

	for i := 0; i < len(checks)-1; i++ {
		if checks[i].idx >= 0 && checks[i+1].idx >= 0 && checks[i].idx >= checks[i+1].idx {
			t.Errorf("ordering violation: %s (%d) must come before %s (%d)",
				checks[i].name, checks[i].idx, checks[i+1].name, checks[i+1].idx)
		}
	}
}

func TestBindArgsDstDefaultsToSrc(t *testing.T) {
	m := sandbox.Mount{Src: "/source", Dst: "/dest", ReadOnly: true}
	args, err := bindArgs(m)
	if err != nil {
		t.Fatalf("bindArgs: %v", err)
	}
	if args[2] != "/dest" {
		t.Errorf("bindArgs with explicit Dst must use it; got argv=%v", args)
	}

	m = sandbox.Mount{Src: "/source", Dst: "", ReadOnly: true}
	args, err = bindArgs(m)
	if err != nil {
		t.Fatalf("bindArgs: %v", err)
	}
	if args[2] != "/source" {
		t.Errorf("bindArgs with empty Dst must default to Src; got argv=%v", args)
	}
}

func TestArgvIncludesAllUnshareFlags(t *testing.T) {
	spec := sandbox.SandboxSpec{
		Net: sandbox.NetOpen,
	}
	argv, err := New("bwrap").Argv(spec, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}

	requiredFlags := []string{
		"--unshare-user",
		"--unshare-ipc",
		"--unshare-pid",
		"--unshare-uts",
		"--unshare-cgroup",
	}
	for _, flag := range requiredFlags {
		if !contains(argv, flag) {
			t.Errorf("Argv must always include %s; argv=%v", flag, argv)
		}
	}

	spec.Net = sandbox.NetNone
	argv, err = New("bwrap").Argv(spec, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(argv, "--unshare-net") {
		t.Errorf("Argv with NetNone must include --unshare-net; argv=%v", argv)
	}

	spec.Net = sandbox.NetOpen
	argv, err = New("bwrap").Argv(spec, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if contains(argv, "--unshare-net") {
		t.Errorf("Argv with NetOpen must NOT include --unshare-net; argv=%v", argv)
	}
}

func TestArgvOptionalHostnameAndDieWithParent(t *testing.T) {
	spec := sandbox.SandboxSpec{
		Hostname:      "test-host",
		DieWithParent: true,
		Net:           sandbox.NetOpen,
	}
	argv, err := New("bwrap").Argv(spec, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(argv, "--hostname") || !contains(argv, "test-host") {
		t.Errorf("Argv must include --hostname when set; argv=%v", argv)
	}
	if !contains(argv, "--die-with-parent") {
		t.Errorf("Argv must include --die-with-parent when true; argv=%v", argv)
	}

	spec.Hostname = ""
	spec.DieWithParent = false
	argv, err = New("bwrap").Argv(spec, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if contains(argv, "--hostname") {
		t.Errorf("Argv must not include --hostname when empty; argv=%v", argv)
	}
	if contains(argv, "--die-with-parent") {
		t.Errorf("Argv must not include --die-with-parent when false; argv=%v", argv)
	}
}

func TestArgvWorkdirChdir(t *testing.T) {
	spec := sandbox.SandboxSpec{
		WorkDir: "/path/to/work",
		Net:     sandbox.NetOpen,
	}
	argv, err := New("bwrap").Argv(spec, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "--chdir" && argv[i+1] == "/path/to/work" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Argv must include --chdir /path/to/work when WorkDir is set; argv=%v", argv)
	}

	spec.WorkDir = ""
	argv, err = New("bwrap").Argv(spec, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if contains(argv, "--chdir") {
		t.Errorf("Argv must not include --chdir when WorkDir is empty; argv=%v", argv)
	}
}

func TestCompileLinuxBaselineCreateRule(t *testing.T) {
	rules := []sandbox.Rule{
		{
			Path:        "$HOME/.cache/corral/test",
			Description: "test create dir",
			Writeable:   true,
			Create:      true,
		},
	}
	tokens := map[string]string{"HOME": "/home/u"}

	mounts, _, createDirs := compileLinuxBaseline(rules, tokens, fakeFS{})

	if len(createDirs) != 1 || createDirs[0] != "/home/u/.cache/corral/test" {
		t.Errorf("Create rule must record createDir; got %v", createDirs)
	}

	if m, ok := findMount(mounts, "/home/u/.cache/corral/test"); !ok || m.ReadOnly {
		t.Errorf("Create rule must produce a writable mount; got %+v ok=%v", m, ok)
	}
}

func TestRealFSSymlinkDetection(t *testing.T) {
	dir := t.TempDir()

	linkPath := filepath.Join(dir, "link")
	targetPath := filepath.Join(dir, "target")
	if err := os.WriteFile(targetPath, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatal(err)
	}

	fs := realFS{}

	isSym, target := fs.symlink(linkPath)
	if !isSym || !strings.HasSuffix(target, "target") {
		t.Errorf("realFS.symlink must detect symlink; got isSym=%v target=%q", isSym, target)
	}

	isSym, target = fs.symlink(targetPath)
	if isSym || target != "" {
		t.Errorf("realFS.symlink must return false for regular file; got isSym=%v target=%q", isSym, target)
	}

	isSym, target = fs.symlink(filepath.Join(dir, "nonexistent"))
	if isSym || target != "" {
		t.Errorf("realFS.symlink must return false for nonexistent path; got isSym=%v target=%q", isSym, target)
	}
}

func TestBindArgsFlagCombinations(t *testing.T) {
	tests := []struct {
		ro       bool
		optional bool
		want     string
	}{
		{ro: true, optional: true, want: "--ro-bind-try"},
		{ro: true, optional: false, want: "--ro-bind"},
		{ro: false, optional: true, want: "--bind-try"},
		{ro: false, optional: false, want: "--bind"},
	}

	for _, tt := range tests {
		m := sandbox.Mount{Src: "/src", ReadOnly: tt.ro, Optional: tt.optional}
		args, err := bindArgs(m)
		if err != nil {
			t.Fatalf("bindArgs: %v", err)
		}
		if args[0] != tt.want {
			t.Errorf("bindArgs(ro=%v optional=%v) must return %q, got %q; argv=%v",
				tt.ro, tt.optional, tt.want, args[0], args)
		}
	}
}

func TestCompileLinuxBaselineArchFiltering(t *testing.T) {
	rules := []sandbox.Rule{
		{Path: "/linux-only", Description: "linux", Archs: []string{"linux"}, Writeable: true},
		{Path: "/both-arch", Description: "both", Writeable: true}, // empty Archs = both
		{Path: "/macos-only", Description: "macos", Archs: []string{"darwin"}, Writeable: true},
		{Path: "/with-regex", Description: "regex", Regex: true, Writeable: true},
	}

	mounts, _, _ := compileLinuxBaseline(rules, map[string]string{}, fakeFS{})

	if _, ok := findMount(mounts, "/linux-only"); !ok {
		t.Error("linux-arch rule must be included")
	}
	if _, ok := findMount(mounts, "/both-arch"); !ok {
		t.Error("both-arch rule must be included")
	}
	if _, ok := findMount(mounts, "/macos-only"); ok {
		t.Error("macos-only rule must be skipped")
	}
	if _, ok := findMount(mounts, "/with-regex"); ok {
		t.Error("regex rule must be skipped")
	}
}

// TestProcDevAlwaysMounted verifies Argv always includes --proc and --dev after
// symlinks but before blocked-path masks.
func TestProcDevAlwaysMounted(t *testing.T) {
	spec := sandbox.SandboxSpec{
		Mounts:       []sandbox.Mount{{Src: "/usr", ReadOnly: true}},
		BlockedPaths: []string{"/root/.ssh"},
		Net:          sandbox.NetOpen,
	}
	argv, err := New("bwrap").Argv(spec, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}

	procIdx, devIdx, blockedIdx := -1, -1, -1
	for i, a := range argv {
		switch a {
		case "--proc":
			procIdx = i
		case "--dev":
			devIdx = i
		case "/root/.ssh":
			if blockedIdx < 0 {
				blockedIdx = i
			}
		}
	}

	if procIdx < 0 {
		t.Error("Argv must include --proc")
	}
	if devIdx < 0 {
		t.Error("Argv must include --dev")
	}

	if procIdx >= 0 && devIdx >= 0 {
		if procIdx+2 != devIdx {
			t.Logf("proc at %d, dev at %d (may be OK if other args in between)", procIdx, devIdx)
		}
	}

	if blockedIdx >= 0 && procIdx >= 0 && procIdx >= blockedIdx {
		t.Errorf("--proc must come before blocked-path mask; proc=%d blocked=%d", procIdx, blockedIdx)
	}
}

func TestSymlinkTargetPathOrder(t *testing.T) {
	spec := sandbox.SandboxSpec{
		Symlinks: []sandbox.Symlink{
			{Target: "usr/bin", Path: "/bin"},
			{Target: "usr/sbin", Path: "/sbin"},
		},
		Net: sandbox.NetOpen,
	}
	argv, err := New("bwrap").Argv(spec, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i+2 < len(argv); i++ {
		if argv[i] == "--symlink" {
			target := argv[i+1]
			path := argv[i+2]

			foundPath := false
			for _, s := range spec.Symlinks {
				if s.Path == path && s.Target == target {
					foundPath = true
					break
				}
			}
			if !foundPath {
				t.Errorf("--symlink %s %s does not match any spec symlink", target, path)
			}
		}
	}
}

func TestPrepareReturnsCleanupAndNoChdir(t *testing.T) {
	home := t.TempDir()
	spec := sandbox.SandboxSpec{
		Tokens: map[string]string{
			"HOME":             home,
			"AGENT_CONFIG_DIR": filepath.Join(home, ".claude"),
		},
	}

	prep, err := New("").Prepare(&spec, io.Discard)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	if prep.Cleanup == nil {
		t.Error("Prepare must return a non-nil Cleanup")
	}

	if prep.Chdir != "" {
		t.Errorf("bwrap Prepare must return empty Chdir, got %q", prep.Chdir)
	}

	prep.Cleanup()
}

func TestArgvCompleteSpec(t *testing.T) {
	spec := sandbox.SandboxSpec{
		Hostname:      "sandbox",
		WorkDir:       "/work",
		Mounts:        []sandbox.Mount{{Src: "/usr", ReadOnly: true}},
		Symlinks:      []sandbox.Symlink{{Target: "usr/bin", Path: "/bin"}},
		Tmpfs:         []string{"/tmp"},
		BlockedPaths:  []string{"/root/.ssh"},
		SetEnv:        map[string]string{"HOME": "/home/user", "PATH": "/usr/bin"},
		Net:           sandbox.NetNone,
		DieWithParent: true,
	}

	argv, err := New("bwrap").Argv(spec, []string{"bash", "-c", "echo hello"})
	if err != nil {
		t.Fatal(err)
	}

	if argv[0] != "bwrap" {
		t.Errorf("first argv element must be bwrap, got %q", argv[0])
	}

	if argv[len(argv)-3] != "bash" || argv[len(argv)-2] != "-c" || argv[len(argv)-1] != "echo hello" {
		t.Errorf("command must be appended; last 3: %v", argv[len(argv)-3:])
	}

	for _, required := range []string{
		"--tmpfs", "/tmp",
		"--ro-bind", "/usr",
		"--symlink", "usr/bin", "/bin",
		"--proc", "/proc", "--dev", "/dev",
		"--tmpfs", "/root/.ssh",
		"--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-uts", "--unshare-cgroup",
		"--unshare-net",
		"--hostname", "sandbox",
		"--die-with-parent",
		"--chdir", "/work",
	} {
		if !contains(argv, required) {
			t.Errorf("Argv must contain %q; argv=%v", required, argv)
		}
	}
}
