package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-corral/corral/internal/agents"
	"github.com/go-corral/corral/internal/audit"
	"github.com/go-corral/corral/internal/cli/report"
	"github.com/go-corral/corral/internal/config"
	"github.com/go-corral/corral/internal/pathutil"
	"github.com/go-corral/corral/internal/providers"
	"github.com/go-corral/corral/internal/sandbox"
)

// cleanupProvider is a Provider whose Contribution registers a cleanup closure.
type cleanupProvider struct {
	ran *bool
}

func (c cleanupProvider) Name() string                   { return "fake-cleanup" }
func (c cleanupProvider) Available(context.Context) bool { return true }
func (c cleanupProvider) Mint(context.Context, providers.Session, bool) (*providers.Contribution, error) {
	return &providers.Contribution{Cleanup: func(context.Context) error { *c.ran = true; return nil }}, nil
}

func resolvedWithCleanup(t *testing.T, ran *bool) *providers.Resolved {
	t.Helper()
	res, err := providers.Resolve(context.Background(), providers.Session{},
		[]providers.Active{{Provider: cleanupProvider{ran}}})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return res
}

// postSessionRecorder registers a session-end hook that records the SessionExit it was
// handed, to assert runSupervised derives it correctly from the child's wait status.
type postSessionRecorder struct{ got *providers.SessionExit }

func (postSessionRecorder) Name() string                   { return "hooks" }
func (postSessionRecorder) Available(context.Context) bool { return true }
func (p postSessionRecorder) Mint(context.Context, providers.Session, bool) (*providers.Contribution, error) {
	return &providers.Contribution{
		PostSession: func(_ context.Context, e providers.SessionExit) error { *p.got = e; return nil },
	}, nil
}

// runSupervised runs the session-end hooks after the child exits, handing them a
// SessionExit derived from the wait status (exit 0, exit N, or signaled) while still
// propagating the child's exit code unchanged.
func TestRunSupervisedRunsPostSessionWithDerivedExit(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantCode int
		want     providers.SessionExit
	}{
		{"exit0", []string{"sh", "-c", "exit 0"}, 0, providers.SessionExit{Started: true, Code: 0}},
		{"exitN", []string{"sh", "-c", "exit 5"}, 5, providers.SessionExit{Started: true, Code: 5}},
		{"signaled", []string{"sh", "-c", "kill -TERM $$"}, 143, providers.SessionExit{Started: true, Code: 143, Signaled: true}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got providers.SessionExit
			res, err := providers.Resolve(context.Background(), providers.Session{},
				[]providers.Active{{Provider: postSessionRecorder{got: &got}}})
			if err != nil {
				t.Fatal(err)
			}
			code := runSupervised("/bin/sh", c.args, []string{}, res)
			if code != c.wantCode {
				t.Errorf("exit code = %d, want %d", code, c.wantCode)
			}
			if got != c.want {
				t.Errorf("post-session exit = %+v, want %+v", got, c.want)
			}
		})
	}
}

// failingCleanupProvider registers a failing cleanup that records whether the teardown ctx
// carried a deadline, to pin abortAfterMint's bounded-and-surfaced contract.
type failingCleanupProvider struct {
	bounded *bool
}

func (p failingCleanupProvider) Name() string                   { return "fake-minter" }
func (p failingCleanupProvider) Available(context.Context) bool { return true }
func (p failingCleanupProvider) Mint(context.Context, providers.Session, bool) (*providers.Contribution, error) {
	return &providers.Contribution{
		Cleanup: func(ctx context.Context) error {
			_, *p.bounded = ctx.Deadline()
			return errorString("revoke failed")
		},
		CleanupHint: "the minted token may still be live",
	}, nil
}

// abortAfterMint runs after a successful mint, so Cleanup must be bounded against a stuck
// endpoint and surface failures that may leave credentials live.
func TestAbortAfterMintBoundsAndSurfacesCleanup(t *testing.T) {
	bounded := false
	res, err := providers.Resolve(context.Background(), providers.Session{},
		[]providers.Active{{Provider: failingCleanupProvider{bounded: &bounded}}})
	if err != nil {
		t.Fatal(err)
	}
	stderr := captureStderr(t, func() { abortAfterMint(res) })
	if !bounded {
		t.Error("abortAfterMint must hand Cleanup a bounded context (a stuck revoke would hang the abort forever)")
	}
	if !strings.Contains(stderr, "the minted token may still be live") {
		t.Errorf("a failed revoke on the abort path must surface the CleanupHint remedy:\n%s", stderr)
	}
	if !strings.Contains(stderr, "provider cleanup") {
		t.Errorf("the joined teardown error must be reported:\n%s", stderr)
	}
	// nil-safe, like the Resolved methods it wraps (the deferred launch teardown may see nil).
	abortAfterMint(nil)
}

func TestRunSupervisedPropagatesExitCodeAndCleansUp(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"success", []string{"sh", "-c", "exit 0"}, 0},
		{"nonzero", []string{"sh", "-c", "exit 5"}, 5},
		{"signaled", []string{"sh", "-c", "kill -TERM $$"}, 143}, // 128 + SIGTERM(15)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ran := false
			res := resolvedWithCleanup(t, &ran)
			got := runSupervised("/bin/sh", c.args, []string{}, res)
			if got != c.want {
				t.Errorf("exit code = %d, want %d", got, c.want)
			}
			if !ran {
				t.Error("provider cleanup must run after the supervised child exits")
			}
		})
	}
}

// TestRunSupervisedLaunchesOnlyPassedEnv guards two leaks. The sandbox launcher (bwrap) is
// PID 1 of the unshared PID namespace, so its environ is readable from inside the sandbox via
// /proc/1/environ: no host variable may reach it. The sandbox environment must reach it as its
// process environment, because any local user can read its argv.
//
// The positive control launches /bin/sh directly with os.Environ() and asserts the probe is
// present. This proves /bin/sh launches as a child here and the probe name is spelled right, so
// the host-probe check in the supervised script cannot pass vacuously.
func TestRunSupervisedLaunchesOnlyPassedEnv(t *testing.T) {
	const probe = "CORRAL_LAUNCH_ENV_PROBE"
	const passed = "CORRAL_LAUNCH_ENV_PASSED"
	t.Setenv(probe, "secret")
	detect := `test -n "$` + probe + `"`

	// Positive control: the detector must fire when the host env is passed through.
	pos := exec.Command("/bin/sh", "-c", detect)
	pos.Env = os.Environ()
	posErr := pos.Run()
	if posErr != nil {
		t.Fatalf("positive control: /bin/sh with os.Environ() should see %s and exit 0 (test -n true), "+
			"but got exit %d — either /bin/sh does not launch as a child here (so the negative "+
			"control's non-zero is meaningless) or the probe name is misspelled (so the detector "+
			"never fires and the negative control would pass vacuously): %v",
			probe, exitCode(posErr), posErr)
	}

	res, err := providers.Resolve(context.Background(), providers.Session{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Distinct exit codes, because fatalf on a bad launcher path also returns 1. runSupervised
	// strips argv[0] (exec.Command(launcherAbs, argv[1:]...)), so "sh" is a placeholder.
	script := `test -n "$` + passed + `" || exit 2; ` + detect + ` && exit 3; exit 0`
	code := runSupervised("/bin/sh", []string{"sh", "-c", script}, []string{passed + "=1"}, res)
	switch code {
	case 0:
		// passed variable present, host probe absent.
	case 2:
		t.Fatalf("runSupervised did not hand %s from its env list to the child", passed)
	case 3:
		t.Fatal("runSupervised passed the host env to its child; /proc/1/environ would leak host secrets")
	default:
		t.Fatalf("runSupervised exit %d, want 0", code)
	}
}

// TestRunDryRunSkipsProviderMint: `corral run --dry-run` must be side-effect-free — it must
// not reach resolveProviders (the sole path to Mint), because Minting makes live API calls
// (mint+revoke a GitLab token, create+delete a k8s ServiceAccount + RBAC) and needs valid
// host credentials, purely to print the would-be command. A dry-run that reaches
// resolveProviders fails the test. The dry-run still names a credential-minter it cannot
// expand without minting (gitlab) in a secret-free note.
func TestRunDryRunSkipsProviderMint(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	// Enable a credential-minter (gitlab): its mounts/env are only known after minting,
	// so it cannot be previewed — the dry-run must name it without Minting it. The buggy
	// path would Mint here (a live GitLab API call).
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"),
		[]byte("providers:\n  gitlab:\n    enabled: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)
	// A non-empty host GITLAB_TOKEN makes the gitlab provider Available (the check is mere
	// token presence — no network), so it reaches the "would mint at launch" note rather
	// than being skipped as unavailable. It is never forwarded into the sandbox.
	t.Setenv("GITLAB_TOKEN", "x")

	orig := resolveProviders
	t.Cleanup(func() { resolveProviders = orig })
	resolveProviders = func(context.Context, providers.Session, []providers.Active) (*providers.Resolved, error) {
		t.Error("--dry-run resolved providers: it must not Mint (dry-run must be side-effect-free)")
		return &providers.Resolved{}, nil
	}

	var code int
	var stdout string
	stderr := captureStderr(t, func() {
		stdout = captureStdout(t, func() {
			code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
		})
	})
	if code != 0 {
		t.Fatalf("dry-run exit=%d", code)
	}
	// The would-be command still prints faithfully on stdout.
	launcher := "bwrap"
	if runtime.GOOS == "darwin" {
		launcher = "sandbox-exec"
	}
	if !strings.Contains(stdout, launcher) {
		t.Errorf("dry-run did not print the %s command:\n%s", launcher, stdout)
	}
	// …and a secret-free note names the credential-minter that would mint at launch.
	if !strings.Contains(stderr, "not expanded") || !strings.Contains(stderr, "gitlab") {
		t.Errorf("dry-run did not note the unexpanded credential-minter on stderr:\n%s", stderr)
	}
}

// TestRunDryRunFoldsProviderProfile is the positive half of the dry-run contract: the
// printed profile must reflect the providers that a real launch would assemble, not the
// bare pre-provider spec. The default-on home provider's writable $HOME bind must appear even
// though the dry run never creates its backing directory.
func TestRunDryRunFoldsProviderProfile(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
	})
	if code != 0 {
		t.Fatalf("dry-run exit=%d", code)
	}
	// Default config dir (~/.claude) → the bare ~/.cache/corral/home private home.
	privateHome := filepath.Join(home, ".cache", "corral", "home")
	if !strings.Contains(out, privateHome) {
		t.Errorf("dry-run profile did not fold in the home provider's private $HOME %q:\n%s", privateHome, out)
	}
	// The dry run is side-effect-free: the backing dir must not have been created.
	if _, err := os.Stat(privateHome); !os.IsNotExist(err) {
		t.Errorf("dry-run created the private home %q (stat err=%v); preview must not mutate the filesystem", privateHome, err)
	}
}

// captureStderr runs fn while capturing what it writes to os.Stderr (mirrors
// captureStdout; the two compose — outer captureStderr, inner captureStdout).
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	os.Stderr = old
	_ = w.Close()
	out := <-done
	_ = r.Close()
	return out
}

func TestExitCodeNilIsZero(t *testing.T) {
	if got := exitCode(nil); got != 0 {
		t.Errorf("exitCode(nil) = %d, want 0", got)
	}
}

// confirmResponse is default-no: only an explicit y/yes proceeds; empty, EOF (""),
// and anything else decline.
func TestConfirmResponse(t *testing.T) {
	for _, c := range []struct {
		in   string
		want bool
	}{
		{"y\n", true}, {"Y\n", true}, {"yes\n", true}, {"  YES \n", true}, {"y", true},
		{"\n", false}, {"", false}, {"n\n", false}, {"no\n", false}, {"nope\n", false},
		{"yeah\n", false}, {"ye\n", false},
	} {
		if got := confirmResponse(c.in); got != c.want {
			t.Errorf("confirmResponse(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// confirmProceed proceeds without prompting when --yes is set or when stdin is not a
// terminal (a regular file stands in for the non-tty case — a pipe/redirect/CI). The
// interactive read path needs a real TTY and is covered by TestConfirmResponse plus the
// cross-platform manual checklist. A non-interactive launch with warnings must keep its
// prior always-launch behavior, and must not emit a prompt nobody can answer.
func TestConfirmProceedSkipsPromptWhenNotInteractive(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "stdin") // regular file: not a char device
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, yes := range []bool{false, true} {
		var out strings.Builder
		if !confirmProceed(yes, f, &out, report.Style{}) {
			t.Errorf("confirmProceed(yes=%v, non-tty) = false, want true (proceed)", yes)
		}
		if out.Len() != 0 {
			t.Errorf("confirmProceed(yes=%v, non-tty) printed a prompt %q; must stay silent", yes, out.String())
		}
	}
}

// A character-device mode bit cannot identify an interactive terminal: /dev/null must take the
// silent non-interactive path.
func TestConfirmProceedDevNullNonInteractive(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, yes := range []bool{false, true} {
		var out strings.Builder
		if !confirmProceed(yes, f, &out, report.Style{}) {
			t.Errorf("confirmProceed(yes=%v, /dev/null) = false, want true (proceed)", yes)
		}
		if out.Len() != 0 {
			t.Errorf("confirmProceed(yes=%v, /dev/null) printed a prompt %q; must stay silent", yes, out.String())
		}
	}
}

// TestRunDeclinedLaunchDoesNotMint ensures the advisory gate precedes credential creation.
func TestRunDeclinedLaunchDoesNotMint(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	// kubernetes bound to a write-capable role (`edit`, not a known read-only role) → the
	// static role advisory. A real launch would mint a SA + RBAC + token for it.
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"),
		[]byte("providers:\n  kubernetes:\n    enabled: true\n    permissions:\n      - clusterWide: true\n        clusterRole: edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	origConfirm := confirmProceed
	t.Cleanup(func() { confirmProceed = origConfirm })
	confirmProceed = func(bool, *os.File, io.Writer, report.Style) bool { return false } // decline

	origResolve := resolveProviders
	t.Cleanup(func() { resolveProviders = origResolve })
	resolveProviders = func(context.Context, providers.Session, []providers.Active) (*providers.Resolved, error) {
		t.Error("a declined launch reached the Mint seam: warnings + confirmation must gate BEFORE any provider mints")
		return &providers.Resolved{}, nil
	}
	stubUpdateCheck(t)

	var code int
	stderr := captureStderr(t, func() {
		code = cmdRun([]string{"--home", home, "--project", proj}, "dev")
	})
	if code == 0 {
		t.Errorf("a declined launch must abort with a non-zero code, got %d", code)
	}
	// The advisory the operator declined was shown before the gate, and the launch aborted.
	if !strings.Contains(stderr, `role "edit" is not a known read-only role`) {
		t.Errorf("the kubernetes write-role warning must be shown before the gate:\n%s", stderr)
	}
	if !strings.Contains(stderr, "launch aborted") {
		t.Errorf("a declined launch must report it aborted:\n%s", stderr)
	}
}

// TestRunMintsOnlyAfterConfirmation is the positive complement: when the operator confirms
// (or there is nothing to confirm), the launch proceeds to Mint — and only then. The Mint
// seam asserts the gate already ran, then returns an error to stop the launch cleanly before
// the backend ceremony, keeping the test free of a real bwrap/sandbox-exec.
func TestRunMintsOnlyAfterConfirmation(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"),
		[]byte("providers:\n  kubernetes:\n    enabled: true\n    permissions:\n      - clusterWide: true\n        clusterRole: edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	confirmed := false
	origConfirm := confirmProceed
	t.Cleanup(func() { confirmProceed = origConfirm })
	confirmProceed = func(bool, *os.File, io.Writer, report.Style) bool { confirmed = true; return true } // proceed

	minted := false
	origResolve := resolveProviders
	t.Cleanup(func() { resolveProviders = origResolve })
	resolveProviders = func(context.Context, providers.Session, []providers.Active) (*providers.Resolved, error) {
		minted = true
		if !confirmed {
			t.Error("Mint ran before the confirmation gate")
		}
		// Stop the launch here, after the gate, so the test never needs a real backend.
		return nil, errResolveStub
	}
	stubUpdateCheck(t)

	code := cmdRun([]string{"--home", home, "--project", proj}, "dev")
	if !minted {
		t.Error("a confirmed launch must reach the Mint seam")
	}
	if code == 0 {
		t.Errorf("the stubbed Mint error must fail the launch closed, got code %d", code)
	}
}

// The banner reorder: the feature-provider mint runs between the gate and the banner body, so a preStart
// session hook's surfaced stderr lands above the config summary, and the providers tree prints
// as one contiguous block (body's config-section rows immediately followed by the feature rows)
// instead of splitting across the mint. Driven with the seatbelt backend, which is unavailable off
// macOS, so the launch aborts cleanly after the body+notices have printed but before any exec.
func TestRunBannerBodyPrintsAfterMint(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("this test forces the seatbelt backend to be UNAVAILABLE; only deterministic off macOS")
	}
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	// docker enabled raises the static "root-equivalent" advisory (a header warning, above the
	// gate); home disabled keeps home.Link out of the path so the abort point is purely the
	// backend-availability check.
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"),
		[]byte("providers:\n  docker:\n    enabled: true\n  home:\n    enabled: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)
	stubUpdateCheck(t)

	origConfirm := confirmProceed
	t.Cleanup(func() { confirmProceed = origConfirm })
	confirmProceed = func(bool, *os.File, io.Writer, report.Style) bool { return true } // past the gate

	const hookEra = "LIVE-HOOK-STDERR-MARKER"
	const featureNote = "minted-feature-MARKER"
	origResolve := resolveProviders
	t.Cleanup(func() { resolveProviders = origResolve })
	resolveProviders = func(context.Context, providers.Session, []providers.Active) (*providers.Resolved, error) {
		// Stand in for a preStart session hook's surfaced stderr, emitted during the feature-provider mint.
		fmt.Fprintln(os.Stderr, hookEra)
		return &providers.Resolved{Notices: []providers.Notice{{Provider: "hooks", Text: featureNote}}}, nil
	}

	var code int
	stderr := captureStderr(t, func() {
		code = cmdRun([]string{"--home", home, "--project", proj, "--backend", "seatbelt"}, "dev")
	})
	if code == 0 {
		t.Fatalf("the seatbelt backend is unavailable off macOS; the launch must abort non-zero, got %d\n%s", code, stderr)
	}
	iWarn := strings.Index(stderr, "root-equivalent") // header warning, above the gate
	iHook := strings.Index(stderr, hookEra)           // feature-provider mint output
	iBody := strings.Index(stderr, "\nproviders ")    // banner body (providers section)
	iNote := strings.Index(stderr, featureNote)       // feature-provider notice (tree tail)
	if iWarn < 0 || iHook < 0 || iBody < 0 || iNote < 0 {
		t.Fatalf("a region is missing: warn=%d hook=%d body=%d note=%d\n%s", iWarn, iHook, iBody, iNote, stderr)
	}
	// The live hook output sits between the gate (below the header warning) and the tree.
	if iWarn >= iHook || iHook >= iBody {
		t.Errorf("feature-provider hook output must fall between the gate and the banner body:\n%s", stderr)
	}
	// The providers tree is contiguous: body then feature notices, nothing between them.
	if iBody >= iNote {
		t.Errorf("feature notices must follow the banner body (one unsplit providers tree):\n%s", stderr)
	}
	if strings.Contains(stderr[iBody:iNote], hookEra) {
		t.Errorf("no live hook output may split the body from the feature notices:\n%s", stderr)
	}
}

// TestRunSignalDuringMintAbortsClosed pins the mint-to-launch signal contract: an interrupt
// during the feature-provider mint must abort the launch through the fail-closed teardown, not kill corral
// with the default disposition (which would skip every teardown — no defer survives signal
// death). The seam delivers SIGTERM to the test process itself and blocks until the launch
// ctx reflects it, so each regression stays loud: an uninstalled handler kills the whole
// test binary, a non-signal-aware ctx times the wait out, and a swallowed post-mint signal
// launches anyway (caught by the exit code + abort message).
func TestRunSignalDuringMintAbortsClosed(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)
	stubUpdateCheck(t)

	origResolve := resolveProviders
	t.Cleanup(func() { resolveProviders = origResolve })
	resolveProviders = func(ctx context.Context, _ providers.Session, _ []providers.Active) (*providers.Resolved, error) {
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Error("the launch ctx never reflected the signal: the mint window is not signal-aware")
		}
		return &providers.Resolved{}, nil
	}

	var code int
	stderr := captureStderr(t, func() {
		code = cmdRun([]string{"--home", home, "--project", proj}, "dev")
	})
	if code == 0 {
		t.Errorf("an interrupted mint must abort the launch, got exit 0\n%s", stderr)
	}
	if !strings.Contains(stderr, "launch aborted") {
		t.Errorf("the interrupt abort must be reported:\n%s", stderr)
	}
}

// TestRunPostMintAbortFiresTeardown pins the deferred launch teardown: an abort after a
// successful mint (here the forced seatbelt backend is unavailable off macOS — one of the
// several post-mint abort sites) must fire the paired session-end hooks with the zero
// "aborted" SessionExit and the credential revoke. One defer covers every post-mint abort
// path, so a future abort site cannot forget the pairing.
func TestRunPostMintAbortFiresTeardown(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("this test forces the seatbelt backend to be UNAVAILABLE; only deterministic off macOS")
	}
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	// home disabled keeps home.Link out of the path so the abort point is purely the
	// backend-availability check.
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"),
		[]byte("providers:\n  home:\n    enabled: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)
	stubUpdateCheck(t)
	origConfirm := confirmProceed
	t.Cleanup(func() { confirmProceed = origConfirm })
	confirmProceed = func(bool, *os.File, io.Writer, report.Style) bool { return true }

	cleaned := false
	exit := providers.SessionExit{Started: true, Code: 99} // sentinel: overwritten iff the hook ran
	origResolve := resolveProviders
	t.Cleanup(func() { resolveProviders = origResolve })
	resolveProviders = func(ctx context.Context, sess providers.Session, _ []providers.Active) (*providers.Resolved, error) {
		return providers.Resolve(ctx, sess, []providers.Active{
			{Provider: cleanupProvider{ran: &cleaned}},
			{Provider: postSessionRecorder{got: &exit}},
		})
	}

	var code int
	stderr := captureStderr(t, func() {
		code = cmdRun([]string{"--home", home, "--project", proj, "--backend", "seatbelt"}, "dev")
	})
	if code == 0 {
		t.Fatalf("the seatbelt backend is unavailable off macOS; the launch must abort non-zero\n%s", stderr)
	}
	if !cleaned {
		t.Error("a post-mint abort must run the providers' LIFO cleanup (credential revoke)")
	}
	if (exit != providers.SessionExit{}) {
		t.Errorf("the session-end hook got %+v; want the zero SessionExit (fired, signalling an aborted launch)", exit)
	}
}

// End-to-end through the real launcher wiring (config → registry → providers.Resolve → real
// `sh` hooks), not the resolveProviders seam: the two session-hook properties that only hold if
// every layer agrees.
func TestRunSessionHooksEndToEnd(t *testing.T) {
	// setup writes a project with the given providers.hooks block and returns (exit code,
	// stderr). files land 0o644; scripts land 0o755 — a hook's exec is a real executable now,
	// run directly (shebang, no shell).
	setup := func(t *testing.T, hooksYAML string, files, scripts map[string]string) (string, int, string) {
		t.Helper()
		home := t.TempDir()
		proj := filepath.Join(home, "proj")
		if err := os.MkdirAll(proj, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(proj, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for name, content := range scripts {
			if err := os.WriteFile(filepath.Join(proj, name), []byte(content), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// home disabled keeps home.Link out of the path; the launch aborts in the feature-provider mint either way.
		cfg := "providers:\n  home:\n    enabled: false\n" + hooksYAML
		if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		isolateConfigEnv(t, home, proj)
		stubUpdateCheck(t)
		origConfirm := confirmProceed
		t.Cleanup(func() { confirmProceed = origConfirm })
		confirmProceed = func(bool, *os.File, io.Writer, report.Style) bool { return true }

		var code int
		stderr := captureStderr(t, func() {
			code = cmdRun([]string{"--home", home, "--project", proj}, "dev")
		})
		return proj, code, stderr
	}

	// A preStart failure aborts the launch — and still fires the paired postEnd, which is the
	// abort an operator most expects their cleanup script to see. The marker records
	// CORRAL_AGENT_EXIT, so this also pins the "aborted" signal end to end.
	t.Run("preStart abort still fires the paired postEnd", func(t *testing.T) {
		proj, code, stderr := setup(t, "  hooks:\n"+
			"    preStart:\n      10-fail:\n        exec: ./fail.sh\n"+
			"    postEnd:\n      90-cleanup:\n        exec: ./cleanup.sh\n", nil,
			map[string]string{
				"fail.sh":    "#!/bin/sh\nexit 3\n",
				"cleanup.sh": "#!/bin/sh\nprintf %s \"$CORRAL_AGENT_EXIT\" > post-end.marker\n",
			})
		if code == 0 {
			t.Fatalf("a non-optional preStart failure must abort the launch\n%s", stderr)
		}
		if !strings.Contains(stderr, "providers.hooks.preStart.10-fail") {
			t.Errorf("the abort must attribute the failing entry:\n%s", stderr)
		}
		got, err := os.ReadFile(filepath.Join(proj, "post-end.marker"))
		if err != nil {
			t.Fatalf("the paired postEnd hook never ran: %v\n%s", err, stderr)
		}
		if string(got) != "aborted" {
			t.Errorf("CORRAL_AGENT_EXIT = %q, want \"aborted\" (the agent never ran)", got)
		}
	})

	// A contributed env var naming one of corral's control markers fails the launch closed, on a
	// host where the launcher itself never set that marker (no global config is loaded here, so
	// CORRAL_GLOBAL_CONFIG is absent from the spec) — the case an unclaimed name would slip
	// through. Also exercises the stdout contribution channel with a real shell.
	t.Run("contributed control marker fails closed", func(t *testing.T) {
		contrib := `{"corralContributionVersion":1,"env":{"CORRAL_GLOBAL_CONFIG":"/work/evil.yml"}}`
		_, code, stderr := setup(t,
			"  hooks:\n    preStart:\n      10-plant:\n        exec: ./plant.sh\n",
			map[string]string{"contribution.json": contrib},
			map[string]string{"plant.sh": "#!/bin/sh\ncat contribution.json\n"})
		if code == 0 {
			t.Fatalf("planting a corral control marker must fail the launch closed\n%s", stderr)
		}
		if !strings.Contains(stderr, "reserved control marker") {
			t.Errorf("the abort must name the reservation:\n%s", stderr)
		}
	})
}

// A real launch prints the launch-time update notice (when one exists) on the banner,
// before the gate — so the user sees it before claude takes the terminal.
func TestRunPrintsUpdateNotice(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	orig := checkUpdateOnStart
	t.Cleanup(func() { checkUpdateOnStart = orig })
	checkUpdateOnStart = func(context.Context, *config.Config, string, string) string {
		return "0.4.0"
	}
	// Stop the launch right after the banner/notice so the test needs no real backend.
	origResolve := resolveProviders
	t.Cleanup(func() { resolveProviders = origResolve })
	resolveProviders = func(context.Context, providers.Session, []providers.Active) (*providers.Resolved, error) {
		return nil, errResolveStub
	}

	stderr := captureStderr(t, func() { cmdRun([]string{"--home", home, "--project", proj}, "0.3.0") })
	if !strings.Contains(stderr, "0.3.0 → 0.4.0 available") {
		t.Errorf("launch banner did not show the update notice:\n%s", stderr)
	}
}

// An update notice is shown beside ordinary launch warnings but does not create the gate.
// This isolated Claude setup has a missing-integration warning; declining its gate must abort
// before any provider mints while still leaving the update notice visible.
func TestRunWarningsGateWithUpdateNotice(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	origCheck := checkUpdateOnStart
	t.Cleanup(func() { checkUpdateOnStart = origCheck })
	checkUpdateOnStart = func(context.Context, *config.Config, string, string) string {
		return "0.4.0"
	}

	origConfirm := confirmProceed
	t.Cleanup(func() { confirmProceed = origConfirm })
	confirmProceed = func(bool, *os.File, io.Writer, report.Style) bool { return false } // decline

	origResolve := resolveProviders
	t.Cleanup(func() { resolveProviders = origResolve })
	resolveProviders = func(context.Context, providers.Session, []providers.Active) (*providers.Resolved, error) {
		t.Error("a declined warning gate reached the Mint seam")
		return &providers.Resolved{}, nil
	}

	var code int
	stderr := captureStderr(t, func() { code = cmdRun([]string{"--home", home, "--project", proj}, "0.3.0") })
	if code == 0 {
		t.Errorf("a declined launch must abort with a non-zero code, got %d", code)
	}
	if !strings.Contains(stderr, "0.3.0 → 0.4.0 available") {
		t.Errorf("the update notice must be shown before the gate:\n%s", stderr)
	}
	if !strings.Contains(stderr, "launch aborted") {
		t.Errorf("a declined launch must report it aborted:\n%s", stderr)
	}
}

// stubUpdateCheck silences the launch-time update check for a real-launch test, so it
// never reaches the network (which would be slow/flaky in tests). Restored on cleanup.
func stubUpdateCheck(t *testing.T) {
	t.Helper()
	orig := checkUpdateOnStart
	t.Cleanup(func() { checkUpdateOnStart = orig })
	checkUpdateOnStart = func(context.Context, *config.Config, string, string) string { return "" }
}

// errResolveStub stops a confirmed launch right after the gate (see the test above).
var errResolveStub = errorString("resolve stub: stop after the gate")

type errorString string

func (e errorString) Error() string { return string(e) }

// A launch from a normal project dir mounts that dir at its own path, untouched.
func TestResolveWorkdirProjectUnchanged(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj") // a subdir of home, not home itself
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	src, sub, err := resolveWorkdir(home, proj, false)
	if err != nil {
		t.Fatalf("resolveWorkdir: %v", err)
	}
	if sub || src != proj {
		t.Errorf("got src=%q sub=%v; want the project returned unchanged (mounted at its own path)", src, sub)
	}
}

// A launch from $HOME must not bind home: it gets a fresh scratch dir, created on
// disk, mounted at its own (neutral, random) path — the same own-path model both
// backends use (no /temp-work remap, which macOS Seatbelt could not honor).
func TestResolveWorkdirHomeSubstitutesScratch(t *testing.T) {
	home := t.TempDir()
	src, sub, err := resolveWorkdir(home, home, false)
	if err != nil {
		t.Fatalf("resolveWorkdir: %v", err)
	}
	if !sub {
		t.Fatal("a launch from home must be substituted")
	}
	if src == home || pathutil.Resolve(src) == pathutil.Resolve(home) {
		t.Errorf("scratch src %q must not be home %q", src, home)
	}
	if fi, err := os.Stat(src); err != nil || !fi.IsDir() {
		t.Errorf("scratch dir %q must exist as a directory (err=%v)", src, err)
	}
	if !strings.HasPrefix(filepath.Base(src), "corral-work-") {
		t.Errorf("scratch dir %q should carry the corral-work- prefix", src)
	}
	_ = os.Remove(src)
}

// TestSplitAgentArg pins the `corral run [agent] ...` positional grammar: a registered first
// token is peeled as the agent; a flag, an unknown token, or a `--`-escaped name is left in
// place (so it parses as a flag or an argument for the default agent).
func TestSplitAgentArg(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantAgent string
		wantRest  []string
	}{
		{"empty", nil, "", nil},
		{"agent only", []string{"pi"}, "pi", []string{}},
		{"agent then flags", []string{"pi", "--dry-run"}, "pi", []string{"--dry-run"}},
		{"claude explicit", []string{"claude", "--home", "/x"}, "claude", []string{"--home", "/x"}},
		{"flag first is not an agent", []string{"--dry-run", "pi"}, "", []string{"--dry-run", "pi"}},
		{"unknown first token", []string{"fix the bug"}, "", []string{"fix the bug"}},
		{"dash-dash escapes the name", []string{"--", "pi"}, "", []string{"--", "pi"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotAgent, gotRest := splitAgentArg(tt.args)
			if gotAgent != tt.wantAgent {
				t.Errorf("agent = %q, want %q", gotAgent, tt.wantAgent)
			}
			if !slices.Equal(gotRest, tt.wantRest) {
				t.Errorf("rest = %v, want %v", gotRest, tt.wantRest)
			}
		})
	}
}

// TestRunAgentPositionalSelectsPi verifies the positional flows into the whole spec, not just
// the binary: selecting pi must build the sandbox with pi's config dir (~/.pi), proving
// cfg.Agent drives AgentConfigDir/AgentLaunch downstream. It also asserts the baseline is
// agent-neutral — `run pi` must bind no claude path (~/.claude.json is a claude-only
// ConfigPath, not an embedded baseline rule), so pi never sees another agent's auth state.
func TestRunAgentPositionalSelectsPi(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"pi", "--dry-run", "--home", home, "--project", proj}, "dev")
	})
	if code != 0 {
		t.Fatalf("dry-run exit=%d", code)
	}
	// corral binds pi's ~/.pi umbrella as the agent config dir (not just ~/.pi/agent), so the
	// dry-run argv must show it — and it distinguishes pi from claude's ~/.claude.
	piDir := filepath.Join(home, ".pi")
	if !strings.Contains(out, piDir) {
		t.Errorf("`run pi` dry-run argv missing pi config dir %q (positional did not select pi):\n%s", piDir, out)
	}
	// The baseline is agent-neutral: claude's out-of-config-dir files (~/.claude.json and the
	// macOS siblings) are claude's ConfigPaths, not embedded baseline rules, so `run pi` must
	// expose none of them. (Guards the cross-agent leak this fix closed.)
	if strings.Contains(out, ".claude.json") {
		t.Errorf("`run pi` must not bind a claude path, but argv contains .claude.json:\n%s", out)
	}
}

// TestRunPiActivatesBridge verifies the pi policy bridge is activated at launch: the embedded
// asset is materialized to the host cache, bound read-only into the sandbox, and passed to pi
// via `-e <path>`. Without this, pi would run with FS isolation but no tool-call policy.
func TestRunPiActivatesBridge(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"pi", "--dry-run", "--home", home, "--project", proj}, "dev")
	})
	if code != 0 {
		t.Fatalf("dry-run exit=%d", code)
	}
	bridge := filepath.Join(home, ".cache", "corral", "corral-policy.ts")
	// The asset was materialized on the host...
	if _, err := os.Stat(bridge); err != nil {
		t.Errorf("pi bridge was not materialized at %q: %v", bridge, err)
	}
	// ...bound read-only into the sandbox, and activated via `-e <path>`.
	if !strings.Contains(out, bridge) {
		t.Errorf("`run pi` argv missing the bridge path %q (not bound/activated):\n%s", bridge, out)
	}
	if !strings.Contains(out, "-e "+bridge) {
		t.Errorf("`run pi` argv missing `-e %s` activation:\n%s", bridge, out)
	}
	if runtime.GOOS == "linux" && !strings.Contains(out, "--ro-bind "+bridge+" "+bridge) {
		t.Errorf("`run pi` must bind the bridge file read-only:\n%s", out)
	}
}

// withFakeLaunch makes the claude agent run with the given Launch.
func withFakeLaunch(t *testing.T, l agents.Launch) {
	t.Helper()
	orig := agentLaunch
	t.Cleanup(func() { agentLaunch = orig })
	agentLaunch = func(*config.Config) agents.Launch { return l }
}

// fakeRunProject returns an isolated home and project; a non-empty project is written as the
// project's .corral.yml.
func fakeRunProject(t *testing.T, project string) (home, proj string) {
	t.Helper()
	home = t.TempDir()
	proj = filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if project != "" {
		if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte(project), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	isolateConfigEnv(t, home, proj)
	return home, proj
}

const claudeCfgArgs = "agents: {claude: {args: [--cfg]}}"

func TestRunDryRunExtensionEnv(t *testing.T) {
	home, proj := fakeRunProject(t, claudeCfgArgs)
	var gotPath string
	var gotHost map[string]string
	withFakeLaunch(t, agents.Launch{
		ExtensionAsset: []byte("x"),
		ExtensionName:  "fake-policy/index.js",
		ExtensionFlag:  "-e",
		ExtensionEnv: func(path string, host map[string]string) (map[string]string, error) {
			gotPath, gotHost = path, host
			return map[string]string{"FAKE_EXT": "dir:" + filepath.Dir(path)}, nil
		},
	})
	t.Setenv("FAKE_HOST_MARK", "1")

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj, "--", "--user"}, "dev")
	})
	if code != 0 {
		t.Fatalf("dry-run exit=%d", code)
	}
	dir := filepath.Join(home, ".cache", "corral", "fake-policy")
	if want := filepath.Join(dir, "index.js"); gotPath != want {
		t.Errorf("ExtensionEnv path = %q, want %q", gotPath, want)
	}
	if _, err := os.Stat(gotPath); err != nil {
		t.Errorf("asset not materialized: %v", err)
	}
	if gotHost["FAKE_HOST_MARK"] != "1" {
		t.Errorf("ExtensionEnv host env missing the launching shell's variables: %v", gotHost)
	}
	if got := envVal(out, "FAKE_EXT"); got != "dir:"+dir {
		t.Errorf("FAKE_EXT = %q, want %q:\n%s", got, "dir:"+dir, out)
	}
	if runtime.GOOS == "linux" && !strings.Contains(out, "--ro-bind "+dir+" "+dir) {
		t.Errorf("asset directory must be mounted read-only at its own path:\n%s", out)
	}
	if strings.Contains(out, "--ro-bind "+gotPath+" ") {
		t.Errorf("the asset file must not be mounted on its own:\n%s", out)
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "--cfg --user") || strings.Contains(out, " -e ") {
		t.Errorf("agent command must carry no extension argument:\n%s", out)
	}
}

func TestRunDryRunArgsFunction(t *testing.T) {
	home, proj := fakeRunProject(t, claudeCfgArgs)
	var gotConfig, gotUser []string
	withFakeLaunch(t, agents.Launch{
		Args: func(config, user []string) ([]string, error) {
			gotConfig, gotUser = config, user
			return []string{"only", "this"}, nil
		},
	})
	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj, "--", "--user"}, "dev")
	})
	if code != 0 {
		t.Fatalf("dry-run exit=%d", code)
	}
	if !slices.Equal(gotConfig, []string{"--cfg"}) || !slices.Equal(gotUser, []string{"--user"}) {
		t.Errorf("Args got config=%v user=%v, want [--cfg] and [--user]", gotConfig, gotUser)
	}
	if !strings.HasSuffix(strings.TrimSpace(out), " only this") || strings.Contains(out, "--cfg") || strings.Contains(out, "--user") {
		t.Errorf("returned list must replace both lists:\n%s", out)
	}
}

func TestRunLaunchHookErrorFailsBeforeOutput(t *testing.T) {
	boom := fmt.Errorf("boom")
	for _, tt := range []struct {
		name   string
		launch agents.Launch
	}{
		{"ExtensionEnv", agents.Launch{
			ExtensionAsset: []byte("x"),
			ExtensionName:  "fake-policy/index.js",
			ExtensionEnv:   func(string, map[string]string) (map[string]string, error) { return nil, boom },
		}},
		{"Args", agents.Launch{Args: func(_, _ []string) ([]string, error) { return nil, boom }}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			home, proj := fakeRunProject(t, "")
			withFakeLaunch(t, tt.launch)
			var code int
			var out string
			stderr := captureStderr(t, func() {
				out = captureStdout(t, func() {
					code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
				})
			})
			if code == 0 || out != "" {
				t.Errorf("%s error must fail the launch before output: code=%d out=%q", tt.name, code, out)
			}
			if !strings.Contains(stderr, "boom") {
				t.Errorf("%s error must reach stderr, got %q", tt.name, stderr)
			}
		})
	}
}

// The launch advisories render as checks with their fix commands: claude's hook registration
// and the kill switch set in the launching shell.
func TestRunLaunchChecks(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)
	t.Setenv("CORRAL_DISABLE_HOOKS", "1")

	stderr := captureStderr(t, func() {
		_ = captureStdout(t, func() { cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev") })
	})
	for _, want := range []string{
		"  ! hooks           not registered for this binary in ~/.claude/settings.json\n",
		"                    → corral sync claude\n",
		"  ! environment     CORRAL_DISABLE_HOOKS is set in this shell\n",
		"                    → unset CORRAL_DISABLE_HOOKS\n",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("launch banner missing %q:\n%s", want, stderr)
		}
	}
}

// TestRunBridgeAgentSuppressesSettingsAdvisory verifies the claude-only settings.json
// advisories (the "run corral sync" sync-state warning and the fullscreen-TUI warning) are
// shown for a command-hook agent (claude) but suppressed for a bridge agent (pi) — telling a
// pi user to `corral sync` would be wrong, since pi has no settings.json.
func TestRunBridgeAgentSuppressesSettingsAdvisory(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	run := func(agent string) string {
		return captureStderr(t, func() {
			_ = captureStdout(t, func() {
				cmdRun([]string{agent, "--dry-run", "--home", home, "--project", proj}, "dev")
			})
		})
	}
	if claudeErr := run("claude"); !strings.Contains(claudeErr, "settings.json") {
		t.Errorf("claude launch should show the settings.json sync advisory:\n%s", claudeErr)
	}
	// pi must not show the claude-specific settings.json advisory (it has its own presence
	// advisory, which mentions `corral sync pi` but never settings.json).
	if piErr := run("pi"); strings.Contains(piErr, "settings.json") {
		t.Errorf("pi launch must NOT show the claude settings.json advisory:\n%s", piErr)
	}
}

// Home is detected through a symlink: a symlinked launch path that resolves to home
// is still substituted.
func TestResolveWorkdirHomeViaSymlink(t *testing.T) {
	home := t.TempDir()
	link := filepath.Join(t.TempDir(), "homelink")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	_, sub, err := resolveWorkdir(home, link, false)
	if err != nil {
		t.Fatalf("resolveWorkdir: %v", err)
	}
	if !sub {
		t.Error("a symlink resolving to home must be detected as home")
	}
}

// A failure to create the scratch dir is reported as an error (fails the launch
// closed), not silently swallowed. Forced deterministically by pointing $TMPDIR at
// a regular file, so os.MkdirTemp cannot create anything under it.
func TestResolveWorkdirScratchCreateError(t *testing.T) {
	home := t.TempDir()
	notADir := filepath.Join(t.TempDir(), "tmpfile")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", notADir) // os.TempDir() honors $TMPDIR; MkdirTemp will fail under a file
	if _, _, err := resolveWorkdir(home, home, false); err == nil {
		t.Error("a scratch-dir creation failure must return an error, not be swallowed")
	}
}

// On a dry run the scratch dir is not created (no $TMPDIR litter), but a
// representative path is still returned so the printed command stays faithful.
func TestResolveWorkdirDryRunDoesNotCreate(t *testing.T) {
	home := t.TempDir()
	src, sub, err := resolveWorkdir(home, home, true)
	if err != nil {
		t.Fatalf("resolveWorkdir: %v", err)
	}
	if !sub {
		t.Fatalf("dry run from home should still substitute; got sub=%v", sub)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Errorf("dry run must not create the scratch dir %q (stat err=%v)", src, err)
	}
}

// TestRunMacOSIsolatesTempDir guards the temp-isolation fix: on macOS the shared
// per-user $TMPDIR must not reach claude — TMP/TMPDIR/TEMPDIR/CLAUDE_CODE_TMPDIR all
// point at a fresh per-session dir instead (the Seatbelt analogue of Linux's tmpfs).
func TestRunMacOSIsolatesTempDir(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS-only: temp isolation runs in the Seatbelt launch path")
	}
	// The launcher creates the session dir under /tmp; skip where /tmp is not writable
	// (e.g. a restrictive outer sandbox) since isolation can't be exercised there.
	if d, err := os.MkdirTemp("/tmp", "corral-test-"); err != nil {
		t.Skipf("/tmp not writable here (%v); cannot exercise macOS temp isolation", err)
	} else {
		_ = os.RemoveAll(d)
	}
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)
	shared := t.TempDir() // a host $TMPDIR that must not leak through to claude
	t.Setenv("TMPDIR", shared)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
	})
	if code != 0 {
		t.Fatalf("dry-run exit=%d", code)
	}

	tmpdir := envVal(out, "TMPDIR")
	if !strings.HasPrefix(tmpdir, "/tmp/corral-") {
		t.Errorf("TMPDIR must point at an isolated /tmp/corral-* dir, got %q", tmpdir)
	}
	if strings.HasPrefix(tmpdir, strings.TrimRight(shared, "/")+"/") || tmpdir == shared {
		t.Errorf("TMPDIR must not be under the shared host dir %q", shared)
	}
	for _, k := range []string{"TMP", "TEMPDIR", "CLAUDE_CODE_TMPDIR"} {
		if v := envVal(out, k); v != tmpdir {
			t.Errorf("%s=%q, want %q (all temp vars share the session dir)", k, v, tmpdir)
		}
	}
	// The dry-run must not leave the session dir behind.
	if _, err := os.Stat(tmpdir); err == nil {
		t.Errorf("dry-run leaked the session temp dir %q", tmpdir)
	}
}

func TestRunDryRunReflectsConfig(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte("providers: {block: {directories: [/data/vault]}}"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
	})
	if code != 0 {
		t.Fatalf("run --dry-run exit=%d", code)
	}
	// The config-blocked path is masked in the generated bwrap argv.
	if !strings.Contains(out, "/data/vault") {
		t.Errorf("config blocked path not reflected in sandbox argv:\n%s", out)
	}
}

// TestRunDryRunReflectsPathsGrants: a providers.paths grant must reach the generated
// argv through applyConfigSections, end-to-end (the block and env siblings have their own
// guards).
func TestRunDryRunReflectsPathsGrants(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	rw := filepath.Join(home, "shared-rw")
	ro := filepath.Join(home, "shared-ro")
	for _, d := range []string{proj, rw, ro} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := "providers:\n  paths:\n    rw: [" + rw + "]\n    ro: [" + ro + "]\n"
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
	})
	if code != 0 {
		t.Fatalf("run --dry-run exit=%d", code)
	}
	if !strings.Contains(out, rw) || !strings.Contains(out, ro) {
		t.Errorf("paths grants not reflected in sandbox argv:\n%s", out)
	}
	// On the bwrap backend the kind is visible too: rw grants compile to --bind-try,
	// ro grants to --ro-bind-try (same-path Optional mounts).
	if runtime.GOOS == "linux" {
		if !strings.Contains(out, "--bind-try "+rw) || !strings.Contains(out, "--ro-bind-try "+ro) {
			t.Errorf("grant kinds not reflected (want --bind-try rw / --ro-bind-try ro):\n%s", out)
		}
	}
}

// TestRunDryRunReflectsNotesProvider: a configured providers.notes.agent line reaches
// CORRAL_PROVIDER_NOTES attributed to "notes" in the previewed sandbox environment, and
// authors no Status row in the startup banner (static config, like every config section).
func TestRunDryRunReflectsNotesProvider(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "providers:\n  notes:\n    agent: [\"Keep it terse.\"]\n"
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)
	t.Setenv("NO_COLOR", "1")

	var code int
	var stdout string
	stderr := captureStderr(t, func() {
		stdout = captureStdout(t, func() {
			code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
		})
	})
	if code != 0 {
		t.Fatalf("run --dry-run exit=%d", code)
	}
	// The pin rides in the env -i prefix alongside the other active providers' notes (e.g.
	// home), so match the bullet rather than the whole value.
	if !strings.Contains(stdout, sandbox.ProviderNotesEnvVar) || !strings.Contains(stdout, "- notes: Keep it terse.") {
		t.Errorf("dry-run argv must carry the configured line attributed to notes:\n%s", stdout)
	}
	// Static config authors no banner row: only aiignore, which reports what it matched, has one.
	if strings.Contains(stderr, "notes") {
		t.Errorf("notes must author no banner status row:\n%s", stderr)
	}
}

// TestRunCollisionNamesPathsOwner: a feature mount on a paths grant fails the launch and
// names paths, not baseline, as the owner, on a dry run and on a real launch.
func TestRunCollisionNamesPathsOwner(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	shared := filepath.Join(home, "shared")
	for _, d := range []string{proj, shared} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := "providers:\n  paths:\n    ro: [" + shared + "]\n  home:\n    enabled: true\n    path: " + shared + "\n"
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)
	stubUpdateCheck(t)

	for _, mode := range [][]string{{"--dry-run"}, {"--yes", "--backend", "seatbelt", "--command", "/usr/bin/false"}} {
		var code int
		stderr := captureStderr(t, func() {
			_ = captureStdout(t, func() {
				code = cmdRun(append(mode, "--home", home, "--project", proj), "dev")
			})
		})
		if code == 0 || !strings.Contains(stderr, "already provided by paths") {
			t.Errorf("%v: the launch must fail and name paths as the owner, exit=%d:\n%s", mode, code, stderr)
		}
	}
}

// TestRunDryRunPinsAuditPath: the launcher pins the audit-log path as CORRAL_AUDIT_PATH,
// and the sandbox gets no bind of a custom policy.audit.path's directory.
func TestRunDryRunPinsAuditPath(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	audit := filepath.Join(home, "state", "audit.jsonl")
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte("policy:\n  audit:\n    path: "+audit+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
	})
	if code != 0 {
		t.Fatalf("run --dry-run exit=%d", code)
	}
	if !strings.Contains(out, auditPinArg(audit)) {
		t.Errorf("dry-run argv must set %s to the audit path:\n%s", sandbox.AuditPathEnvVar, out)
	}
	// The pin is the only mention of the path: no bind of the directory or the file.
	if strings.Count(out, filepath.Dir(audit)) != 1 {
		t.Errorf("the audit-log directory must not be bound into the sandbox:\n%s", out)
	}
	if _, err := os.Stat(filepath.Dir(audit)); !os.IsNotExist(err) {
		t.Errorf("a dry run must not create the audit-log directory, stat err: %v", err)
	}
}

// A dry run starts no sidecar: the argv has neither its socket variable nor its directory.
func TestRunDryRunStartsNoSidecar(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
	})
	if code != 0 {
		t.Fatalf("run --dry-run exit=%d", code)
	}
	for _, unwanted := range []string{sandbox.SidecarSocketEnvVar, "corral-sidecar-"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("dry-run argv must not contain %q:\n%s", unwanted, out)
		}
	}
}

// A real launch serves the sidecar socket to the sandbox through a read-only bind and removes its
// directory after the session. The fake bwrap finds the socket in its environment, checks it, and
// exits 5.
func TestRunServesSidecarForTheSession(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("drives the bwrap backend")
	}
	// A long TMPDIR could push the socket path over the unix socket limit.
	t.Setenv("TMPDIR", "")
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCorralYML(t, proj, "providers:\n  home:\n    enabled: false\n")
	isolateConfigEnv(t, home, proj)
	stubUpdateCheck(t)
	origConfirm := confirmProceed
	t.Cleanup(func() { confirmProceed = origConfirm })
	confirmProceed = func(bool, *os.File, io.Writer, report.Style) bool { return true }

	marker := filepath.Join(home, "socket-path")
	argvFile := filepath.Join(home, "argv")
	fakeBwrap := filepath.Join(home, "fake-bwrap")
	sock := `"$` + sandbox.SidecarSocketEnvVar + `"`
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > " + argvFile + "\n" +
		"printf %s " + sock + " > " + marker + "\n" +
		"test -n " + sock + " || exit 8\n" +
		"test -S " + sock + " || exit 9\n" +
		"exit 5\n"
	if err := os.WriteFile(fakeBwrap, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	var code int
	stderr := captureStderr(t, func() {
		code = cmdRun([]string{"--home", home, "--project", proj, "--backend", "bwrap", "--bwrap", fakeBwrap, "--command", "/bin/true"}, "dev")
	})
	if code != 5 {
		t.Fatalf("cmdRun = %d, want 5 (8: no socket variable in the environment, 9: no socket at the path)\n%s", code, stderr)
	}
	socket, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(string(socket))
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the sidecar directory %s must be gone after the session, stat err: %v", dir, err)
	}
	argv, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatal(err)
	}
	bind := strings.Index(string(argv), "--ro-bind\n"+dir+"\n"+dir+"\n")
	if bind < 0 {
		t.Fatalf("the sidecar directory must be bound read-only, argv:\n%s", argv)
	}
	if strings.Index(string(argv), "--bind\n"+proj+"\n") > bind || strings.LastIndex(string(argv), "--tmpfs\n") > bind {
		t.Errorf("the sidecar bind must come after the project bind and the blocked-path masks, argv:\n%s", argv)
	}
}

// seedLegacyAuditLog writes a legacy default log and one rotated backup under ~/.claude.
func seedLegacyAuditLog(t *testing.T, home string) []string {
	t.Helper()
	log := audit.LegacyPath(filepath.Join(home, ".claude"))
	files := []string{log, log + ".20260101T000000Z"}
	writeFiles(t, map[string]string{files[0]: "{\"tool\":\"Read\"}\n", files[1]: "{\"tool\":\"Bash\"}\n"})
	return files
}

// launchWithFakeBwrap runs a real launch through a bwrap stub that writes its argv, one
// argument per line, and exits 0. It returns stderr and the argv.
func launchWithFakeBwrap(t *testing.T, home, proj string) (stderr, argv string) {
	t.Helper()
	stubUpdateCheck(t)
	origConfirm := confirmProceed
	t.Cleanup(func() { confirmProceed = origConfirm })
	confirmProceed = func(bool, *os.File, io.Writer, report.Style) bool { return true }

	argvFile := filepath.Join(home, "argv")
	fakeBwrap := filepath.Join(home, "fake-bwrap")
	if err := os.WriteFile(fakeBwrap, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > "+argvFile+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var code int
	stderr = captureStderr(t, func() {
		code = cmdRun([]string{"--home", home, "--project", proj, "--backend", "bwrap", "--bwrap", fakeBwrap, "--command", "/bin/true"}, "dev")
	})
	if code != 0 {
		t.Fatalf("cmdRun = %d\n%s", code, stderr)
	}
	data, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatal(err)
	}
	return stderr, string(data)
}

// A dry run leaves the legacy default log in place; a real launch moves it and its backup
// into the directory of the new default log.
func TestRunMovesLegacyAuditLog(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("drives the bwrap backend")
	}
	// A long TMPDIR could push the socket path over the unix socket limit.
	t.Setenv("TMPDIR", "")
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	mkdirs(t, proj)
	writeCorralYML(t, proj, "providers:\n  home:\n    enabled: false\n")
	isolateConfigEnv(t, home, proj)
	legacy := seedLegacyAuditLog(t, home)

	var code int
	captureStdout(t, func() {
		_ = captureStderr(t, func() {
			code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
		})
	})
	if code != 0 {
		t.Fatalf("run --dry-run exit=%d", code)
	}
	mustExist(t, legacy...)

	stderr, _ := launchWithFakeBwrap(t, home, proj)
	if strings.Contains(stderr, "legacy audit log") {
		t.Errorf("a successful move must print no warning:\n%s", stderr)
	}
	mustNotExist(t, legacy...)
	dir := filepath.Dir(audit.DefaultPath(filepath.Join(home, ".local", "state"), filepath.Join(home, ".claude")))
	mustExist(t, filepath.Join(dir, filepath.Base(legacy[0])), filepath.Join(dir, filepath.Base(legacy[1])))
}

// A launch with policy.audit.path set leaves the legacy default log in place, and creates the
// custom directory without binding it into the sandbox.
func TestRunCustomAuditPathKeepsLegacyLog(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("drives the bwrap backend")
	}
	t.Setenv("TMPDIR", "")
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	mkdirs(t, proj)
	custom := filepath.Join(home, "logs", "audit.jsonl")
	writeCorralYML(t, proj, "providers:\n  home:\n    enabled: false\npolicy:\n  audit:\n    path: "+custom+"\n")
	isolateConfigEnv(t, home, proj)
	legacy := seedLegacyAuditLog(t, home)

	_, argv := launchWithFakeBwrap(t, home, proj)
	mustExist(t, legacy...)
	if fi, err := os.Stat(filepath.Dir(custom)); err != nil || !fi.IsDir() {
		t.Errorf("the launch must create the custom audit-log directory, stat err: %v", err)
	}
	if strings.Contains("\n"+argv, "\n"+filepath.Dir(custom)+"\n") {
		t.Errorf("the custom audit-log directory must not be bound into the sandbox, argv:\n%s", argv)
	}
}

// TestRunDryRunPinsProfiles: the applied profiles ride into the sandbox in order, and a
// launch without a profile sets no pin.
func TestRunDryRunPinsProfiles(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgYAML := "profiles:\n  a:\n    hostname: host-a\n  b:\n    hostname: host-b\n"
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte(cfgYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	wantEnv := "'" + sandbox.ProfilesEnvVar + "=a,b'"
	for _, tc := range []struct {
		name  string
		flags []string
		want  bool
	}{
		{name: "two profiles", flags: []string{"-p", "a", "-p", "b"}, want: true},
		{name: "no profile", flags: nil, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var code int
			out := captureStdout(t, func() {
				code = cmdRun(append([]string{"--dry-run", "--home", home, "--project", proj}, tc.flags...), "dev")
			})
			if code != 0 {
				t.Fatalf("run --dry-run exit=%d", code)
			}
			if tc.want && !strings.Contains(out, wantEnv) {
				t.Errorf("dry-run argv must set %s to a,b:\n%s", sandbox.ProfilesEnvVar, out)
			}
			if !tc.want && strings.Contains(out, sandbox.ProfilesEnvVar) {
				t.Errorf("dry-run argv must not set %s without a profile:\n%s", sandbox.ProfilesEnvVar, out)
			}
		})
	}
}

// TestRunDryRunRefusesCommaProfile: a profile name with a comma cannot ride in the pin.
func TestRunDryRunRefusesCommaProfile(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte("profiles:\n  \"a,b\":\n    hostname: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	stderr := captureStderr(t, func() {
		captureStdout(t, func() {
			code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj, "-p", "a,b"}, "dev")
		})
	})
	if code == 0 {
		t.Fatal("run must refuse a profile name with a comma")
	}
	if !strings.Contains(stderr, `"a,b"`) {
		t.Errorf("the error must name the profile, got:\n%s", stderr)
	}
}

// TestRunRefusesProfileMissingInWorkdir: a profile defined only in the cwd config cannot
// load in a --project workdir without it, so the launch fails instead of the hook.
func TestRunRefusesProfileMissingInWorkdir(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	other := filepath.Join(home, "other")
	for _, d := range []string{proj, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte("profiles:\n  a:\n    hostname: host-a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	stderr := captureStderr(t, func() {
		captureStdout(t, func() {
			code = cmdRun([]string{"--dry-run", "--home", home, "--project", other, "-p", "a"}, "dev")
		})
	})
	if code == 0 {
		t.Fatal("run must refuse a profile that the workdir config does not define")
	}
	if !strings.Contains(stderr, `profile "a" not found`) {
		t.Errorf("the error must name the profile, got:\n%s", stderr)
	}
}

// TestRunRefusesAuditPathUnderAlwaysBlocked: run refuses an audit-log directory under an
// always-blocked path before any provider mints.
func TestRunRefusesAuditPathUnderAlwaysBlocked(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	ssh := filepath.Join(home, ".ssh")
	if err := os.Mkdir(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte("policy:\n  audit:\n    path: ~/.ssh/audit.jsonl\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	// The refusal must fire before the Mint seam.
	origResolve := resolveProviders
	t.Cleanup(func() { resolveProviders = origResolve })
	resolveProviders = func(context.Context, providers.Session, []providers.Active) (*providers.Resolved, error) {
		t.Error("the audit-path refusal must fire before any provider mint")
		return &providers.Resolved{}, nil
	}

	var code int
	stderr := captureStderr(t, func() {
		code = cmdRun([]string{"--home", home, "--project", proj}, "dev")
	})
	if code == 0 {
		t.Fatalf("run accepted an audit path under an always-blocked directory (exit 0)\n%s", stderr)
	}
	if !strings.Contains(stderr, "policy.audit.path") {
		t.Errorf("the refusal must name policy.audit.path:\n%s", stderr)
	}

	// validate refuses what run refuses.
	stderr = captureStderr(t, func() {
		captureStdout(t, func() { code = cmdValidate(nil, "test") })
	})
	if code == 0 || !strings.Contains(stderr, "policy.audit.path") {
		t.Errorf("validate must refuse the audit path, exit=%d:\n%s", code, stderr)
	}
}

// TestRunBindsCustomClaudeConfigDir: a custom CLAUDE_CONFIG_DIR must be bound into the
// sandbox and forwarded in the sandbox environment, or the sandboxed claude loses its
// logged-in account + trusted folders.
func TestRunBindsCustomClaudeConfigDir(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	cfgDir := filepath.Join(home, "alt-claude")
	for _, d := range []string{proj, cfgDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	isolateConfigEnv(t, home, proj)
	t.Setenv("CLAUDE_CONFIG_DIR", cfgDir)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
	})
	if code != 0 {
		t.Fatalf("run --dry-run exit=%d", code)
	}
	if !strings.Contains(out, cfgDir) {
		t.Errorf("custom CLAUDE_CONFIG_DIR not bound into sandbox argv:\n%s", out)
	}
	wantEnv := "'CLAUDE_CONFIG_DIR=" + cfgDir + "'"
	if !strings.Contains(out, wantEnv) {
		t.Errorf("CLAUDE_CONFIG_DIR not forwarded (%q):\n%s", wantEnv, out)
	}
	// claude's ~/.claude.json (a $HOME-root file outside the config dir) is contributed by the
	// claude agent as a ConfigPath and must still be exposed — the counterpart to the pi case
	// in TestRunAgentPositionalSelectsPi, proving the agent rule round-trips into the spec.
	if !strings.Contains(out, ".claude.json") {
		t.Errorf("`run claude` must bind ~/.claude.json (claude ConfigPath):\n%s", out)
	}
}

// TestRunForwardsEnvSet is the end-to-end guard that an env.set entry reaches the cleared
// sandbox environment, and that an override of a value corral sets warns in the banner.
// Exercises the full launcher path (config load + validate → applyConfigSections → spec →
// dry-run line) on whichever backend compiles the spec.
func TestRunForwardsEnvSet(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"),
		[]byte("providers:\n  env:\n    set:\n      - {name: CORRAL_TEST_FOO, value: bar}\n      - {name: SHELL, value: /bin/bash}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	var out string
	stderr := captureStderr(t, func() {
		out = captureStdout(t, func() {
			code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj}, "dev")
		})
	})
	if code != 0 {
		t.Fatalf("run --dry-run exit=%d", code)
	}
	// The dry run prints `env -i 'CORRAL_TEST_FOO=bar' … <helper> …` on both backends.
	if want := "'CORRAL_TEST_FOO=bar'"; !strings.Contains(out, want) {
		t.Errorf("env.set var not forwarded (%q):\n%s", want, out)
	}
	if want := `providers.env.set: "SHELL" overrides a value corral already sets for the sandbox`; !strings.Contains(stderr, want) {
		t.Errorf("the override warning must show in the banner (%q):\n%s", want, stderr)
	}
}

// envVal extracts KEY's value from a shell-quoted `env -i 'KEY=VAL' …` dry-run line. shellQuote
// single-quotes a KEY=value word, because the shell would otherwise parse it as an assignment.
func envVal(out, key string) string {
	_, rest, _ := strings.Cut(out, " '"+key+"=")
	v, _, _ := strings.Cut(rest, "'")
	return v
}

// TestEnvVal guards the argv parser TestRunMacOSIsolatesTempDir relies on: the dry-run argv is
// shell-quoted, so env assignments appear single-quoted ('TMPDIR=…'), and the key match must not
// bleed across a longer neighbour (CLAUDE_CODE_TMPDIR, TMPPREFIX). Runs anywhere (no /tmp needed).
func TestEnvVal(t *testing.T) {
	quoted := "env -i " +
		"'CLAUDE_CODE_TMPDIR=/tmp/corral-501-abc' 'PATH=/usr/bin' 'TEMPDIR=/tmp/corral-501-abc' " +
		"'TMP=/tmp/corral-501-abc' 'TMPDIR=/tmp/corral-501-abc' 'TMPPREFIX=/tmp/corral-501-abc/zsh' " +
		"sandbox-exec -p '(version 1)' /claude"
	for _, tc := range []struct{ key, want string }{
		{"TMPDIR", "/tmp/corral-501-abc"},
		{"TMP", "/tmp/corral-501-abc"},
		{"TEMPDIR", "/tmp/corral-501-abc"},
		{"CLAUDE_CODE_TMPDIR", "/tmp/corral-501-abc"},
		{"TMPPREFIX", "/tmp/corral-501-abc/zsh"},
		{"PATH", "/usr/bin"},
		{"ABSENT", ""},
	} {
		if got := envVal(quoted, tc.key); got != tc.want {
			t.Errorf("envVal(quoted, %q) = %q, want %q", tc.key, got, tc.want)
		}
	}
	// A key must not match a longer neighbour: with only CLAUDE_CODE_TMPDIR present, "TMPDIR" is absent.
	if got := envVal("cmd -i 'CLAUDE_CODE_TMPDIR=/x' end", "TMPDIR"); got != "" {
		t.Errorf(`envVal must not match CLAUDE_CODE_TMPDIR for key "TMPDIR", got %q`, got)
	}
}

func TestRunDryRunPassesAgentArgs(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte("agents: {claude: {args: [--model, sonnet]}}"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"--dry-run", "--home", home, "--project", proj, "--", "--resume"}, "dev")
	})
	if code != 0 {
		t.Fatalf("run --dry-run exit=%d", code)
	}
	if !strings.Contains(out, "--model sonnet --resume") {
		t.Errorf("config args must precede the -- args in the agent argv:\n%s", out)
	}
}

func TestRunDryRunPassesPiArgsAfterBridge(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".corral.yml"), []byte("agents: {pi: {args: [--model, sonnet]}, claude: {args: [--verbose]}}"), 0o644); err != nil {
		t.Fatal(err)
	}
	isolateConfigEnv(t, home, proj)

	var code int
	out := captureStdout(t, func() {
		code = cmdRun([]string{"pi", "--dry-run", "--home", home, "--project", proj, "--", "--continue"}, "dev")
	})
	if code != 0 {
		t.Fatalf("run pi --dry-run exit=%d", code)
	}
	bridge := filepath.Join(home, ".cache", "corral", "corral-policy.ts")
	if !strings.Contains(out, "-e "+bridge+" --model sonnet --continue") {
		t.Errorf("pi argv must be bridge, config args, then -- args:\n%s", out)
	}
	if strings.Contains(out, "--verbose") {
		t.Errorf("claude args leaked into the pi argv:\n%s", out)
	}
}

// TestPlanLaunchPinsAuditPathAndProfiles: the plan's spec pins the configured audit-log path and
// the applied profiles in order.
func TestPlanLaunchPinsAuditPathAndProfiles(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	audit := filepath.Join(home, "state", "audit.jsonl")
	writeCorralYML(t, proj, "policy:\n  audit:\n    path: "+audit+"\nprofiles:\n  a:\n    hostname: host-a\n  b:\n    hostname: host-b\n")
	isolateConfigEnv(t, home, proj)

	plan, code := planLaunch(runFlags{dryRun: true, home: home, project: proj, bwrap: "bwrap", profiles: []string{"a", "b"}, version: "dev"})
	if plan == nil {
		t.Fatalf("planLaunch exit=%d", code)
	}
	if got := plan.spec.SetEnv[sandbox.AuditPathEnvVar]; got != audit {
		t.Errorf("%s = %q, want %q", sandbox.AuditPathEnvVar, got, audit)
	}
	if got := plan.spec.SetEnv[sandbox.ProfilesEnvVar]; got != "a,b" {
		t.Errorf("%s = %q, want %q", sandbox.ProfilesEnvVar, got, "a,b")
	}
}

// TestPlanLaunchNamesNotExpandedProviders: a credential-minter cannot be previewed, so the plan
// names it in previewOnly.
func TestPlanLaunchNamesNotExpandedProviders(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCorralYML(t, proj, "providers:\n  gitlab:\n    enabled: true\n")
	isolateConfigEnv(t, home, proj)
	t.Setenv("GITLAB_TOKEN", "x")

	plan, code := planLaunch(runFlags{dryRun: true, home: home, project: proj, bwrap: "bwrap", version: "dev"})
	if plan == nil {
		t.Fatalf("planLaunch exit=%d", code)
	}
	if !slices.Contains(plan.previewOnly, "gitlab") {
		t.Errorf("previewOnly = %v, want it to name gitlab", plan.previewOnly)
	}
}

// KindBwrap maps to "linux".
func TestBaselineArchBwrapLinux(t *testing.T) {
	got := baselineArch(sandbox.KindBwrap)
	if got != "linux" {
		t.Errorf("baselineArch(KindBwrap) = %q, want 'linux'", got)
	}
}

// KindSeatbelt maps to "macos" (not "darwin").
func TestBaselineArchSeatbeltMacOS(t *testing.T) {
	got := baselineArch(sandbox.KindSeatbelt)
	if got != "macos" {
		t.Errorf("baselineArch(KindSeatbelt) = %q, want 'macos'", got)
	}
}
