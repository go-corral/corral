package vibe

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func installedVibePython(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("vibe")
	if err != nil {
		t.Skip("Vibe is not installed")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Skipf("cannot resolve Vibe: %v", err)
	}
	file, err := os.Open(resolved)
	if err != nil {
		t.Skipf("cannot read Vibe: %v", err)
	}
	defer func() { _ = file.Close() }()
	line, err := bufio.NewReader(file).ReadString('\n')
	if err != nil && line == "" {
		t.Skipf("cannot read Vibe launcher: %v", err)
	}
	if !strings.HasPrefix(line, "#!") {
		t.Skip("Vibe does not have a Python launcher")
	}
	fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "#!"))
	if len(fields) == 0 {
		t.Skip("Vibe launcher has no Python interpreter")
	}
	python := fields[0]
	if info, err := os.Stat(python); err != nil || info.IsDir() {
		t.Skipf("Vibe Python is unavailable: %s", python)
	}
	return python
}

func TestRenderedHooksLoadWithVibe(t *testing.T) {
	python := installedVibePython(t)
	path := filepath.Join(t.TempDir(), "hooks.toml")
	writeVibeTestFile(t, path, testRenderedHooks(t, testHooksBinary))
	script := `
from pathlib import Path
import sys
from vibe.core.hooks.config import load_hooks_file
result = load_hooks_file(Path(sys.argv[1]))
if len(result.hooks) != 4 or result.issues:
    print(result.issues)
    raise SystemExit(1)
print(f"loaded {len(result.hooks)} hooks")
`
	output, err := exec.Command(python, "-c", script, path).CombinedOutput()
	if err != nil {
		t.Fatalf("Vibe loader failed: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "loaded 4 hooks") {
		t.Fatalf("loader output = %q", output)
	}
}
