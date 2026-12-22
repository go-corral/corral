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
	dir := t.TempDir()
	path, mixed := filepath.Join(dir, "hooks.toml"), filepath.Join(dir, "mixed.toml")
	block := testRenderedHooks(t, testHooksBinary)
	writeVibeTestFile(t, path, block)
	// The block keeps its LF line ends in a CRLF file.
	user := []byte("[[hooks]]\r\nname = \"user\"\r\ntype = \"pre_tool\"\r\ncommand = \"true\"\r\n")
	withUser, err := setHooksBlock(user, block)
	if err != nil {
		t.Fatal(err)
	}
	writeVibeTestFile(t, mixed, withUser)
	script := `
from pathlib import Path
import sys
from vibe.core.hooks.config import load_hooks_file
for name in sys.argv[1:]:
    result = load_hooks_file(Path(name))
    if result.issues:
        print(result.issues)
        raise SystemExit(1)
    print(f"loaded {len(result.hooks)} hooks")
`
	output, err := exec.Command(python, "-c", script, path, mixed).CombinedOutput()
	if err != nil {
		t.Fatalf("Vibe loader failed: %v\n%s", err, output)
	}
	if string(output) != "loaded 4 hooks\nloaded 5 hooks\n" {
		t.Fatalf("loader output = %q", output)
	}
}
