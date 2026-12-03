package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateCheckOnStartDefaultAndLayering(t *testing.T) {
	dir := t.TempDir()
	globalPath := filepath.Join(dir, "global.yml")
	projDir := filepath.Join(dir, "proj")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	load := func() *Config {
		t.Helper()
		cfg, _, err := Load(LoadOptions{Home: dir, GlobalPath: globalPath, ProjectDir: projDir})
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		return cfg
	}

	if !load().Update.CheckOnStart {
		t.Error("empty config: CheckOnStart = false, want true (default)")
	}

	projFile := filepath.Join(projDir, ".corral.yml")
	writeFile(projFile, "update:\n  checkOnStart: false\n")
	if load().Update.CheckOnStart {
		t.Error("project checkOnStart:false: CheckOnStart = true, want false")
	}

	writeFile(globalPath, "update:\n  checkOnStart: true\n")
	if err := os.Remove(projFile); err != nil {
		t.Fatal(err)
	}
	if !load().Update.CheckOnStart {
		t.Error("global checkOnStart:true: CheckOnStart = false, want true")
	}
}
