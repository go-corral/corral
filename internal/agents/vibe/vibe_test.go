package vibe

import (
	"slices"
	"strings"
	"testing"
)

func TestVibeIdentity(t *testing.T) {
	a := New()
	if a.Name() != "vibe" || !slices.Equal(a.Binaries(), []string{"vibe"}) {
		t.Errorf("Name/Binaries = %q/%v, want vibe/[vibe]", a.Name(), a.Binaries())
	}
}

func TestVibeConfigDir(t *testing.T) {
	const home = "/home/u"
	def := home + "/.vibe"
	for _, tt := range []struct {
		name string
		host map[string]string
		want string
	}{
		{"unset", nil, def},
		{"whitespace", map[string]string{"VIBE_HOME": "  "}, def},
		{"absolute override", map[string]string{"VIBE_HOME": "/srv/vibe"}, "/srv/vibe"},
		{"tilde only", map[string]string{"VIBE_HOME": "~"}, home},
		{"tilde slash expanded", map[string]string{"VIBE_HOME": "~/vibe"}, home + "/vibe"},
		{"tilde username not expanded", map[string]string{"VIBE_HOME": "~name/vibe"}, "~name/vibe"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := New().ConfigDir(home, tt.host); got != tt.want {
				t.Errorf("ConfigDir = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestVibeReservedEnv(t *testing.T) {
	got := New().ReservedEnv()
	for _, want := range []string{"VIBE_HOME", "VIBE_EXPERIMENTAL_SHARED_APP_SERVER", "VIBE_ENABLE_TELEMETRY"} {
		if !slices.Contains(got, want) {
			t.Errorf("ReservedEnv = %v, want it to contain %q", got, want)
		}
	}
	if len(got) != 3 {
		t.Errorf("ReservedEnv = %v, want exactly 3 names", got)
	}
}

func TestVibeSandboxEnv(t *testing.T) {
	env := Config{Telemetry: false}.SandboxEnv()
	if env["VIBE_EXPERIMENTAL_SHARED_APP_SERVER"] != "0" || env["VIBE_ENABLE_AUTO_UPDATE"] != "false" {
		t.Errorf("SandboxEnv missing required vars: %v", env)
	}
	if env["VIBE_ENABLE_TELEMETRY"] != "false" {
		t.Errorf("SandboxEnv with telemetry=false should set VIBE_ENABLE_TELEMETRY=false, got %v", env)
	}
	env = Config{Telemetry: true}.SandboxEnv()
	if _, ok := env["VIBE_ENABLE_TELEMETRY"]; ok {
		t.Errorf("SandboxEnv with telemetry=true should not set VIBE_ENABLE_TELEMETRY, got %v", env)
	}
}

func TestVibeFootprint(t *testing.T) {
	fp := New().Footprint()
	if fp.Dir != ".vibe" {
		t.Errorf("Dir = %q, want .vibe", fp.Dir)
	}
	for _, f := range []string{"hooks.toml", "config.toml", "trusted_folders.toml"} {
		if fp.ProtectedFiles[f] == "" {
			t.Errorf("ProtectedFiles misses %q: %v", f, fp.ProtectedFiles)
		}
	}
	for _, d := range []string{"config.d", "plugins"} {
		if fp.ProtectedDirs[d] == "" {
			t.Errorf("ProtectedDirs misses %q: %v", d, fp.ProtectedDirs)
		}
	}
}

func TestVibeConfigPaths(t *testing.T) {
	got := New().ConfigPaths()
	if len(got) != 0 {
		t.Errorf("ConfigPaths = %+v, want empty", got)
	}
}

func TestVibeLaunchArgs(t *testing.T) {
	for _, tt := range []struct {
		name         string
		config, user []string
		want         []string
	}{
		{"none", nil, nil, nil},
		{"config then user", []string{"--flag"}, []string{"arg"}, []string{"--flag", "arg"}},
		{"double dash", nil, []string{"run", "--", "--text"}, []string{"run", "--", "--text"}},
		{"flag after double dash", nil, []string{"run", "--", "--agent-socket", "x"}, []string{"run", "--", "--agent-socket", "x"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := launchArgs(tt.config, tt.user)
			if err != nil {
				t.Fatalf("launchArgs(%v, %v) = %v", tt.config, tt.user, err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("launchArgs(%v, %v) = %v, want %v", tt.config, tt.user, got, tt.want)
			}
		})
	}
}

func TestVibeLaunchArgsRejects(t *testing.T) {
	for _, tt := range []struct {
		name   string
		config []string
		user   []string
	}{
		{"agent-socket in user", nil, []string{"--agent-socket", "/tmp/a.sock"}},
		{"agent-socket= in user", nil, []string{"--agent-socket=/tmp/a.sock"}},
		{"agent-socket in config", []string{"--agent-socket"}, []string{"run"}},
		{"agent-socket= in config", []string{"--agent-socket=/tmp/a.sock"}, nil},
		{"agent-socket before first double dash", nil, []string{"run", "--agent-socket", "x", "--", "safe"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := launchArgs(tt.config, tt.user)
			if err == nil {
				t.Fatal("want an error")
			}
			if !strings.Contains(err.Error(), "--agent-socket") {
				t.Errorf("error = %q, want it to name --agent-socket", err)
			}
			if !strings.Contains(err.Error(), "outside the sandbox") {
				t.Errorf("error = %q, want it to mention sandbox", err)
			}
		})
	}
}

func TestVibeConfigValidationFields(t *testing.T) {
	fields := Config{Telemetry: false}.ValidationFields()
	if len(fields) == 0 {
		t.Fatal("ValidationFields should not be empty")
	}
	if fields[0].Label != "Telemetry" || fields[0].Value != "off" {
		t.Errorf("first field = %+v, want Telemetry=off", fields[0])
	}
	fields = Config{Telemetry: true}.ValidationFields()
	if fields[0].Label != "Telemetry" || fields[0].Value != "on" {
		t.Errorf("first field = %+v, want Telemetry=on", fields[0])
	}
}
