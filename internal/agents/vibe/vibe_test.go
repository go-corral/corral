package vibe

import (
	"slices"
	"strings"
	"testing"
)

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
