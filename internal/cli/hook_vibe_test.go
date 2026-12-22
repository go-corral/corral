package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/go-corral/corral/internal/policy"
)

// Deny decisions for Vibe's control files and project config, in a Vibe session and in
// a Claude Code session.
func TestHookVibeFootprint(t *testing.T) {
	type call struct {
		name  string
		event func(home, work string) string
		deny  bool
	}
	vibeDir := func(home string, parts ...string) string {
		return filepath.Join(append([]string{home, ".vibe"}, parts...)...)
	}
	for _, agent := range []struct {
		name  string
		calls []call
	}{
		{"vibe", []call{
			{"edit hooks.toml", func(h, w string) string {
				return writeToolEvent("Edit", "new_string", vibeDir(h, "hooks.toml"))
			}, true},
			{"bash write hooks.toml", func(h, w string) string {
				return bashPreToolUse("echo x > " + vibeDir(h, "hooks.toml"))
			}, true},
			{"rm -rf ~/.vibe", func(h, w string) string {
				return bashPreToolUse("rm -rf " + vibeDir(h))
			}, true},
			{"rm -rf config.d", func(h, w string) string {
				return bashPreToolUse("rm -rf " + vibeDir(h, "config.d"))
			}, true},
			{"rm -rf plugins", func(h, w string) string {
				return bashPreToolUse("rm -rf " + vibeDir(h, "plugins"))
			}, true},
			{"write config.toml", func(h, w string) string {
				return writeToolEvent("Write", "content", vibeDir(h, "config.toml"))
			}, true},
			{"write trusted_folders.toml", func(h, w string) string {
				return writeToolEvent("Write", "content", vibeDir(h, "trusted_folders.toml"))
			}, true},
			{"write config.d/setting.toml", func(h, w string) string {
				return writeToolEvent("Write", "content", vibeDir(h, "config.d", "setting.toml"))
			}, true},
			{"write plugins/x", func(h, w string) string {
				return writeToolEvent("Write", "content", vibeDir(h, "plugins", "x"))
			}, true},
			{"read config.toml", func(h, w string) string {
				return preToolUseEvent(t, w, vibeDir(h, "config.toml"))
			}, false},
			{"write skills/x/SKILL.md", func(h, w string) string {
				return writeToolEvent("Write", "content", vibeDir(h, "skills", "x", "SKILL.md"))
			}, false},
			{"write prompts/a.md", func(h, w string) string {
				return writeToolEvent("Write", "content", vibeDir(h, "prompts", "a.md"))
			}, false},
			{"write agents/b.toml", func(h, w string) string {
				return writeToolEvent("Write", "content", vibeDir(h, "agents", "b.toml"))
			}, false},
		}},
		{"claude", []call{
			{"write vibe hooks.toml", func(h, w string) string {
				return writeToolEvent("Write", "content", vibeDir(h, "hooks.toml"))
			}, true},
			{"write project vibe plugins", func(h, w string) string {
				return writeToolEvent("Write", "content", filepath.Join(w, ".vibe", "plugins", "x"))
			}, true},
		}},
	} {
		t.Run(agent.name, func(t *testing.T) {
			home := t.TempDir()
			work := filepath.Join(home, "proj")
			if err := os.MkdirAll(work, 0o755); err != nil {
				t.Fatal(err)
			}
			writeCorralYML(t, work, "agent: "+agent.name+"\n")
			isolateConfigEnv(t, home, work)
			bareSession(t)
			for _, c := range agent.calls {
				t.Run(c.name, func(t *testing.T) {
					var code int
					withStdin(t, c.event(home, work), func() {
						code = cmdHook([]string{"pre-tool-use", "--decision", "exit2"})
					})
					want := policy.ExitAllow
					if c.deny {
						want = policy.ExitBlock
					}
					if code != want {
						t.Errorf("exit = %d, want %d", code, want)
					}
				})
			}
		})
	}
}

// TestHookVibeFootprintRelocatedHome tests that the footprint applies when VIBE_HOME is relocated.
func TestHookVibeFootprintRelocatedHome(t *testing.T) {
	home := t.TempDir()
	work := filepath.Join(home, "proj")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCorralYML(t, work, "agent: vibe\n")
	isolateConfigEnv(t, home, work)
	bareSession(t)

	// Set VIBE_HOME to a relocated directory.
	relocated := filepath.Join(home, "custom-vibe")
	t.Setenv("VIBE_HOME", relocated)

	calls := []struct {
		name  string
		event func() string
		deny  bool
	}{
		{"write config.toml", func() string {
			return writeToolEvent("Write", "content", filepath.Join(relocated, "config.toml"))
		}, true},
		{"write hooks.toml", func() string {
			return writeToolEvent("Write", "content", filepath.Join(relocated, "hooks.toml"))
		}, true},
		{"rm -rf relocated", func() string {
			return bashPreToolUse("rm -rf " + relocated)
		}, true},
		{"read config.toml", func() string {
			return preToolUseEvent(t, work, filepath.Join(relocated, "config.toml"))
		}, false},
	}
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			var code int
			withStdin(t, c.event(), func() {
				code = cmdHook([]string{"pre-tool-use", "--decision", "exit2"})
			})
			want := policy.ExitAllow
			if c.deny {
				want = policy.ExitBlock
			}
			if code != want {
				t.Errorf("exit = %d, want %d", code, want)
			}
		})
	}
}

// TestHookVibeFootprintProjectDir tests that the footprint applies to project .vibe directories.
func TestHookVibeFootprintProjectDir(t *testing.T) {
	home := t.TempDir()
	work := filepath.Join(home, "proj")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCorralYML(t, work, "agent: vibe\n")
	isolateConfigEnv(t, home, work)
	bareSession(t)

	calls := []struct {
		name  string
		event func() string
		deny  bool
	}{
		{"write project .vibe/hooks.toml", func() string {
			return writeToolEvent("Write", "content", filepath.Join(work, ".vibe", "hooks.toml"))
		}, true},
		{"write project .vibe/plugins/x", func() string {
			return writeToolEvent("Write", "content", filepath.Join(work, ".vibe", "plugins", "x"))
		}, true},
		{"rm -rf project .vibe", func() string {
			return bashPreToolUse("rm -rf " + filepath.Join(work, ".vibe"))
		}, true},
		{"write project .vibe/skills/x", func() string {
			return writeToolEvent("Write", "content", filepath.Join(work, ".vibe", "skills", "x"))
		}, false},
	}
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			var code int
			withStdin(t, c.event(), func() {
				code = cmdHook([]string{"pre-tool-use", "--decision", "exit2"})
			})
			want := policy.ExitAllow
			if c.deny {
				want = policy.ExitBlock
			}
			if code != want {
				t.Errorf("exit = %d, want %d", code, want)
			}
		})
	}
}
