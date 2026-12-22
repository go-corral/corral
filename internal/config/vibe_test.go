package config

import (
	"slices"
	"strings"
	"testing"
)

func TestVibeAgentConfig(t *testing.T) {
	cfg, _, err := loadFrom(t, "", "agent: vibe\nagents:\n  vibe:\n    telemetry: true\n    args: [--approval-policy, ask]\n", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EffectiveAgent() != "vibe" {
		t.Errorf("EffectiveAgent = %q, want vibe", cfg.EffectiveAgent())
	}
	if want := []string{"--approval-policy", "ask"}; !slices.Equal(cfg.AgentArgs(), want) {
		t.Errorf("AgentArgs = %v, want %v", cfg.AgentArgs(), want)
	}
	if got := cfg.AgentEnv()["VIBE_EXPERIMENTAL_SHARED_APP_SERVER"]; got != "0" {
		t.Errorf("AgentEnv VIBE_EXPERIMENTAL_SHARED_APP_SERVER = %q, want 0", got)
	}
	if got := cfg.AgentEnv()["VIBE_ENABLE_AUTO_UPDATE"]; got != "false" {
		t.Errorf("AgentEnv VIBE_ENABLE_AUTO_UPDATE = %q, want false", got)
	}
	if _, ok := cfg.AgentEnv()["VIBE_ENABLE_TELEMETRY"]; ok {
		t.Errorf("AgentEnv with telemetry=true should not set VIBE_ENABLE_TELEMETRY, got %v", cfg.AgentEnv())
	}
	if got := cfg.AgentConfigDir("/home/u", map[string]string{"VIBE_HOME": "/srv/vibe"}); got != "/srv/vibe" {
		t.Errorf("AgentConfigDir with host value = %q, want /srv/vibe", got)
	}
	if got := cfg.AgentConfigDir("/home/u", nil); got != "/home/u/.vibe" {
		t.Errorf("AgentConfigDir default = %q, want /home/u/.vibe", got)
	}
	if !slices.Contains(cfg.Providers.Env.Passthrough, "VIBE_HOME") {
		t.Errorf("default passthrough = %v, want VIBE_HOME", cfg.Providers.Env.Passthrough)
	}
}

func TestVibeAgentsKeyStrict(t *testing.T) {
	if _, _, err := loadFrom(t, "", "agents:\n  vibe: {}\n", "", ""); err != nil {
		t.Fatalf("agents.vibe: {} must load: %v", err)
	}
	_, _, err := loadFrom(t, "", "agents:\n  vibe: {autoUpdate: true}\n", "", "")
	if err == nil || !strings.Contains(err.Error(), "autoUpdate") {
		t.Fatalf("agents.vibe.autoUpdate must fail naming the key, got %v", err)
	}
}

func TestVibeEnvSetRejected(t *testing.T) {
	for _, name := range []string{"VIBE_HOME", "VIBE_EXPERIMENTAL_SHARED_APP_SERVER", "VIBE_ENABLE_TELEMETRY"} {
		_, _, err := loadFrom(t, "", "providers:\n  env:\n    set:\n      - {name: "+name+", value: x}", "", "")
		want := `providers.env.set: "` + name + `" is reserved by corral and cannot be set`
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("env.set naming %s: got err %v, want it to contain %q", name, err, want)
		}
	}
}
