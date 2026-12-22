// Package vibe is the adapter for the Mistral Vibe coding agent
// (github.com/mistralai/mistral-vibe). Vibe's own sandbox is experimental and off by default, so
// corral's bwrap/Seatbelt is its isolation layer; policy enforcement rides hooks that Vibe loads
// from hooks.toml in its home directory.
package vibe

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/go-corral/corral/internal/agents/spec"
	"github.com/go-corral/corral/internal/health"
)

type agent struct{}

func New() spec.Agent { return agent{} }

var _ spec.Agent = agent{}

const (
	configDirEnv       = "VIBE_HOME"
	sharedAppServerEnv = "VIBE_EXPERIMENTAL_SHARED_APP_SERVER"
	telemetryEnv       = "VIBE_ENABLE_TELEMETRY"
)

func (agent) Name() string       { return "vibe" }
func (agent) Binaries() []string { return []string{"vibe"} }

func (agent) ConfigDir(home string, host map[string]string) string {
	if d := strings.TrimSpace(host[configDirEnv]); d != "" {
		if d == "~" {
			return home
		}
		if strings.HasPrefix(d, "~/") {
			return filepath.Join(home, d[2:])
		}
		return d
	}
	return filepath.Join(home, ".vibe")
}

func (agent) Launch() spec.Launch {
	return spec.Launch{
		Args: launchArgs,
	}
}

// launchArgs rejects --agent-socket: it can run the tools behind a socket outside the sandbox.
func launchArgs(config, user []string) ([]string, error) {
	all := slices.Concat(config, user)
	sep := slices.Index(all, "--")
	if sep < 0 {
		sep = len(all)
	}
	for _, a := range all[:sep] {
		if a == "--agent-socket" || strings.HasPrefix(a, "--agent-socket=") {
			return nil, errors.New("--agent-socket can run tools outside the sandbox; remove it")
		}
	}
	return all, nil
}

func (agent) ConfigPaths() []spec.ConfigPath { return nil }

func (agent) ProtectedPaths(configDir string) []string { return nil }

func (agent) ReservedEnv() []string {
	return []string{configDirEnv, sharedAppServerEnv, telemetryEnv}
}

func (agent) Footprint() spec.Footprint {
	return spec.Footprint{
		Dir:       ".vibe",
		DirReason: "Vibe's config directory",
		ProtectedFiles: map[string]string{
			"hooks.toml":           "Vibe's hooks configuration",
			"config.toml":          "Vibe's main configuration",
			"trusted_folders.toml": "Vibe's trusted folders list",
		},
		ProtectedDirs: map[string]string{
			"config.d": "Vibe's config.d directory",
			"plugins":  "Vibe's plugins directory",
		},
	}
}

func (agent) Doctor(in spec.StatusInput) []health.Check {
	return nil
}

func (agent) Sync(in spec.SyncInput) (spec.SyncReport, error) {
	return spec.SyncReport{}, nil
}

func (agent) LaunchWarnings(in spec.StatusInput) []health.Check {
	return nil
}
