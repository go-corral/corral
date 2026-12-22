// Package vibe is the adapter for the Mistral Vibe coding agent
// (github.com/mistralai/mistral-vibe). Vibe's own sandbox is experimental and off by default, so
// corral's bwrap/Seatbelt is its isolation layer; policy enforcement rides hooks that Vibe loads
// from hooks.toml in its home directory.
package vibe

import (
	"errors"
	"fmt"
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

type hookDefinition struct {
	name, hookType, subcommand, match string
	strict                            bool
}

var hookDefinitions = []hookDefinition{
	{name: "corral-pre-tool", hookType: "pre_tool", subcommand: "hook pre-tool-use --agent vibe", strict: true},
	{name: "corral-post-tool", hookType: "post_tool", subcommand: "hook post-tool-use --agent vibe", strict: true},
	{name: "corral-pre-agent", hookType: "pre_agent", subcommand: "hook user-prompt-submit --agent vibe", match: "main", strict: true},
	{name: "corral-session-start", hookType: "session_start", subcommand: "hook session-start --agent vibe"},
}

func renderHooks(binaryPath string) ([]byte, error) {
	if err := spec.ValidateBinaryPath(binaryPath); err != nil {
		return nil, fmt.Errorf("vibe: %w", err)
	}
	var out strings.Builder
	out.WriteString(hooksBeginMarker + " - managed by `corral sync vibe`, do not edit\n")
	for i, h := range hookDefinitions {
		if i > 0 {
			out.WriteByte('\n')
		}
		fmt.Fprintf(&out, "[[hooks]]\nname = %q\ntype = %q\n", h.name, h.hookType)
		if h.match != "" {
			fmt.Fprintf(&out, "match = %q\n", h.match)
		}
		if h.strict {
			out.WriteString("strict = true\n")
		}
		out.WriteString("timeout = 10.0\n")
		command := spec.GuardedCommand(binaryPath, h.subcommand, hookBinaryMessage)
		fmt.Fprintf(&out, "command = \"%s\"\n", strings.ReplaceAll(command, `"`, `\"`))
	}
	out.WriteString("\n" + hooksEndMarker + "\n")
	return []byte(out.String()), nil
}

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
