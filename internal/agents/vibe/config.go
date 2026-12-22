package vibe

import "github.com/go-corral/corral/internal/agents/spec"

type Config struct {
	spec.Args `yaml:",inline"`
	Telemetry bool `yaml:"telemetry"`
}

var _ spec.AgentConfig = Config{}

func (c Config) SandboxEnv() map[string]string {
	env := map[string]string{
		sharedAppServerEnv:        "0",
		"VIBE_ENABLE_AUTO_UPDATE": "false",
	}
	if !c.Telemetry {
		env[telemetryEnv] = "false"
	}
	return env
}

func (c Config) ValidationFields() []spec.BannerField {
	telemetry := spec.BannerField{Label: "Telemetry", Value: "off"}
	if c.Telemetry {
		telemetry.Value = "on"
	}
	return append([]spec.BannerField{telemetry}, c.ArgsFields()...)
}
