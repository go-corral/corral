package cli

import (
	"strings"
	"testing"
)

func TestValidateVibeReport(t *testing.T) {
	trustRepo(t, "agent: vibe\nagents:\n  vibe:\n    telemetry: false\n    args: [--approval-policy, ask]\n")
	out := captureStdout(t, func() { cmdValidate(nil, "test") })
	for _, want := range []string{
		"agent vibe\n",
		"    telemetry       off\n",
		"    args            --approval-policy ask\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"agent view", "connectors", "error reporting", "feedback survey"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("unexpected %q:\n%s", unwanted, out)
		}
	}
}

func TestValidateVibeReportTelemetryEnabled(t *testing.T) {
	trustRepo(t, "agent: vibe\nagents:\n  vibe:\n    telemetry: true\n")
	out := captureStdout(t, func() { cmdValidate(nil, "test") })
	if !strings.Contains(out, "    telemetry       on\n") {
		t.Errorf("missing telemetry on:\n%s", out)
	}
}
