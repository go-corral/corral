package vibe_test

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/go-corral/corral/internal/agents/vibe"
	"github.com/go-corral/corral/internal/policy"
)

type denyAll struct{}

func (denyAll) Name() string { return "bash" }
func (denyAll) Evaluate(*policy.HookEvent) (policy.Decision, bool, error) {
	return policy.Decision{Action: policy.Deny, Reason: "a <b> & c"}, true, nil
}

func policyDeny(t *testing.T) string {
	t.Helper()
	event := toJSON(t, object{"tool_name": "Bash", "tool_input": object{"command": "x"}})
	var out bytes.Buffer
	if code := policy.RunHookWithAudit(policy.NewEngine(denyAll{}), nil, policy.OSFS{}, bytes.NewReader(event), &out, io.Discard, policy.PresentJSON); code != policy.ExitAllow {
		t.Fatalf("code = %d", code)
	}
	return out.String()
}

func gateReplace(tool, response string) string {
	var out bytes.Buffer
	gate := policy.NewPostToolUseGate(&out)
	gate.Observe(tool, []byte(response))
	gate.Replace("marker <1>")
	return out.String()
}

// scanDecoded scans the decoded event of a tool that printed a credential.
func scanDecoded(t *testing.T, tool string) string {
	t.Helper()
	credential := "ghp_" + strings.Repeat("A1b2", 9)
	event, _, err := vibe.DecodePostTool(postTool(t, tool, "ok", object{"structuredContent": credential}, nil))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	policy.RunPostToolUseHook(0, 0, nil, bytes.NewReader(event), policy.NewPostToolUseGate(&out), io.Discard)
	if strings.Contains(out.String(), credential) {
		t.Fatal("the answer holds the credential")
	}
	return out.String()
}

func promptBlock() string {
	var out bytes.Buffer
	policy.WriteUserPromptBlock(&out, "warn\n<x>")
	return out.String()
}

func sessionNote() string {
	var out bytes.Buffer
	policy.WriteSessionStartContext(&out, "note & <x>")
	return out.String()
}

func TestEncodeAnswer(t *testing.T) {
	const withheld = "output withheld by corral policy [hook:response-secret]"
	for _, tt := range []struct{ name, event, answer, wantPrefix string }{
		{"deny", vibe.EventPreTool, policyDeny(t), "blocked by corral policy [hook:bash]: a <b> & c"},
		{"string output", vibe.EventPostTool, gateReplace("skill.read", `"x"`), "marker <1>"},
		{"block output", vibe.EventPostTool, gateReplace("Bash", `["x"]`), "marker <1>"},
		{"mcp output without a response", vibe.EventPostTool, gateReplace("mcp__a__b", ""), "marker <1>"},
		{"scanned command output", vibe.EventPostTool, scanDecoded(t, "file_system.bash"), withheld},
		{"scanned mcp output", vibe.EventPostTool, scanDecoded(t, "mcp_a.b"), withheld},
		{"two blocks", vibe.EventPostTool, `{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":[{"type":"text","text":"a"},{"type":"text","text":"b"}]}}`, "a\nb"},
		{"prompt block", vibe.EventPreAgent, promptBlock(), "warn\n<x>"},
		{"key in another case", vibe.EventPreAgent, `{"Decision":"block","reason":"r"}`, "r"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := vibe.EncodeAnswer(tt.event, []byte(tt.answer))
			if err != nil {
				t.Fatal(err)
			}
			var answer map[string]string
			if err := json.Unmarshal(got, &answer); err != nil {
				t.Fatal(err)
			}
			if len(answer) != 2 || answer["decision"] != "deny" || !strings.HasPrefix(answer["reason"], tt.wantPrefix) {
				t.Errorf("answer = %s, want a deny with %q", got, tt.wantPrefix)
			}
		})
	}

	got, err := vibe.EncodeAnswer(vibe.EventSessionStart, []byte(sessionNote()))
	if want := `{"hook_specific_output":{"additional_context":"note & <x>"}}`; err != nil || string(got) != want {
		t.Errorf("session note = %s, %v, want %s", got, err, want)
	}
	for _, event := range []string{vibe.EventPreTool, vibe.EventPostTool, vibe.EventPreAgent, vibe.EventSessionStart} {
		if got, err := vibe.EncodeAnswer(event, []byte("\n")); got != nil || err != nil {
			t.Errorf("%s: empty answer = %s, %v", event, got, err)
		}
	}
}

func TestEncodeAnswerErrors(t *testing.T) {
	pre := func(fields string) string {
		return `{"hookSpecificOutput":{"hookEventName":"PreToolUse",` + fields + `}}`
	}
	post := func(output string) string {
		return `{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":` + output + `}}`
	}
	const deny = `"permissionDecision":"deny","permissionDecisionReason":"r"`
	for _, tt := range []struct{ name, event, answer string }{
		{"unknown event", "x", policyDeny(t)},
		{"answer of another event", vibe.EventPreTool, sessionNote()},
		{"prompt block for a tool", vibe.EventPreTool, promptBlock()},
		{"deny for a prompt", vibe.EventPreAgent, policyDeny(t)},
		{"wrong event name", vibe.EventPreTool, strings.Replace(policyDeny(t), "PreToolUse", "PostToolUse", 1)},
		{"post answer with session event name", vibe.EventPostTool, strings.Replace(post(`"x"`), "PostToolUse", "SessionStart", 1)},
		{"session answer with post event name", vibe.EventSessionStart, strings.Replace(sessionNote(), "SessionStart", "PostToolUse", 1)},
		{"trailing data", vibe.EventPreTool, policyDeny(t) + policyDeny(t)},
		{"not JSON", vibe.EventPreTool, "x"},
		{"null", vibe.EventPreTool, "null"},
		{"allow", vibe.EventPreTool, pre(`"permissionDecision":"allow","permissionDecisionReason":"r"`)},
		{"unknown inner field", vibe.EventPreTool, pre(deny + `,"updatedInput":{}`)},
		{"unknown outer field", vibe.EventPreTool, `{"continue":true,` + pre(deny)[1:]},
		{"no reason", vibe.EventPreTool, pre(`"permissionDecision":"deny"`)},
		{"empty reason", vibe.EventPreTool, pre(`"permissionDecision":"deny","permissionDecisionReason":""`)},
		{"Bash result object", vibe.EventPostTool, gateReplace("", "")},
		{"null output", vibe.EventPostTool, post("null")},
		{"no blocks", vibe.EventPostTool, post("[]")},
		{"image block", vibe.EventPostTool, post(`[{"type":"image","text":"x"}]`)},
		{"block with another field", vibe.EventPostTool, post(`[{"type":"text","text":"x","a":1}]`)},
		{"text type", vibe.EventPostTool, post(`[{"type":"text","text":1}]`)},
		{"text block without text", vibe.EventPostTool, post(`[{"type":"text"}]`)},
		{"approve", vibe.EventPreAgent, `{"decision":"approve","reason":"r"}`},
		{"empty note", vibe.EventSessionStart, `{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":""}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := vibe.EncodeAnswer(tt.event, []byte(tt.answer)); err == nil || got != nil {
				t.Errorf("got %s, %v; want an error", got, err)
			}
		})
	}
}
