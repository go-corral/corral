package vibe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

type denyAnswer struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

type contextAnswer struct {
	HookSpecificOutput additionalContext `json:"hook_specific_output"`
}

type additionalContext struct {
	AdditionalContext string `json:"additional_context"`
}

// claudeAnswer holds the fields of the policy's answers.
type claudeAnswer struct {
	HookSpecificOutput struct {
		HookEventName            string          `json:"hookEventName"`
		PermissionDecision       string          `json:"permissionDecision"`
		PermissionDecisionReason string          `json:"permissionDecisionReason"`
		UpdatedToolOutput        json.RawMessage `json:"updatedToolOutput"`
		AdditionalContext        string          `json:"additionalContext"`
	} `json:"hookSpecificOutput"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// EncodeAnswer translates the policy's answer in Claude Code's format into Vibe's answer to
// event. An empty answer stays empty. Vibe continues on an answer that it does not know, so each
// other shape is an error.
func EncodeAnswer(event string, answer []byte) ([]byte, error) {
	if len(bytes.TrimSpace(answer)) == 0 {
		return nil, nil
	}
	var in claudeAnswer
	if err := decodeStrict(answer, &in); err != nil {
		return nil, fmt.Errorf("%s answer: %w", event, err)
	}
	out := in.HookSpecificOutput
	var text string
	var err error
	switch event {
	case EventPreTool:
		if out.HookEventName == "PreToolUse" && out.PermissionDecision == "deny" {
			text = out.PermissionDecisionReason
		}
	case EventPostTool:
		if out.HookEventName == "PostToolUse" {
			text, err = replacedOutput(out.UpdatedToolOutput)
		}
	case EventPreAgent:
		if in.Decision == "block" {
			text = in.Reason
		}
	case EventSessionStart:
		if out.HookEventName == "SessionStart" {
			text = out.AdditionalContext
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%s answer: %w", event, err)
	}
	if text == "" {
		return nil, fmt.Errorf("%s answer: no text for this event", event)
	}
	if event == EventSessionStart {
		return marshalJSON(contextAnswer{additionalContext{text}})
	}
	return marshalJSON(denyAnswer{Decision: "deny", Reason: text})
}

// replacedOutput reads a string or a list of text blocks.
func replacedOutput(raw json.RawMessage) (string, error) {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text, nil
	}
	var blocks []struct {
		Type string  `json:"type"`
		Text *string `json:"text"`
	}
	if err := decodeStrict(raw, &blocks); err != nil {
		return "", fmt.Errorf("updatedToolOutput is not a string or a list of text blocks: %w", err)
	}
	texts := make([]string, len(blocks))
	for i, block := range blocks {
		if block.Type != "text" || block.Text == nil {
			return "", errors.New("updatedToolOutput has a block that is not text")
		}
		texts[i] = *block.Text
	}
	return strings.Join(texts, "\n"), nil
}

// decodeStrict decodes data that holds one JSON value without an unknown field.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
