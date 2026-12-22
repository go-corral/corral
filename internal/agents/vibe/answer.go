package vibe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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

// EncodeAnswer translates the policy's answer in Claude Code's format into Vibe's answer to
// event. An empty answer stays empty. Vibe continues on an answer that it does not know, so each
// other shape is an error.
func EncodeAnswer(event string, answer []byte) ([]byte, error) {
	if len(bytes.TrimSpace(answer)) == 0 {
		return nil, nil
	}
	text, err := answerText(event, answer)
	if err != nil {
		return nil, fmt.Errorf("%s answer: %w", event, err)
	}
	if text == "" {
		return nil, fmt.Errorf("%s answer: the text is empty", event)
	}
	if event == EventSessionStart {
		return marshalJSON(contextAnswer{additionalContext{text}})
	}
	return marshalJSON(denyAnswer{Decision: "deny", Reason: text})
}

func answerText(event string, answer []byte) (string, error) {
	switch event {
	case EventPreTool:
		out, err := hookOutput(answer, "PreToolUse", "permissionDecision", "permissionDecisionReason")
		if err != nil {
			return "", err
		}
		return taggedText(out, "permissionDecision", "deny", "permissionDecisionReason")
	case EventPostTool:
		out, err := hookOutput(answer, "PostToolUse", "updatedToolOutput")
		if err != nil {
			return "", err
		}
		return replacedOutput(out["updatedToolOutput"])
	case EventPreAgent:
		out, err := exactObject(answer, "decision", "reason")
		if err != nil {
			return "", err
		}
		return taggedText(out, "decision", "block", "reason")
	case EventSessionStart:
		out, err := hookOutput(answer, "SessionStart", "additionalContext")
		if err != nil {
			return "", err
		}
		return out.text("additionalContext")
	}
	return "", errors.New("unknown event")
}

// replacedOutput reads a string or a list of text blocks.
func replacedOutput(raw json.RawMessage) (string, error) {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text, nil
	}
	var blocks []json.RawMessage
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return "", errors.New("updatedToolOutput is not a string or a list")
	}
	texts := make([]string, len(blocks))
	for i, b := range blocks {
		block, err := exactObject(b, "type", "text")
		if err != nil {
			return "", err
		}
		if texts[i], err = taggedText(block, "type", "text", "text"); err != nil {
			return "", err
		}
	}
	return strings.Join(texts, "\n"), nil
}

func hookOutput(answer []byte, event string, keys ...string) (jsonObject, error) {
	outer, err := exactObject(answer, "hookSpecificOutput")
	if err != nil {
		return nil, err
	}
	out, err := exactObject(outer["hookSpecificOutput"], append(keys, "hookEventName")...)
	if err != nil {
		return nil, err
	}
	_, err = taggedText(out, "hookEventName", event, "hookEventName")
	return out, err
}

// taggedText returns the string at textKey when the string at tagKey is tag.
func taggedText(o jsonObject, tagKey, tag, textKey string) (string, error) {
	got, err := o.text(tagKey)
	if err != nil {
		return "", err
	}
	if got != tag {
		return "", fmt.Errorf("%s is not %q", tagKey, tag)
	}
	return o.text(textKey)
}

// exactObject decodes an object that has the given keys and no other key.
func exactObject(data []byte, keys ...string) (jsonObject, error) {
	o, err := decodeObject(data)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if _, ok := o[k]; !ok {
			return nil, fmt.Errorf("%s is missing", k)
		}
	}
	if len(o) != len(keys) {
		return nil, errors.New("unknown field")
	}
	return o, nil
}
