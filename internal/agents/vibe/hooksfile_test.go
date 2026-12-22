package vibe

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

const testHooksBinary = "/opt/corral/bin/corral"

func testRenderedHooks(t *testing.T, binary string) []byte {
	t.Helper()
	block, err := renderHooks(binary)
	if err != nil {
		t.Fatal(err)
	}
	return block
}

func testConcat(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func TestRenderHooks(t *testing.T) {
	block := testRenderedHooks(t, testHooksBinary)
	var parsed struct {
		Hooks []struct {
			Name    string  `toml:"name"`
			Type    string  `toml:"type"`
			Match   string  `toml:"match"`
			Strict  bool    `toml:"strict"`
			Timeout float64 `toml:"timeout"`
			Command string  `toml:"command"`
		} `toml:"hooks"`
	}
	if err := toml.Unmarshal(block, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Hooks) != 4 {
		t.Fatalf("got %d hooks, want 4", len(parsed.Hooks))
	}
	wantNames := []string{"corral-pre-tool", "corral-post-tool", "corral-pre-agent", "corral-session-start"}
	wantTypes := []string{"pre_tool", "post_tool", "pre_agent", "session_start"}
	wantSubcommands := []string{"hook pre-tool-use --agent vibe", "hook post-tool-use --agent vibe", "hook user-prompt-submit --agent vibe", "hook session-start --agent vibe"}
	for i, hook := range parsed.Hooks {
		if hook.Name != wantNames[i] || hook.Type != wantTypes[i] {
			t.Errorf("hook %d = %q/%q, want %q/%q", i, hook.Name, hook.Type, wantNames[i], wantTypes[i])
		}
		if hook.Strict != (i < 3) {
			t.Errorf("hook %q strict = %v", hook.Name, hook.Strict)
		}
		if hook.Timeout != 10 {
			t.Errorf("hook %q timeout = %v, want 10", hook.Name, hook.Timeout)
		}
		if !strings.Contains(hook.Command, wantSubcommands[i]) {
			t.Errorf("hook %q command does not contain %q: %s", hook.Name, wantSubcommands[i], hook.Command)
		}
		if !strings.Contains(hook.Command, `if [ -x "`+testHooksBinary+`" ]; then exec`) {
			t.Errorf("hook %q command lacks the existence guard: %s", hook.Name, hook.Command)
		}
		if i == 2 && hook.Match != "main" {
			t.Errorf("pre-agent match = %q, want main", hook.Match)
		}
		if i != 2 && hook.Match != "" {
			t.Errorf("hook %q has unexpected match %q", hook.Name, hook.Match)
		}
	}

	state, err := checkHooks(block, block)
	if err != nil || state != hookStateCurrent {
		t.Fatalf("current state = %q, err = %v", state, err)
	}
	found, err := findHooksBlock(block)
	if err != nil {
		t.Fatal(err)
	}
	if found == nil || found.start != 0 || found.end != len(block) || !bytes.Equal(found.text, block) {
		t.Fatalf("found block = %+v, want the complete rendered block", found)
	}
	removed, changed, err := removeHooksBlock(block)
	if err != nil || !changed || len(removed) != 0 {
		t.Fatalf("remove rendered block: bytes = %q, changed = %v, err = %v", removed, changed, err)
	}
	state, err = checkHooks(nil, block)
	if err != nil || state != hookStateMissing {
		t.Fatalf("missing state = %q, err = %v", state, err)
	}
}

func TestAddRemoveRoundTrip(t *testing.T) {
	block := testRenderedHooks(t, testHooksBinary)
	tests := []struct {
		name     string
		original []byte
	}{
		{name: "nil", original: nil},
		{name: "empty", original: []byte{}},
		{name: "no final newline", original: []byte("[[hooks]]\nname = \"user\"\ntype = \"pre_tool\"\ncommand = \"true\"")},
		{name: "final newline", original: []byte("[[hooks]]\nname = \"user\"\ntype = \"pre_tool\"\ncommand = \"true\"\n")},
		{name: "crlf", original: []byte("[[hooks]]\r\nname = \"user\"\r\ntype = \"pre_tool\"\r\ncommand = \"true\"\r\n")},
		{name: "crlf no final newline", original: []byte("[[hooks]]\r\nname = \"user\"\r\ntype = \"pre_tool\"\r\ncommand = \"true\"")},
		{name: "whitespace", original: []byte(" \n\t\n")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := append([]byte(nil), tt.original...)
			added, err := addHooksBlock(original, block)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(added[:len(original)], original) {
				t.Fatalf("add changed the original prefix:\n%q", added)
			}
			want := testConcat(original, block)
			if len(original) > 0 {
				newline := []byte("\n")
				if bytes.Contains(original, []byte("\r\n")) {
					newline = []byte("\r\n")
				}
				want = testConcat(original, newline, normalizeHooksNewlines(block, newline))
			}
			if !bytes.Equal(added, want) {
				t.Fatalf("add bytes = %q, want %q", added, want)
			}
			state, err := checkHooks(added, block)
			if err != nil || state != hookStateCurrent {
				t.Fatalf("state after add = %q, err = %v", state, err)
			}
			removed, changed, err := removeHooksBlock(added)
			if err != nil {
				t.Fatal(err)
			}
			if !changed || !bytes.Equal(removed, original) {
				t.Fatalf("round trip = %q, changed = %v; want %q", removed, changed, original)
			}
		})
	}
}

func TestReplacePreservesHooksBeforeAndAfter(t *testing.T) {
	before := []byte("[[hooks]]\nname = \"user-before\"\ntype = \"pre_tool\"\ncommand = \"true\"\n")
	after := []byte("[[hooks]]\nname = \"user-after\"\ntype = \"post_tool\"\ncommand = \"true\"\n")
	oldBlock := testRenderedHooks(t, "/old/corral")
	newBlock := testRenderedHooks(t, testHooksBinary)
	withBlock, err := addHooksBlock(before, oldBlock)
	if err != nil {
		t.Fatal(err)
	}
	withAfter := testConcat(withBlock, after)

	state, err := checkHooks(withAfter, newBlock)
	if err != nil || state != hookStateStale {
		t.Fatalf("stale state = %q, err = %v", state, err)
	}
	oldFound, err := findHooksBlock(withAfter)
	if err != nil {
		t.Fatal(err)
	}
	replaced, err := replaceHooksBlock(withAfter, newBlock)
	if err != nil {
		t.Fatal(err)
	}
	newFound, err := findHooksBlock(replaced)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(replaced[:newFound.start], withAfter[:oldFound.start]) || !bytes.Equal(replaced[newFound.end:], withAfter[oldFound.end:]) {
		t.Fatal("replacement changed bytes outside the block")
	}
	state, err = checkHooks(replaced, newBlock)
	if err != nil || state != hookStateCurrent {
		t.Fatalf("state after replacement = %q, err = %v", state, err)
	}

	removed, changed, err := removeHooksBlock(replaced)
	if err != nil || !changed {
		t.Fatalf("remove: changed = %v, err = %v", changed, err)
	}
	if want := testConcat(before, after); !bytes.Equal(removed, want) {
		t.Fatalf("removed bytes = %q, want %q", removed, want)
	}
}

func TestMarkerErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		data string
	}{
		{name: "begin without end", data: "# corral:begin\n"},
		{name: "end without begin", data: "# corral:end\n"},
		{name: "wrong order", data: "# corral:end\n# corral:begin\n"},
		{name: "duplicate begin", data: "# corral:begin\n# corral:begin\n# corral:end\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			state, err := checkHooks([]byte(tt.data), testRenderedHooks(t, testHooksBinary))
			if err == nil || state != hookStateInvalid {
				t.Fatalf("state = %q, err = %v", state, err)
			}
		})
	}
}

func TestMarkerInsideTOMLString(t *testing.T) {
	for _, tt := range []struct {
		name string
		data string
	}{
		{name: "basic", data: "description = \"\"\"\n# corral:begin - managed\n# corral:end\n\"\"\"\n"},
		{name: "literal", data: "description = '''\n# corral:begin - managed\n# corral:end\n'''\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			state, err := checkHooks([]byte(tt.data), testRenderedHooks(t, testHooksBinary))
			if err == nil || state != hookStateInvalid || !strings.Contains(err.Error(), "TOML string") {
				t.Fatalf("state = %q, err = %v", state, err)
			}
		})
	}

	data := []byte("description = \"# corral:begin - just text\"\n")
	state, err := checkHooks(data, testRenderedHooks(t, testHooksBinary))
	if err != nil || state != hookStateMissing {
		t.Fatalf("marker text in a one-line string: state = %q, err = %v", state, err)
	}
}

func TestBlockCannotChangeFollowingHook(t *testing.T) {
	block := testRenderedHooks(t, testHooksBinary)
	data := testConcat(block, []byte("name = \"user-changed\"\n"))
	state, err := checkHooks(data, block)
	if err == nil || state != hookStateInvalid {
		t.Fatalf("state = %q, err = %v", state, err)
	}
}

func TestInvalidTOMLReportsLine(t *testing.T) {
	data := []byte("[[hooks]]\nname = \"user\"\nthis is bad\n")
	state, err := checkHooks(data, testRenderedHooks(t, testHooksBinary))
	if err == nil || state != hookStateInvalid {
		t.Fatalf("state = %q, err = %v", state, err)
	}
	var hookErr *hookError
	if !errors.As(err, &hookErr) || hookErr.line != 3 || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("error = %v, want line 3", err)
	}
}

func TestInlineArrayRefused(t *testing.T) {
	data := []byte("hooks = [{name = \"a\", type = \"post_agent\", command = \"true\"}]\n")
	original := append([]byte(nil), data...)
	_, err := addHooksBlock(data, testRenderedHooks(t, testHooksBinary))
	if err == nil || !strings.Contains(err.Error(), "[[hooks]]") || !strings.Contains(err.Error(), "inline array") {
		t.Fatalf("error = %v", err)
	}
	if !bytes.Equal(data, original) {
		t.Fatal("addHooksBlock modified its input")
	}
}

func TestInlineArrayWithBlockRefused(t *testing.T) {
	data := testConcat([]byte("hooks = [{name = \"a\", type = \"post_agent\", command = \"true\"}]\n"), testRenderedHooks(t, testHooksBinary))
	_, err := addHooksBlock(data, testRenderedHooks(t, testHooksBinary))
	if err == nil || !strings.Contains(err.Error(), "[[hooks]]") || !strings.Contains(err.Error(), "inline array") {
		t.Fatalf("error = %v", err)
	}
}

func TestNameCollisionRefused(t *testing.T) {
	userHook := []byte("[[hooks]]\nname = \"corral-pre-tool\"\ntype = \"pre_tool\"\ncommand = \"true\"\n")
	block := testRenderedHooks(t, testHooksBinary)
	for _, operation := range []struct {
		name string
		run  func() error
	}{
		{name: "check", run: func() error { _, err := checkHooks(userHook, block); return err }},
		{name: "add", run: func() error { _, err := addHooksBlock(userHook, block); return err }},
	} {
		t.Run(operation.name, func(t *testing.T) {
			err := operation.run()
			if err == nil || !strings.Contains(err.Error(), "corral-pre-tool") {
				t.Fatalf("error = %v", err)
			}
		})
	}

	withBlock := testConcat(userHook, []byte("\n"), block)
	if _, err := replaceHooksBlock(withBlock, block); err == nil || !strings.Contains(err.Error(), "corral-pre-tool") {
		t.Fatalf("replace error = %v", err)
	}
	removed, changed, err := removeHooksBlock(withBlock)
	if err != nil || !changed || !bytes.Equal(removed, userHook) {
		t.Fatalf("removal with an outside collision: bytes = %q, changed = %v, err = %v", removed, changed, err)
	}
}

func TestRemoveMissingAndTextAfterBlock(t *testing.T) {
	user := []byte("[[hooks]]\nname = \"user\"\ntype = \"pre_tool\"\ncommand = \"true\"\n")
	removed, changed, err := removeHooksBlock(user)
	if err != nil || changed || !bytes.Equal(removed, user) {
		t.Fatalf("missing removal: bytes = %q, changed = %v, err = %v", removed, changed, err)
	}

	block := testRenderedHooks(t, testHooksBinary)
	withBlock := testConcat(block, user)
	found, err := findHooksBlock(withBlock)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(withBlock[found.end:], user) {
		t.Fatal("text directly after the block was not preserved")
	}
	removed, changed, err = removeHooksBlock(withBlock)
	if err != nil || !changed || !bytes.Equal(removed, user) {
		t.Fatalf("removal before user hook: bytes = %q, changed = %v, err = %v", removed, changed, err)
	}

	after := []byte("[[hooks]]\nname = \"after\"\ntype = \"post_tool\"\ncommand = \"true\"\n")
	withBlock = testConcat(user, block, after)
	removed, changed, err = removeHooksBlock(withBlock)
	if err != nil || !changed || !bytes.Equal(removed, testConcat(user, after)) {
		t.Fatalf("removal between user hooks: bytes = %q, changed = %v, err = %v", removed, changed, err)
	}
}

func TestRenderRejectsUnsafeBinaryPath(t *testing.T) {
	if _, err := renderHooks("relative/corral"); err == nil || !strings.Contains(err.Error(), "must be absolute") {
		t.Fatalf("error = %v", err)
	}
}
