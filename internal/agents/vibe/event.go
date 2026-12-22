package vibe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/go-corral/corral/internal/pathutil"
)

// The names of Vibe's hook events.
const (
	EventPreTool      = "pre_tool"
	EventPostTool     = "post_tool"
	EventPreAgent     = "pre_agent"
	EventSessionStart = "session_start"
)

const (
	bashTool  = "file_system.bash"
	startTool = "process.start"
)

// fileTools maps Vibe's file tools to the names the policy rules use. The output of these tools
// is not scanned.
var fileTools = map[string]string{
	"file_system.read_file":      "Read",
	"file_system.write_file":     "Write",
	"file_system.edit":           "Edit",
	"file_system.search_replace": "Edit",
}

// policyEvent is the part of a Claude Code hook event that the policy reads.
type policyEvent struct {
	SessionID     string            `json:"session_id"`
	Cwd           string            `json:"cwd"`
	HookEventName string            `json:"hook_event_name"`
	ToolName      string            `json:"tool_name,omitempty"`
	ToolInput     json.RawMessage   `json:"tool_input,omitempty"`
	ToolResponse  []json.RawMessage `json:"tool_response,omitempty"`
	Prompt        string            `json:"prompt,omitempty"`
}

// DecodePreTool translates a pre_tool event into a PreToolUse event. home is the directory that
// Vibe puts in place of ~. evalSymlinks has the semantics of filepath.EvalSymlinks.
func DecodePreTool(data []byte, home string, evalSymlinks func(string) (string, error)) ([]byte, error) {
	in, ev, err := decodeEvent(data, EventPreTool, "PreToolUse")
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(ev.Cwd) || !filepath.IsAbs(home) {
		return nil, errors.New("the session directory or the home directory is not an absolute path")
	}
	tool, err := in.text("tool_name")
	if err != nil {
		return nil, err
	}
	args, err := decodeObject(in["tool_input"])
	if err != nil {
		return nil, fmt.Errorf("tool_input: %w", err)
	}
	paths := pathResolver{cwd: ev.Cwd, home: home, eval: evalSymlinks}
	switch {
	case fileTools[tool] != "":
		err = paths.mapFile(tool, args)
	case tool == bashTool || tool == startTool:
		if err = checkCommand(args); err == nil && tool == startTool {
			ev.Cwd, err = paths.processDir(args)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", tool, err)
	}
	ev.ToolName = policyToolName(tool)
	if ev.ToolInput, err = marshalJSON(args); err != nil {
		return nil, err
	}
	return marshalJSON(ev)
}

// DecodePostTool translates a post_tool event into a PostToolUse event. scan is false, and event
// is nil, for a tool whose output is not scanned.
func DecodePostTool(data []byte) (event []byte, scan bool, err error) {
	in, ev, err := decodeEvent(data, EventPostTool, "PostToolUse")
	if err != nil {
		return nil, true, err
	}
	tool, err := in.text("tool_name")
	if err != nil {
		return nil, true, err
	}
	if fileTools[tool] != "" {
		return nil, false, nil
	}
	if _, err := in.text("tool_output_text"); err != nil {
		return nil, true, err
	}
	output, ok := in["tool_output"]
	if !ok {
		return nil, true, errors.New("tool_output is missing")
	}
	ev.ToolName = policyToolName(tool)
	ev.ToolResponse = []json.RawMessage{in["tool_output_text"]}
	if string(output) != "null" {
		ev.ToolResponse = append(ev.ToolResponse, output)
	}
	event, err = marshalJSON(ev)
	return event, true, err
}

// DecodePreAgent translates a pre_agent event into a UserPromptSubmit event. inputKind is "user"
// for a prompt that a person sent, and "context" for any other input.
func DecodePreAgent(data []byte) (event []byte, inputKind string, err error) {
	in, ev, err := decodeEvent(data, EventPreAgent, "UserPromptSubmit")
	if err != nil {
		return nil, "", err
	}
	if inputKind, err = in.text("input_kind"); err != nil {
		return nil, "", err
	}
	if inputKind != "user" && inputKind != "context" {
		return nil, "", errors.New("input_kind has an unknown value")
	}
	if ev.Prompt, err = in.text("prompt"); err != nil {
		return nil, "", err
	}
	event, err = marshalJSON(ev)
	return event, inputKind, err
}

func decodeEvent(data []byte, vibeName, policyName string) (jsonObject, policyEvent, error) {
	ev := policyEvent{HookEventName: policyName}
	in, err := decodeObject(data)
	if err != nil {
		return nil, ev, fmt.Errorf("hook event: %w", err)
	}
	name, err := in.text("hook_event_name")
	if err != nil {
		return nil, ev, err
	}
	if name != vibeName {
		return nil, ev, fmt.Errorf("hook_event_name is not %s", vibeName)
	}
	if ev.SessionID, err = in.text("session_id"); err != nil {
		return nil, ev, err
	}
	ev.Cwd, err = in.text("cwd")
	return in, ev, err
}

// policyToolName gives an MCP tool of a server, a connector, or a plugin the mcp__ prefix that
// the policy rules look for. A tool without a counterpart keeps its name.
func policyToolName(tool string) string {
	if tool == bashTool || tool == startTool {
		return "Bash"
	}
	if name := fileTools[tool]; name != "" {
		return name
	}
	group, name, ok := strings.Cut(tool, ".")
	if ok && (strings.HasPrefix(group, "mcp_") || strings.HasPrefix(group, "connector_") || strings.HasPrefix(group, "plugin_")) {
		return "mcp__" + strings.TrimPrefix(group, "mcp_") + "__" + name
	}
	return tool
}

// checkCommand refuses a second spelling of the command key: Vibe runs "command", and the policy
// reads the key without case.
func checkCommand(args jsonObject) error {
	command, err := args.text("command")
	if err != nil {
		return err
	}
	if command == "" {
		return errors.New("command is empty")
	}
	for key := range args {
		if key != "command" && strings.EqualFold(key, "command") {
			return errors.New("command occurs in two spellings")
		}
	}
	return nil
}

// pathResolver finds the path that Vibe opens for an argument.
type pathResolver struct {
	cwd, home string
	eval      func(string) (string, error)
}

// mapFile replaces the path argument with the absolute path as file_path.
func (r pathResolver) mapFile(tool string, args jsonObject) error {
	key := "file_path"
	if _, ok := args["path"]; ok {
		if _, both := args[key]; both {
			return errors.New("path and file_path are both set")
		}
		key = "path"
	}
	raw, err := args.text(key)
	if err != nil {
		return err
	}
	if fileTools[tool] == "Edit" {
		raw = strings.TrimSpace(raw)
	}
	// Vibe trims the path in some approval modes only, and the event does not show the mode.
	if raw == "" || raw != trimPython(raw) {
		return fmt.Errorf("%s is empty or has whitespace around it", key)
	}
	path, err := r.absolute(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	if i := strings.LastIndex(path+"/", "/../"); i >= 0 {
		end := i + len("/..")
		dir, err := r.physical(path[:end])
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		path = strings.TrimSuffix(dir, "/") + path[end:]
		if path == "" {
			path = "/"
		}
	}
	delete(args, "path")
	args["file_path"], err = marshalJSON(path)
	return err
}

// processDir returns the directory in which process.start runs the command.
func (r pathResolver) processDir(args jsonObject) (string, error) {
	if _, ok := args["cwd"]; !ok {
		return r.cwd, nil
	}
	raw, err := args.text("cwd")
	if err != nil {
		return "", err
	}
	dir, err := r.absolute(trimPython(raw))
	if err == nil {
		dir, err = r.physical(dir)
	}
	if err != nil {
		return "", fmt.Errorf("cwd: %w", err)
	}
	return dir, nil
}

// absolute expands ~ and joins a relative path to the session directory. It keeps each ".."
// segment, because Vibe follows a symlink before it.
func (r pathResolver) absolute(p string) (string, error) {
	// Python's Path drops these segments before it expands ~.
	for strings.HasPrefix(p, "./") {
		p = strings.TrimLeft(p[2:], "/")
	}
	if strings.HasPrefix(p, "~") {
		name, rest, _ := strings.Cut(p, "/")
		if name != "~" {
			return "", errors.New("the home directory of a named user is not supported")
		}
		return strings.TrimSuffix(r.home, "/") + "/" + rest, nil
	}
	if filepath.IsAbs(p) {
		return p, nil
	}
	return strings.TrimSuffix(r.cwd, "/") + "/" + p, nil
}

// physical resolves an absolute path as Python's Path.resolve does: segment by segment, so ".."
// after a symlink is the parent of its target. A missing segment stays as written.
func (r pathResolver) physical(p string) (string, error) {
	cur := "/"
	for seg := range strings.SplitSeq(p, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, seg)
		resolved, err := r.eval(next)
		if err != nil {
			// For a dangling symlink, the error names the missing target and not a part of next.
			var missing *fs.PathError
			if !errors.Is(err, fs.ErrNotExist) || !errors.As(err, &missing) || !pathutil.AtOrUnder(next, missing.Path) {
				return "", errors.New("cannot resolve a symlink or a directory in the path")
			}
			resolved = next
		}
		cur = resolved
	}
	return cur, nil
}

// trimPython trims as Python's str.strip, which also removes U+001C to U+001F.
func trimPython(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
	})
}

// jsonObject keeps the exact key names. A struct would match them without case.
type jsonObject map[string]json.RawMessage

func decodeObject(data []byte) (jsonObject, error) {
	var o jsonObject
	if err := json.Unmarshal(data, &o); err != nil || o == nil {
		return nil, errors.New("not a JSON object")
	}
	return o, nil
}

func (o jsonObject) text(key string) (string, error) {
	var s *string
	if err := json.Unmarshal(o[key], &s); err != nil || s == nil {
		return "", fmt.Errorf("%s is missing or is not a string", key)
	}
	return *s, nil
}

// marshalJSON keeps <, >, and & as they are, because the policy scans the raw bytes.
func marshalJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(b.Bytes()), nil
}
