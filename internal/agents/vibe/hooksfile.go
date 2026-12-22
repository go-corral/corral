package vibe

import (
	"bytes"
	"fmt"
)

const (
	hooksBeginMarker  = "# corral:begin"
	hooksEndMarker    = "# corral:end"
	hookBinaryMessage = "corral: policy hook binary missing inside the sandbox - refusing (reinstall corral, then run 'corral sync vibe')"
)

type hookState string

const (
	hookStateCurrent hookState = "current"
	hookStateStale   hookState = "stale"
	hookStateMissing hookState = "missing"
	hookStateInvalid hookState = "invalid"
)

type hookError struct {
	line  int
	cause string
}

func (e *hookError) Error() string {
	if e.line > 0 {
		return fmt.Sprintf("line %d: %s", e.line, e.cause)
	}
	return e.cause
}

type hooksLine struct{ start, contentEnd, end int }
type hooksBlock struct {
	start, end, begin int
	text              []byte
	lines             []hooksLine
}
type hooksDocument struct {
	outside map[string]any
	block   *hooksBlock
}
type marker struct {
	begin bool
	line  int
}

func locateHooksBlock(data []byte) (*hooksBlock, error) {
	var lines []hooksLine
	var markers []marker
	offset := 0
	for _, raw := range bytes.SplitAfter(data, []byte("\n")) {
		if len(raw) == 0 {
			continue
		}
		line := hooksLine{start: offset, contentEnd: offset + len(bytes.TrimRight(raw, "\r\n")), end: offset + len(raw)}
		lines = append(lines, line)
		text := bytes.TrimSpace(raw)
		if isBeginMarker(text) {
			markers = append(markers, marker{begin: true, line: len(lines) - 1})
		} else if bytes.Equal(text, []byte(hooksEndMarker)) {
			markers = append(markers, marker{line: len(lines) - 1})
		}
		offset += len(raw)
	}
	if len(markers) == 0 {
		return nil, nil
	}
	if len(markers) != 2 || !markers[0].begin || markers[1].begin {
		line := markers[0].line
		if len(markers) > 1 {
			line = markers[1].line
		}
		return nil, &hookError{line: line + 1, cause: "corral block must have one begin marker before one end marker"}
	}
	begin, end := markers[0].line, markers[1].line
	return &hooksBlock{start: lines[begin].start, end: lines[end].end, text: data[lines[begin].start:lines[end].end], lines: lines, begin: begin}, nil
}

func findHooksBlock(data []byte) (*hooksBlock, error) {
	doc, err := parseHooks(data)
	if err != nil || doc.block == nil {
		return nil, err
	}
	block := *doc.block
	block.text = append([]byte(nil), block.text...)
	return &block, nil
}

func isBeginMarker(text []byte) bool {
	if !bytes.HasPrefix(text, []byte(hooksBeginMarker)) {
		return false
	}
	rest := text[len(hooksBeginMarker):]
	return len(rest) == 0 || rest[0] == ' ' || rest[0] == '\t'
}

func addHooksBlock(data, block []byte) ([]byte, error) { return editHooksBlock(data, block, false) }
func replaceHooksBlock(data, block []byte) ([]byte, error) {
	return editHooksBlock(data, block, true)
}

func editHooksBlock(data, block []byte, replace bool) ([]byte, error) {
	doc, err := parseHooks(data)
	if err != nil {
		return nil, err
	}
	if (doc.block == nil) == replace {
		return nil, &hookError{cause: "corral block has the wrong state for this edit"}
	}
	if err := doc.validateOutsideCollisions(); err != nil {
		return nil, err
	}
	block, err = prepareHooksBlock(block, hooksNewline(data))
	if err != nil {
		return nil, err
	}
	var out []byte
	if replace {
		suffix := data[doc.block.end:]
		if len(suffix) > 0 && !hooksEndsLine(block) && !hooksStartsLine(suffix) {
			block = joinHooksBytes(block, hooksNewline(data))
		}
		out = joinHooksBytes(data[:doc.block.start], block, suffix)
	} else if len(data) > 0 {
		out = joinHooksBytes(data, hooksNewline(data), block)
	} else {
		out = block
	}
	if _, err := parseHooks(out); err != nil {
		return nil, err
	}
	return out, nil
}

func removeHooksBlock(data []byte) ([]byte, bool, error) {
	doc, err := parseHooks(data)
	if err != nil {
		return nil, false, err
	}
	if doc.block == nil {
		return data, false, nil
	}
	block := doc.block
	removeStart, suffix := block.start, data[block.end:]
	if block.begin > 0 {
		previous := block.lines[block.begin-1]
		if previous.contentEnd == previous.start {
			removeStart = previous.start
		} else if len(suffix) == 0 && previous.end > previous.contentEnd {
			removeStart = previous.contentEnd
		}
	}
	prefix := data[:removeStart]
	if len(prefix) > 0 && len(suffix) > 0 && !hooksEndsLine(prefix) && !hooksStartsLine(suffix) {
		prefix = joinHooksBytes(prefix, hooksNewline(data))
	}
	out := joinHooksBytes(prefix, suffix)
	if _, err := parseHooks(out); err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func checkHooks(data, expected []byte) (hookState, error) {
	doc, err := parseHooks(data)
	if err != nil {
		return hookStateInvalid, err
	}
	if err := doc.validateOutsideCollisions(); err != nil {
		return hookStateInvalid, err
	}
	if doc.block == nil {
		return hookStateMissing, nil
	}
	expected, err = prepareHooksBlock(expected, hooksNewline(data))
	if err != nil {
		return hookStateInvalid, err
	}
	if bytes.Equal(doc.block.text, expected) {
		return hookStateCurrent, nil
	}
	return hookStateStale, nil
}

func prepareHooksBlock(block, newline []byte) ([]byte, error) {
	block = normalizeHooksNewlines(block, newline)
	found, err := locateHooksBlock(block)
	if err != nil || found == nil || found.start != 0 || found.end != len(block) {
		return nil, &hookError{cause: "block must contain exactly one complete marked block"}
	}
	return block, nil
}

func normalizeHooksNewlines(block, newline []byte) []byte {
	block = bytes.ReplaceAll(block, []byte("\r\n"), []byte("\n"))
	if bytes.Equal(newline, []byte("\r\n")) {
		block = bytes.ReplaceAll(block, []byte("\n"), []byte("\r\n"))
	}
	return block
}

func hooksNewline(data []byte) []byte {
	if bytes.Contains(data, []byte("\r\n")) {
		return []byte("\r\n")
	}
	return []byte("\n")
}

func hooksEndsLine(data []byte) bool { return len(data) > 0 && data[len(data)-1] == '\n' }
func hooksStartsLine(data []byte) bool {
	return len(data) > 0 && (data[0] == '\n' || len(data) > 1 && data[0] == '\r' && data[1] == '\n')
}

func joinHooksBytes(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
