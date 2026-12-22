package vibe

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
)

const (
	hooksBeginMarker  = "# corral:begin"
	hooksEndMarker    = "# corral:end"
	hookBinaryMessage = "corral: policy hook binary missing inside the sandbox - refusing (reinstall corral, then run 'corral sync vibe')"
	utf8BOM           = "\xef\xbb\xbf"
)

type hookState string

const (
	hookStateCurrent hookState = "current"
	hookStateStale   hookState = "stale"
	hookStateMissing hookState = "missing"
	hookStateInvalid hookState = "invalid"
)

// hooksBlock is the byte range of the marked lines.
type hooksBlock struct{ start, end int }

type hooksDocument struct {
	outside map[string]any
	block   *hooksBlock
}

func locateHooksBlock(data []byte) (*hooksBlock, error) {
	// Compiled here because each hook process loads this package. Group 1 is set for a begin marker.
	markers := regexp.MustCompile(`(?m)^(?:`+utf8BOM+`)?[ \t]*(?:(`+hooksBeginMarker+`)(?:[ \t\r].*)?|`+hooksEndMarker+`[ \t\r]*)$\n?`).FindAllSubmatchIndex(data, -1)
	if len(markers) == 0 {
		return nil, nil
	}
	if len(markers) != 2 || markers[0][2] < 0 || markers[1][2] >= 0 {
		bad := markers[min(1, len(markers)-1)]
		return nil, fmt.Errorf("line %d: corral block must have one begin marker before one end marker", lineAt(data, bad[0]))
	}
	start := markers[0][0]
	if bytes.HasPrefix(data[start:], []byte(utf8BOM)) {
		start += len(utf8BOM)
	}
	return &hooksBlock{start: start, end: markers[1][1]}, nil
}

func lineAt(data []byte, offset int) int { return bytes.Count(data[:offset], []byte("\n")) + 1 }

// setHooksBlock puts block in the place of the marked block, or after the data when there is none.
func setHooksBlock(data, block []byte) ([]byte, error) {
	doc, err := parseHooks(data)
	if err != nil {
		return nil, err
	}
	if err := doc.validateOutsideCollisions(); err != nil {
		return nil, err
	}
	out := block
	switch {
	case doc.block != nil:
		out = slices.Concat(data[:doc.block.start], block, data[doc.block.end:])
	case len(data) > 0:
		out = slices.Concat(data, []byte("\n"), block)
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
	prefix, suffix := data[:doc.block.start], data[doc.block.end:]
	// The line break before the block goes too when it ends an empty line, or when the block ends
	// the file.
	if rest, ok := bytes.CutSuffix(prefix, []byte("\n")); ok {
		rest = bytes.TrimSuffix(rest, []byte("\r"))
		if len(suffix) == 0 || len(rest) == 0 || rest[len(rest)-1] == '\n' {
			prefix = rest
		}
	}
	out := slices.Concat(prefix, suffix)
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
	actual := bytes.ReplaceAll(data[doc.block.start:doc.block.end], []byte("\r\n"), []byte("\n"))
	if bytes.Equal(actual, expected) {
		return hookStateCurrent, nil
	}
	return hookStateStale, nil
}
