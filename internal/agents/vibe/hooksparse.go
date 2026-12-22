package vibe

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/pelletier/go-toml/v2"
)

func parseHooks(data []byte) (*hooksDocument, error) {
	block, markerErr := locateHooksBlock(data)
	complete, completeErr := parseTOML(data)
	if completeErr != nil {
		if block != nil {
			without := joinHooksBytes(data[:block.start], data[block.end:])
			if _, err := parseTOML(without); err == nil {
				if err := checkHookForm(without); err != nil {
					return nil, err
				}
			}
		}
		return nil, hooksTOMLError(completeErr)
	}
	if markerErr != nil {
		return nil, markerErr
	}
	doc := &hooksDocument{block: block}
	if block == nil {
		if err := checkHookForm(data); err != nil {
			return nil, err
		}
		doc.outside = complete
		return doc, nil
	}
	without := joinHooksBytes(data[:block.start], data[block.end:])
	outside, err := parseTOML(without)
	if err != nil {
		return nil, &hookError{line: block.begin + 1, cause: "cannot remove the marked block safely: " + err.Error()}
	}
	if err := checkHookForm(without); err != nil {
		return nil, err
	}
	blockRoot, err := parseTOML(block.text)
	if err != nil {
		return nil, &hookError{line: block.begin + 1, cause: "invalid TOML in marked block: " + err.Error()}
	}
	if !hooksLists(complete) || !hooksLists(blockRoot) {
		return nil, &hookError{cause: "hooks must be written as [[hooks]] tables, not an inline array"}
	}
	if !documentsEqual(complete, outside, blockRoot) {
		return nil, &hookError{line: block.begin + 1, cause: "marked block is inside a TOML string or changes another TOML value"}
	}
	doc.outside = outside
	return doc, nil
}

func parseTOML(data []byte) (map[string]any, error) {
	root := map[string]any{}
	err := toml.Unmarshal(data, &root)
	return root, err
}

func checkHookForm(data []byte) error {
	probe := joinHooksBytes(data, hooksNewline(data), []byte("# corral:begin\n[[hooks]]\n# corral:end\n"))
	if _, err := parseTOML(probe); err != nil {
		return &hookError{cause: "hooks must be written as [[hooks]] tables, not an inline array"}
	}
	return nil
}

func hooksLists(root map[string]any) bool {
	raw, ok := root["hooks"]
	if !ok {
		return true
	}
	_, ok = raw.([]any)
	return ok
}

func documentsEqual(complete, outside, block map[string]any) bool {
	a, b := maps.Clone(complete), maps.Clone(outside)
	delete(a, "hooks")
	delete(b, "hooks")
	if !reflect.DeepEqual(a, b) {
		return false
	}
	remaining := hookKeys(complete)
	// Managed hooks can move within the file; user hooks must keep their order.
	wantedKeys := hookKeys(block)
	slices.Sort(wantedKeys)
	for _, wanted := range wantedKeys {
		i := slices.Index(remaining, wanted)
		if i < 0 {
			return false
		}
		remaining = slices.Delete(remaining, i, i+1)
	}
	return slices.Equal(remaining, hookKeys(outside))
}

func hookKeys(root map[string]any) []string {
	hooks, _ := root["hooks"].([]any)
	keys := make([]string, len(hooks))
	for i, hook := range hooks {
		keys[i] = fmt.Sprintf("%#v", hook)
	}
	return keys
}

func (d *hooksDocument) validateOutsideCollisions() error {
	hooks, _ := d.outside["hooks"].([]any)
	for _, hook := range hooks {
		hook, _ := hook.(map[string]any)
		name, _ := hook["name"].(string)
		if isRegisteredHookName(name) {
			return &hookError{cause: fmt.Sprintf("hook %q outside the marked block has a corral hook name", name)}
		}
	}
	return nil
}

func hookNameCounts(root map[string]any) map[string]int {
	hooks, _ := root["hooks"].([]any)
	counts := make(map[string]int, len(hooks))
	for _, hook := range hooks {
		hook, _ := hook.(map[string]any)
		name, _ := hook["name"].(string)
		counts[name]++
	}
	return counts
}

func isRegisteredHookName(name string) bool {
	for _, definition := range hookDefinitions {
		if name == definition.name {
			return true
		}
	}
	return false
}

func hooksTOMLError(err error) error {
	line := 1
	var decodeError *toml.DecodeError
	if errors.As(err, &decodeError) {
		line, _ = decodeError.Position()
	}
	return &hookError{line: line, cause: fmt.Sprintf("invalid TOML: %v", err)}
}
