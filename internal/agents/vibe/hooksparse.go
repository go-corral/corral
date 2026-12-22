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
			without := slices.Concat(data[:block.start], data[block.end:])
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
	if block == nil {
		if err := checkHookForm(data); err != nil {
			return nil, err
		}
		return &hooksDocument{outside: complete}, nil
	}
	line := lineAt(data, block.start)
	without := slices.Concat(data[:block.start], data[block.end:])
	outside, err := parseTOML(without)
	if err != nil {
		return nil, fmt.Errorf("line %d: cannot remove the marked block safely: %w", line, err)
	}
	if err := checkHookForm(without); err != nil {
		return nil, err
	}
	blockRoot, err := parseTOML(data[block.start:block.end])
	if err != nil {
		return nil, fmt.Errorf("line %d: invalid TOML in marked block: %w", line, err)
	}
	// The text before the block parses only when the block is not inside a string or an array. The
	// complete file must then be the text outside the block, with the block's hooks in their place.
	before, beforeErr := parseTOML(data[:block.start])
	if beforeErr == nil {
		hooksBefore, _ := before["hooks"].([]any)
		hooks, _ := outside["hooks"].([]any)
		added, _ := blockRoot["hooks"].([]any)
		merged := maps.Clone(outside)
		if len(added) > 0 {
			merged["hooks"] = slices.Insert(slices.Clone(hooks), len(hooksBefore), added...)
		}
		if reflect.DeepEqual(complete, merged) {
			return &hooksDocument{outside: outside, block: block}, nil
		}
	}
	return nil, fmt.Errorf("line %d: marked block is inside a TOML string or array, or changes another TOML value", line)
}

func parseTOML(data []byte) (map[string]any, error) {
	root := map[string]any{}
	err := toml.Unmarshal(data, &root)
	return root, err
}

func checkHookForm(data []byte) error {
	if _, err := parseTOML(slices.Concat(data, []byte("\n[[hooks]]\n"))); err != nil {
		return errors.New("hooks must be written as [[hooks]] tables, not an inline array")
	}
	return nil
}

func (d *hooksDocument) validateOutsideCollisions() error {
	if names := corralHookNames(d.outside); len(names) > 0 {
		return fmt.Errorf("hook %q outside the marked block has a corral hook name", names[0])
	}
	return nil
}

// corralHookNames returns the names of corral's hooks that root defines.
func corralHookNames(root map[string]any) []string {
	hooks, _ := root["hooks"].([]any)
	var names []string
	for _, name := range hookNames() {
		if slices.ContainsFunc(hooks, func(h any) bool {
			hook, _ := h.(map[string]any)
			return hook["name"] == name
		}) {
			names = append(names, name)
		}
	}
	return names
}

func hooksTOMLError(err error) error {
	line := 1
	var decodeError *toml.DecodeError
	if errors.As(err, &decodeError) {
		line, _ = decodeError.Position()
	}
	return fmt.Errorf("line %d: invalid TOML: %w", line, err)
}
