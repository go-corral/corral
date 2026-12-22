package vibe

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-corral/corral/internal/agents/spec"
)

func (a agent) Sync(in spec.SyncInput) (spec.SyncReport, error) {
	path := a.syncPath(in)
	before, err := os.ReadFile(path)
	absent := errors.Is(err, fs.ErrNotExist)
	if err != nil && !absent {
		return spec.SyncReport{}, fmt.Errorf("read %s: %w", path, err)
	}
	if absent {
		before = nil
	}
	if in.Remove {
		return a.removeSync(in, path, before, absent)
	}
	expected, err := renderHooks(in.BinaryPath)
	if err != nil {
		return spec.SyncReport{}, fmt.Errorf("%s: %w", path, err)
	}
	state, err := checkHooks(before, expected)
	if err != nil {
		return spec.SyncReport{}, fmt.Errorf("%s: %w", path, err)
	}
	if state == hookStateCurrent {
		message := path + " already up to date"
		if in.DryRun {
			message += " — no changes"
		}
		return spec.SyncReport{Messages: []string{message}}, nil
	}
	var after []byte
	verb := "registered"
	if state == hookStateStale {
		after, err = replaceHooksBlock(before, expected)
		verb = "updated"
	} else {
		after, err = addHooksBlock(before, expected)
	}
	if err != nil {
		return spec.SyncReport{}, fmt.Errorf("%s: %w", path, err)
	}
	state, err = checkHooks(after, expected)
	if err != nil {
		return spec.SyncReport{}, fmt.Errorf("%s: %w", path, err)
	}
	if state != hookStateCurrent {
		return spec.SyncReport{}, fmt.Errorf("%s: rendered hooks are not current", path)
	}
	if !in.DryRun {
		if err := writeHooksFile(path, after); err != nil {
			return spec.SyncReport{}, err
		}
	}
	return changeReport(path, before, after, in.DryRun, verb, false), nil
}

func (a agent) removeSync(in spec.SyncInput, path string, before []byte, absent bool) (spec.SyncReport, error) {
	after, changed, err := removeHooksBlock(before)
	if err != nil {
		return spec.SyncReport{}, fmt.Errorf("%s: %w", path, err)
	}
	if !changed {
		message := "no corral hooks in " + path + " — nothing to remove"
		if absent {
			message = path + " not present — nothing to remove"
		}
		return spec.SyncReport{Messages: []string{message}}, nil
	}
	if !in.DryRun {
		if len(bytes.TrimSpace(after)) == 0 {
			err = removeHooksFile(path)
		} else {
			err = writeHooksFile(path, after)
		}
		if err != nil {
			return spec.SyncReport{}, fmt.Errorf("remove %s: %w", path, err)
		}
	}
	return changeReport(path, before, after, in.DryRun, "removed", true), nil
}

func (a agent) syncPath(in spec.SyncInput) string {
	if in.SettingsPath != "" {
		return in.SettingsPath
	}
	return filepath.Join(a.ConfigDir(in.Home, in.Host), "hooks.toml")
}

func writeHooksFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	if err := spec.AtomicWrite(path, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func removeHooksFile(path string) error {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func changeReport(path string, before, after []byte, dryRun bool, verb string, remove bool) spec.SyncReport {
	head := "updated " + path
	if dryRun {
		head = path + " would change (dry-run, not written)"
	}
	to := "after sync"
	if remove {
		to = "after removal"
	}
	return spec.SyncReport{
		Messages: []string{fmt.Sprintf("%s — %s hooks: %s:", head, verb, strings.Join(hookNames(), ", "))},
		Diff: &spec.SyncDiff{
			Before: before, After: after,
			FromLabel: path + " (current)", ToLabel: path + " (" + to + ")",
		},
		Changed: true,
	}
}

func hookNames() []string {
	names := make([]string, len(hookDefinitions))
	for i, definition := range hookDefinitions {
		names[i] = definition.name
	}
	return names
}
