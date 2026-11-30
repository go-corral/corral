package policy

import (
	"path/filepath"
	"testing"

	"github.com/go-corral/corral/internal/alwaysblocked"
)

func TestClassifySensitiveCoversAlwaysBlockedEntries(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	for _, e := range alwaysblocked.Entries {
		dir := filepath.Join(home, filepath.FromSlash(e.Path[len("~/"):]))
		if got, ok := classifySensitive(dir); !ok || got != e.What {
			t.Errorf("classifySensitive(%q) = %q, %v; want %q", dir, got, ok, e.What)
		}
		file := filepath.Join(dir, "x")
		if got, ok := classifySensitive(file); !ok || got != "a path in "+e.What {
			t.Errorf("classifySensitive(%q) = %q, %v; want %q", file, got, ok, "a path in "+e.What)
		}
	}
}
