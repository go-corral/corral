package spec

import (
	"fmt"
	"path/filepath"

	"github.com/go-corral/corral/internal/sandbox"
)

// GuardedCommand returns the shell command used by a registered corral hook.
func GuardedCommand(binaryPath, subcommand, message string) string {
	return `if [ -x "` + binaryPath + `" ]; then exec "` + binaryPath + `" ` + subcommand +
		`; elif [ -n "$` + sandbox.SandboxEnvVar + `" ]; then echo "` + message + `" >&2; exit 2; fi`
}

// ValidateBinaryPath rejects paths that are unsafe in a persisted hook command.
func ValidateBinaryPath(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("binary path %q must be absolute", path)
	}
	for _, r := range path {
		switch {
		case r == '"' || r == '$' || r == '`' || r == '\\':
			return fmt.Errorf("binary path %q contains %q, which is shell-active in the persisted hook command — install corral at a plain path and re-run sync", path, r)
		case r < 0x20 || r == 0x7f:
			return fmt.Errorf("binary path %q contains a control character — install corral at a plain path and re-run sync", path)
		}
	}
	return nil
}
