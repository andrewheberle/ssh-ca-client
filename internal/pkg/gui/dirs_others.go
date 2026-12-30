//go:build linux

package gui

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/andrewheberle/ssh-ca-client/internal/pkg/names"
)

// stateDir returns the directory for logs and the lock file. It follows the XDG
// Base Directory Specification, so is under $XDG_STATE_HOME or ~/.local/state.
func stateDir() (string, error) {
	// relative paths are invalid and must be ignored
	if dir := os.Getenv("XDG_STATE_HOME"); dir != "" && filepath.IsAbs(dir) {
		return validatedStatePath(filepath.Join(dir, names.AppName))
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("could not find home directory: %w", err)
	}

	return validatedStatePath(filepath.Join(home, ".local", "state", names.AppName))
}
