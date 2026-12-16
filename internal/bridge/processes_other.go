//go:build !windows

package bridge

import "fmt"

// listProcesses is Windows-only; the bridge itself only runs on Windows
// in the app, this stub keeps non-Windows builds compiling.
func (b *Bridge) listProcesses() (string, error) {
	return "", fmt.Errorf("list_processes 仅在 Windows 上支持")
}
