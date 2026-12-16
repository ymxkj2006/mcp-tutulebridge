//go:build !windows

package procutil

import "os/exec"

func Hide(cmd *exec.Cmd) {}
