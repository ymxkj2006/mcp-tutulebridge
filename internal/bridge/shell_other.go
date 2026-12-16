//go:build !windows

package bridge

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

func isLink(info os.FileInfo) bool {
	return info.Mode()&os.ModeSymlink != 0
}

func shellCmd(ctx context.Context, command, root string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Dir = root
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

func runShell(ctx context.Context, command, root string) (string, error) {
	cmd := shellCmd(ctx, command, root)
	out, err := cmd.CombinedOutput()
	text := strings.TrimRight(string(out), "\r\n")
	if ctx.Err() != nil {
		return text, fmt.Errorf("command timed out or was cancelled")
	}
	if err != nil {
		if text != "" {
			return text, fmt.Errorf("exit %d", exitCodeOf(cmd))
		}
		return "", err
	}
	return text, nil
}

func startShell(ctx context.Context, command, root string, stdout, stderr io.Writer) (*exec.Cmd, error) {
	cmd := shellCmd(ctx, command, root)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func killTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

func exitCodeOf(cmd *exec.Cmd) int {
	if cmd.ProcessState != nil {
		return cmd.ProcessState.ExitCode()
	}
	return -1
}
