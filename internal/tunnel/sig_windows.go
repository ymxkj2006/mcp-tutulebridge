//go:build windows

package tunnel

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/tutulebridge/tutulebridge/internal/procutil"
)

// ngrokSignatureStatus returns the Authenticode status string
// (Valid, NotSigned, HashMismatch, ...) for display and checks.
func ngrokSignatureStatus(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ps := "(Get-AuthenticodeSignature -LiteralPath '" +
		strings.ReplaceAll(path, "'", "''") + "').Status"
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile",
		"-NonInteractive", "-Command", ps)
	procutil.Hide(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ngrok signature check failed: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// VerifyNgrokSignature checks ngrok.exe Authenticode status, like the
// old bridge did, before launching it as a public tunnel.
func VerifyNgrokSignature(path string) error {
	status, err := ngrokSignatureStatus(path)
	if err != nil {
		return err
	}
	if status != "Valid" {
		return fmt.Errorf("ngrok signature is not valid (%s); refusing to start", status)
	}
	return nil
}
