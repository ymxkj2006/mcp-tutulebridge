package tunnel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommandUnknownMode(t *testing.T) {
	if _, _, err := Command(Mode("bogus"), "http://127.0.0.1:1", StartOptions{}); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestCommandNamedNeedsDomain(t *testing.T) {
	// Either cloudflared missing or domain missing: both are errors
	// with actionable text, never a silent success.
	if _, _, err := Command(Named, "http://127.0.0.1:1", StartOptions{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestCommandNgrokCustomPath(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "ngrok.exe")
	if err := os.WriteFile(fake, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	bin, args, err := Command(Ngrok, "http://127.0.0.1:49271",
		StartOptions{Domain: "x.ngrok-free.dev", NgrokPath: fake, NgrokToken: "sekret-token-value"})
	if err != nil {
		t.Fatal(err)
	}
	if bin != fake {
		t.Fatalf("bin %q want custom path", bin)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "sekret") {
		t.Fatal("authtoken must not appear in argv")
	}
	if !strings.Contains(joined, "--url=https://x.ngrok-free.dev") {
		t.Fatalf("args %v", args)
	}
	if _, _, err := Command(Ngrok, "http://127.0.0.1:1",
		StartOptions{Domain: "x.ngrok-free.dev", NgrokPath: filepath.Join(dir, "missing.exe")}); err == nil {
		t.Fatal("missing custom ngrok path accepted")
	}
	if _, _, err := Command(Ngrok, "http://127.0.0.1:1",
		StartOptions{NgrokPath: fake}); err == nil {
		t.Fatal("ngrok without domain accepted")
	}
}

func TestRedactSecrets(t *testing.T) {
	out := redactSecrets("auth failed token=abc123 NGROK_AUTHTOKEN=abc123 authtoken: abc123 other",
		[]string{"abc123"})
	if strings.Contains(out, "abc123") {
		t.Fatalf("secret leaked: %q", out)
	}
	out = redactSecrets("NGROK_AUTHTOKEN=unknownvalue rest", nil)
	if strings.Contains(out, "unknownvalue") {
		t.Fatalf("assignment leaked: %q", out)
	}
}

func TestEnvWithReplacesInherited(t *testing.T) {
	t.Setenv("NGROK_AUTHTOKEN", "old-value")
	env := envWith("NGROK_AUTHTOKEN", "new-value")
	n := 0
	for _, e := range env {
		if strings.HasPrefix(strings.ToUpper(e), "NGROK_AUTHTOKEN=") {
			n++
			if e != "NGROK_AUTHTOKEN=new-value" {
				t.Fatalf("env entry %q", e)
			}
		}
	}
	if n != 1 {
		t.Fatalf("NGROK_AUTHTOKEN entries %d", n)
	}
}
