package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProfileTiers(t *testing.T) {
	if err := Allowed(Readonly, "read_file", ""); err != nil {
		t.Fatal(err)
	}
	if err := Allowed(Readonly, "write_file", ""); err == nil {
		t.Fatal("readonly write allowed")
	}
	if err := Allowed(Standard, "write_file", ""); err != nil {
		t.Fatal(err)
	}
	if err := Allowed(Standard, "run_job", ""); err == nil {
		t.Fatal("standard run_job allowed")
	}
	if err := Allowed(Power, "run_job", ""); err != nil {
		t.Fatal(err)
	}
	if err := Allowed(Standard, "run_command", "git status"); err != nil {
		t.Fatal(err)
	}
	if err := Allowed(Standard, "run_command", "git status; rm -rf ."); err == nil {
		t.Fatal("chaining allowed")
	}
	if err := Allowed(Standard, "run_command", "powershell -c whoami"); err == nil {
		t.Fatal("non-allowlist allowed")
	}
	if err := Allowed(Power, "run_command", "anything goes; here"); err != nil {
		t.Fatal(err)
	}
	if len(VisibleTools(Readonly)) != 6 || len(VisibleTools(Standard)) != 9 || len(VisibleTools(Power)) != 13 {
		t.Fatalf("visible counts %d %d %d", len(VisibleTools(Readonly)), len(VisibleTools(Standard)), len(VisibleTools(Power)))
	}
}

func TestSensitiveAndRedact(t *testing.T) {
	for _, n := range []string{".env", ".ssh", "id_rsa", "auth.json", "x.pem", "token-abc", ".tutulebridge-checkpoints"} {
		if !SensitiveName(n) {
			t.Fatal(n)
		}
	}
	if SensitiveName("main.go") {
		t.Fatal("main.go blocked")
	}
	out := Redact("Authorization: Bearer abcdefgh12345678 api_key=supersecretvalue")
	if strings.Contains(out, "abcdefgh") || strings.Contains(out, "supersecret") {
		t.Fatal(out)
	}
}

func TestCheckpointRollback(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "a.txt")
	os.WriteFile(path, []byte("v1"), 0600)
	cp := &Checkpoints{Root: root, Keep: 50}
	if err := cp.Snapshot("a.txt"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte("v2"), 0600)
	list, err := cp.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	if _, err := cp.Rollback(list[0].ID); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != "v1" {
		t.Fatal(string(raw))
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(0.001, 2, 10)
	now := time.Now()
	l.now = func() time.Time { return now }
	r1, ok1 := l.Acquire("1.2.3.4")
	_, ok2 := l.Acquire("1.2.3.4")
	_, ok3 := l.Acquire("1.2.3.4")
	if !ok1 || !ok2 || ok3 {
		t.Fatalf("%v %v %v", ok1, ok2, ok3)
	}
	r1()
	// concurrency cap
	l2 := NewLimiter(1000, 1000, 1)
	_, a := l2.Acquire("x")
	_, b := l2.Acquire("x")
	if !a || b {
		t.Fatalf("%v %v", a, b)
	}
}
