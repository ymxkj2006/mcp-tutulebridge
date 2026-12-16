package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSettingsRoundTrip(t *testing.T) {
	file := filepath.Join(t.TempDir(), "settings.json")
	s := Defaults()
	if s.Profile != "standard" || s.TailnetEnabled {
		t.Fatal("defaults must be standard + tailnet off")
	}
	s.Root = t.TempDir()
	if err := Save(file, s); err != nil {
		t.Fatal(err)
	}
	got, err := Load(file)
	if err != nil || got.Root != s.Root {
		t.Fatalf("%v %+v", err, got)
	}
	os.WriteFile(file, []byte("{broken"), 0600)
	if _, err := Load(file); err == nil {
		t.Fatal("broken settings accepted")
	}
}

func TestGenerateToken(t *testing.T) {
	a, err := GenerateToken()
	if err != nil || len(a) != 64 {
		t.Fatalf("%v %q", err, a)
	}
	b, _ := GenerateToken()
	if a == b {
		t.Fatal("tokens repeat")
	}
}
