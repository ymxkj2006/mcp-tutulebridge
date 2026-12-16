package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type Settings struct {
	Version        int    `json:"version"`
	Root           string `json:"root"`
	Profile        string `json:"profile"`
	Port           int    `json:"port"`
	TailnetPort    int    `json:"tailnetPort"`
	PanelPort      int    `json:"panelPort"`
	TailnetEnabled bool   `json:"tailnetEnabled"`
	TimeoutSeconds int    `json:"timeoutSeconds"`
	TokenCipher    string `json:"tokenCipher,omitempty"`
	// Phase-2 public tunnels. Named-tunnel token is DPAPI-sealed on
	// Windows; panel shows it only on explicit local reveal.
	NamedDomain      string `json:"namedDomain,omitempty"`
	NamedTokenCipher string `json:"namedTokenCipher,omitempty"`
	NgrokDomain      string `json:"ngrokDomain,omitempty"`
	// Ngrok authtoken is DPAPI-sealed on Windows like the named
	// token; panel shows tail only, plaintext on explicit local reveal.
	NgrokTokenCipher  string `json:"ngrokTokenCipher,omitempty"`
	NgrokPath         string `json:"ngrokPath,omitempty"`
	PublicPowerUnlock bool   `json:"publicPowerUnlock,omitempty"`
	CloudflaredPath   string `json:"cloudflaredPath,omitempty"`
}

func Defaults() Settings {
	return Settings{Version: 1, Profile: "standard", Port: 49271, TailnetPort: 49272,
		PanelPort: 49273, TailnetEnabled: false, TimeoutSeconds: 60}
}

// Dir returns the per-user config directory, creating it if needed.
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "tutulebridge")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	// Migrate pre-rename config (tailbridge) once, keeping root,
	// ports, profile and sealed token.
	dst := filepath.Join(dir, "settings.json")
	if _, err := os.Stat(dst); errors.Is(err, os.ErrNotExist) {
		src := filepath.Join(base, "tailbridge", "settings.json")
		if raw, err := os.ReadFile(src); err == nil && len(raw) <= 65536 {
			_ = AtomicWrite(dst, raw, 0600)
		}
	}
	return dir, nil
}

func File() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "settings.json"), nil
}

func Load(file string) (Settings, error) {
	s := Defaults()
	raw, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if len(raw) > 65536 {
		return s, fmt.Errorf("settings file too large")
	}
	d := json.NewDecoder(strings.NewReader(strings.TrimPrefix(string(raw), "\ufeff")))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return Defaults(), fmt.Errorf("settings file cannot be parsed; original kept: %w", err)
	}
	if s.Version != 1 || s.TimeoutSeconds < 1 || s.TimeoutSeconds > 300 ||
		s.Port < 0 || s.Port > 65535 || s.TailnetPort < 0 || s.TailnetPort > 65535 ||
		s.PanelPort < 0 || s.PanelPort > 65535 {
		return Defaults(), fmt.Errorf("settings version or values invalid; original kept")
	}
	// Migrate phase-1 default ports so tutulebridge can run beside
	// other bridges that use 48271/48272/48273.
	if s.Port == 48271 {
		s.Port = 49271
	}
	if s.TailnetPort == 48272 {
		s.TailnetPort = 49272
	}
	if s.PanelPort == 48273 {
		s.PanelPort = 49273
	}
	switch s.Profile {
	case "readonly", "standard", "power":
	default:
		s.Profile = "standard"
	}
	return s, nil
}

func Save(file string, s Settings) error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWrite(file, append(raw, '\n'), 0600)
}

func AtomicWrite(file string, b []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(file), ".tutulebridge-*.tmp")
	if err != nil {
		return err
	}
	p := f.Name()
	defer os.Remove(p)
	if err = f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(p, file)
}

func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// EnsureToken returns the bridge token, generating and persisting one if
// needed. On Windows it is DPAPI-sealed in settings; elsewhere it lives in
// a 0600 token file next to settings.
func EnsureToken(file string, s *Settings) (string, error) {
	if runtime.GOOS == "windows" {
		if s.TokenCipher != "" {
			tok, err := unseal(s.TokenCipher)
			if err == nil && len(tok) >= 32 {
				return tok, nil
			}
		}
		tok, err := GenerateToken()
		if err != nil {
			return "", err
		}
		cipher, err := seal(tok)
		if err != nil {
			return "", err
		}
		s.TokenCipher = cipher
		if err := Save(file, *s); err != nil {
			return "", err
		}
		return tok, nil
	}
	tokenFile := filepath.Join(filepath.Dir(file), "token.txt")
	if raw, err := os.ReadFile(tokenFile); err == nil {
		tok := strings.TrimSpace(string(raw))
		if len(tok) >= 32 {
			return tok, nil
		}
	}
	tok, err := GenerateToken()
	if err != nil {
		return "", err
	}
	if err := AtomicWrite(tokenFile, []byte(tok+"\n"), 0600); err != nil {
		return "", err
	}
	return tok, nil
}

// SealSecret/UnsealSecret expose DPAPI sealing for tunnel tokens.
func SealSecret(v string) (string, error)   { return seal(v) }
func UnsealSecret(v string) (string, error) { return unseal(v) }
