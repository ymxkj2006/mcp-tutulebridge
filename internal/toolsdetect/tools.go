package toolsdetect

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/tutulebridge/tutulebridge/internal/procutil"
	"strings"
	"sync"
	"time"
)

// Tool is the install state of one external tunnel program.
type Tool struct {
	Name        string `json:"name"`
	Installed   bool   `json:"installed"`
	Path        string `json:"path,omitempty"`
	Version     string `json:"version,omitempty"`
	DownloadURL string `json:"downloadUrl"`
}

// Official download pages. Tutulebridge never bundles these binaries.
var downloadURLs = map[string]string{
	"tailscale":   "https://tailscale.com/download",
	"ngrok":       "https://ngrok.com/download",
	"cloudflared": "https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/",
}

var versionArgs = map[string][]string{
	"tailscale":   {"version"},
	"ngrok":       {"version"},
	"cloudflared": {"--version"},
}

var (
	customMu    sync.Mutex
	customPaths = map[string]string{}
	cacheMu     sync.Mutex
	cacheAt     time.Time
	cache       []Tool
)

// Detect reports install state, cached for 60s: panel polling must
// not spawn version-check processes (console flashes on Windows).
func Detect() []Tool {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if cache != nil && time.Since(cacheAt) < 60*time.Second {
		return cache
	}
	out := detectAll()
	cache, cacheAt = out, time.Now()
	return out
}

func detectAll() []Tool {
	out := make([]Tool, 0, 3)
	for _, name := range []string{"tailscale", "ngrok", "cloudflared"} {
		out = append(out, detectOne(name))
	}
	return out
}

func detectOne(name string) Tool {
	t := Tool{Name: name, DownloadURL: downloadURLs[name]}
	path := LookupPath(name)
	if path == "" {
		return t
	}
	t.Installed = true
	t.Path = path
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, versionArgs[name]...)
	procutil.Hide(cmd)
	raw, err := cmd.CombinedOutput()
	if err == nil {
		line := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
		if len(line) > 120 {
			line = line[:120]
		}
		t.Version = line
	}
	return t
}

// SetCustomPath records a user-picked binary path (panel file picker).
func SetCustomPath(name, path string) {
	customMu.Lock()
	customPaths[name] = strings.TrimSpace(path)
	customMu.Unlock()
	cacheMu.Lock()
	cache = nil
	cacheMu.Unlock()
}

func customPath(name string) string {
	customMu.Lock()
	defer customMu.Unlock()
	return customPaths[name]
}

// candidateNames includes the official download filename, e.g.
// cloudflared-windows-amd64.exe, which users download and double-click.
func candidateNames(name string) []string {
	if runtime.GOOS != "windows" {
		return []string{name}
	}
	names := []string{name + ".exe"}
	if name == "cloudflared" {
		names = append(names, "cloudflared-windows-amd64.exe", "cloudflared-windows-386.exe", "cloudflared-windows-arm64.exe")
	}
	return names
}

func fallbackPaths(name string) []string {
	var out []string
	if p := customPath(name); p != "" {
		out = append(out, p)
	}
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		dirs = append(dirs, d, filepath.Dir(d), filepath.Join(d, ".."))
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, "Downloads"), filepath.Join(home, "Desktop"), home)
	}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd)
	}
	for _, d := range dirs {
		for _, n := range candidateNames(name) {
			out = append(out, filepath.Join(d, n))
		}
	}
	if runtime.GOOS == "windows" {
		switch name {
		case "tailscale":
			out = append(out, `C:\Program Files\Tailscale\tailscale.exe`)
		case "cloudflared":
			out = append(out, `C:\Program Files (x86)\cloudflared\cloudflared.exe`,
				filepath.Join(`C:\Program Files`, "cloudflared", "cloudflared.exe"))
		}
	}
	return out
}

// LookupPath finds an external tool binary or returns "". A
// user-picked custom path wins over PATH and fallback locations.
func LookupPath(name string) string {
	if p := customPath(name); p != "" {
		if lp, err := exec.LookPath(p); err == nil {
			return lp
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, cand := range fallbackPaths(name) {
		if p, err := exec.LookPath(cand); err == nil {
			return p
		}
	}
	return ""
}
