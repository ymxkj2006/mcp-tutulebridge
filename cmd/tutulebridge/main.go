package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tutulebridge/tutulebridge/internal/bridge"
	"github.com/tutulebridge/tutulebridge/internal/config"
	"github.com/tutulebridge/tutulebridge/internal/panel"
	"github.com/tutulebridge/tutulebridge/internal/procutil"
	"github.com/tutulebridge/tutulebridge/internal/security"
	"github.com/tutulebridge/tutulebridge/internal/tailnet"
	"github.com/tutulebridge/tutulebridge/internal/tooldl"
	"github.com/tutulebridge/tutulebridge/internal/toolsdetect"
	"github.com/tutulebridge/tutulebridge/internal/tunnel"
)

type app struct {
	mu          sync.Mutex
	settings    config.Settings
	settingsDir string
	token       string
	profile     atomic.Value // security.Profile
	paused      atomic.Bool
	br          *bridge.Bridge
	loopAddr    string
	tailAddr    string
	lastErr     string
	audit       *security.AuditLog
	checkpoints *security.Checkpoints
	panelSrv    *http.Server
	publicSrv   *http.Server
	publicAddr  string
	tunnels     *tunnel.Manager
	dlMu        sync.Mutex
	downloads   map[string]tooldl.Progress
}

func (a *app) currentProfile() security.Profile {
	if v := a.profile.Load(); v != nil {
		return v.(security.Profile)
	}
	return security.Standard
}

func (a *app) saveLocked() error {
	a.settings.Profile = string(a.currentProfile())
	return config.Save(filepath.Join(a.settingsDir, "settings.json"), a.settings)
}

// restartLocked (re)starts bridge listeners from current settings.
func (a *app) restartLocked() error {
	if a.br != nil {
		a.br.Stop()
		a.br = nil
		a.loopAddr, a.tailAddr = "", ""
	}
	if a.publicSrv != nil {
		a.publicSrv.Close()
		a.publicSrv = nil
		a.publicAddr = ""
	}
	a.lastErr = ""
	if strings.TrimSpace(a.settings.Root) == "" {
		a.lastErr = "project root not set; bridge not started"
		return nil
	}
	a.checkpoints = &security.Checkpoints{Root: a.settings.Root, Keep: 50}
	br, err := bridge.New(bridge.Options{
		Root: a.settings.Root, Token: a.token,
		Timeout: time.Duration(a.settings.TimeoutSeconds) * time.Second,
		Profile: a.currentProfile,
		PublicPower: func() bool {
			a.mu.Lock()
			defer a.mu.Unlock()
			return a.settings.PublicPowerUnlock
		},
		Paused:   a.paused.Load,
		Snapshot: a.checkpoints.Snapshot,
		Audit:    a.audit.Add,
		Log:      func(s string) { fmt.Println(s) },
	})
	if err != nil {
		a.lastErr = err.Error()
		return err
	}
	// Loopback and tailnet listeners start independently: one port
	// being taken (e.g. by another bridge) must not kill the other.
	a.br = br
	// Dedicated loopback listener for public tunnels: token required,
	// profile clamped (see bridge.PublicHandler). Random port.
	if ln, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
		a.publicSrv = &http.Server{Handler: br.PublicHandler(),
			ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
		a.publicAddr = ln.Addr().String()
		go a.publicSrv.Serve(ln)
	}
	var errs []string
	addr, err := br.Start(fmt.Sprintf("127.0.0.1:%d", a.settings.Port), true, false)
	if err != nil {
		errs = append(errs, "loopback listen failed: "+err.Error())
	} else {
		a.loopAddr = addr
	}
	if a.settings.TailnetEnabled {
		ip := tailnet.DetectIP()
		if ip == "" {
			errs = append(errs, "tailnet enabled but no tailnet IP found; is Tailscale running?")
		} else {
			taddr, err := br.Start(fmt.Sprintf("%s:%d", ip, a.settings.TailnetPort), false, true)
			if err != nil {
				errs = append(errs, "tailnet listen failed: "+err.Error())
			} else {
				a.tailAddr = taddr
			}
		}
	}
	if len(errs) > 0 {
		a.lastErr = strings.Join(errs, "; ")
		if a.loopAddr == "" && a.tailAddr == "" {
			return fmt.Errorf("%s", a.lastErr)
		}
	}
	return nil
}

func (a *app) State() panel.State {
	a.mu.Lock()
	tail := ""
	if len(a.token) > 4 {
		tail = a.token[len(a.token)-4:]
	}
	ngrokTok := a.ngrokTokenLocked()
	ngrokTail := ""
	if len(ngrokTok) > 4 {
		ngrokTail = ngrokTok[len(ngrokTok)-4:]
	}
	ngrokResolved := strings.TrimSpace(a.settings.NgrokPath)
	if ngrokResolved == "" {
		ngrokResolved = toolsdetect.LookupPath("ngrok")
	}
	st := panel.State{
		Running: a.br != nil, Root: a.settings.Root,
		Profile: string(a.currentProfile()), Paused: a.paused.Load(),
		LoopbackAddr: a.loopAddr, TailnetEnabled: a.settings.TailnetEnabled,
		TailnetAddr: a.tailAddr, TailnetIP: tailnet.DetectIP(),
		TokenTail: tail, Error: a.lastErr,
		Port: a.settings.Port, TailnetPort: a.settings.TailnetPort,
		PanelPort: a.settings.PanelPort, Tools: toolsdetect.Detect(),
		Tunnels: a.tunnels.States(), NamedDomain: a.settings.NamedDomain,
		HasNamedToken:     a.settings.NamedTokenCipher != "" || a.namedTokenFileExists(),
		NgrokDomain:       a.settings.NgrokDomain,
		HasNgrokToken:     a.settings.NgrokTokenCipher != "" || a.ngrokTokenFileExists(),
		NgrokTokenTail:    ngrokTail,
		NgrokPath:         a.settings.NgrokPath,
		CloudflaredPath:   a.settings.CloudflaredPath,
		Downloads:         a.downloadStates(),
		PublicPowerUnlock: a.settings.PublicPowerUnlock,
	}
	a.mu.Unlock()
	// Signature check spawns a process on Windows; cached in tunnel
	// package, and done outside the lock so panel actions never wait.
	st.NgrokSigStatus = tunnel.NgrokSignatureStatus(ngrokResolved)
	return st
}

func (a *app) SetProfile(profile string, confirm bool) error {
	p, err := security.ParseProfile(profile)
	if err != nil {
		return err
	}
	if p == security.Power && !confirm {
		return fmt.Errorf("power profile requires confirmation")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.profile.Store(p)
	return a.saveLocked()
}

func (a *app) SetRoot(root string) error {
	if _, err := bridge.ValidateRoot(root); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.Root = root
	if err := a.saveLocked(); err != nil {
		return err
	}
	return a.restartLocked()
}

func (a *app) SetTailnet(enabled bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.TailnetEnabled = enabled
	if err := a.saveLocked(); err != nil {
		return err
	}
	return a.restartLocked()
}

func (a *app) SetPaused(paused bool) { a.paused.Store(paused) }

func (a *app) SetPorts(port, tailnetPort int) error {
	for _, p := range []int{port, tailnetPort} {
		if p < 1024 || p > 65535 {
			return fmt.Errorf("port %d out of range 1024-65535", p)
		}
	}
	if port == tailnetPort {
		return fmt.Errorf("loopback and tailnet ports must differ")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.Port = port
	a.settings.TailnetPort = tailnetPort
	if err := a.saveLocked(); err != nil {
		return err
	}
	return a.restartLocked()
}

func (a *app) Checkpoints() ([]security.Checkpoint, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.checkpoints == nil {
		return []security.Checkpoint{}, nil
	}
	return a.checkpoints.List()
}

func (a *app) Rollback(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.checkpoints == nil {
		return fmt.Errorf("no project root set")
	}
	_, err := a.checkpoints.Rollback(id)
	return err
}

func (a *app) Audit() []security.AuditEntry { return a.audit.List() }
func (a *app) Token() string                { return a.token }

// RevealTunnelToken returns a saved tunnel token plaintext for
// explicit local UI display (eye button). The only callers are the
// loopback panel session and the Wails binding; the value must
// never be logged or written to the audit log.
func (a *app) RevealTunnelToken(kind string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var tok string
	switch kind {
	case "ngrok":
		tok = a.ngrokTokenLocked()
	case "cloudflare-named":
		tok = a.namedToken()
	default:
		return "", fmt.Errorf("unknown tunnel token kind: %s", kind)
	}
	if tok == "" {
		return "", fmt.Errorf("no saved token for %s", kind)
	}
	return tok, nil
}

func (a *app) namedTokenFileExists() bool {
	_, err := os.Stat(filepath.Join(a.settingsDir, "named-token.txt"))
	return err == nil
}

func (a *app) namedToken() string {
	if a.settings.NamedTokenCipher != "" {
		if tok, err := config.UnsealSecret(a.settings.NamedTokenCipher); err == nil {
			return tok
		}
	}
	if raw, err := os.ReadFile(filepath.Join(a.settingsDir, "named-token.txt")); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return ""
}

func (a *app) ngrokTokenFileExists() bool {
	_, err := os.Stat(filepath.Join(a.settingsDir, "ngrok-token.txt"))
	return err == nil
}

// ngrokTokenLocked returns the sealed ngrok authtoken plaintext.
// Caller must hold a.mu. Never logged; State exposes only the last
// 4 characters, plaintext leaves only via RevealTunnelToken.
func (a *app) ngrokTokenLocked() string {
	if a.settings.NgrokTokenCipher != "" {
		if tok, err := config.UnsealSecret(a.settings.NgrokTokenCipher); err == nil {
			return tok
		}
	}
	if raw, err := os.ReadFile(filepath.Join(a.settingsDir, "ngrok-token.txt")); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return ""
}

// SetTunnel starts/stops one public tunnel mode.

func (a *app) SetCloudflaredPath(path string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.CloudflaredPath = strings.TrimSpace(path)
	toolsdetect.SetCustomPath("cloudflared", a.settings.CloudflaredPath)
	return a.saveLocked()
}

func (a *app) SetNgrokPath(path string) error {
	path = strings.TrimSpace(path)
	if path != "" {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			return fmt.Errorf("ngrok path not found: %s", path)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.NgrokPath = path
	toolsdetect.SetCustomPath("ngrok", path)
	return a.saveLocked()
}

func (a *app) downloadStates() []tooldl.Progress {
	a.dlMu.Lock()
	defer a.dlMu.Unlock()
	out := make([]tooldl.Progress, 0, len(a.downloads))
	for _, tool := range []string{"cloudflared", "ngrok"} {
		if p, ok := a.downloads[tool]; ok {
			out = append(out, p)
		}
	}
	return out
}

// DownloadTool starts an async one-click download of cloudflared
// or ngrok from the official channel into the data directory
// tools folder; on success the tool path is set automatically.
// Progress and failure reasons ride in State.Downloads.
func (a *app) DownloadTool(tool string) error {
	if tool != "cloudflared" && tool != "ngrok" {
		return fmt.Errorf("unknown tool %q", tool)
	}
	a.dlMu.Lock()
	if a.downloads == nil {
		a.downloads = map[string]tooldl.Progress{}
	}
	if p, ok := a.downloads[tool]; ok && p.Running {
		a.dlMu.Unlock()
		return fmt.Errorf("%s download already running (%d%%)", tool, p.Percent)
	}
	a.downloads[tool] = tooldl.Progress{Tool: tool, Running: true, Phase: "starting"}
	a.dlMu.Unlock()
	go func() {
		dir := filepath.Join(a.settingsDir, "tools")
		result, err := tooldl.Download(tool, dir, tunnel.VerifyNgrokSignature, func(p tooldl.Progress) {
			a.dlMu.Lock()
			a.downloads[tool] = p
			a.dlMu.Unlock()
		})
		if err == nil {
			var setErr error
			if tool == "cloudflared" {
				setErr = a.SetCloudflaredPath(result.Path)
			} else {
				setErr = a.SetNgrokPath(result.Path)
			}
			if setErr != nil {
				result.Done = false
				result.Error = "downloaded but saving path failed: " + setErr.Error()
			}
		}
		a.dlMu.Lock()
		a.downloads[tool] = result
		a.dlMu.Unlock()
	}()
	return nil
}

func (a *app) SetTunnel(mode string, start bool) error {
	m := tunnel.Mode(mode)
	if !start {
		a.tunnels.Stop(m)
		return nil
	}
	a.mu.Lock()
	local := "http://" + a.publicAddr
	opts := tunnel.StartOptions{}
	switch m {
	case tunnel.Named:
		opts.Domain = a.settings.NamedDomain
		opts.NamedToken = a.namedToken()
	case tunnel.Ngrok:
		opts.Domain = a.settings.NgrokDomain
		opts.NgrokToken = a.ngrokTokenLocked()
		opts.NgrokPath = a.settings.NgrokPath
	}
	a.mu.Unlock()
	if a.publicAddr == "" {
		return fmt.Errorf("bridge not running; set project root first")
	}
	return a.tunnels.Start(m, local, opts)
}

// SetTunnelConfig saves named/ngrok domains, named token and ngrok
// authtoken (both sealed; empty means unchanged; plaintext only via
// RevealTunnelToken for explicit local display) and the public-power
// unlock (needs confirmation).
func (a *app) SetTunnelConfig(namedDomain, namedToken, ngrokDomain, ngrokToken string, publicPower, confirm bool) error {
	if publicPower && !confirm {
		return fmt.Errorf("unlocking power on public tunnels requires confirmation")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.NamedDomain = strings.TrimSpace(namedDomain)
	a.settings.NgrokDomain = strings.TrimSpace(ngrokDomain)
	a.settings.PublicPowerUnlock = publicPower
	if strings.TrimSpace(namedToken) != "" {
		tok := strings.TrimSpace(namedToken)
		if cipher, err := config.SealSecret(tok); err == nil {
			a.settings.NamedTokenCipher = cipher
		} else {
			// Non-Windows fallback: 0600 file next to settings.
			if err := config.AtomicWrite(filepath.Join(a.settingsDir, "named-token.txt"),
				[]byte(tok+"\n"), 0600); err != nil {
				return err
			}
			a.settings.NamedTokenCipher = ""
		}
	}
	if strings.TrimSpace(ngrokToken) != "" {
		tok := strings.TrimSpace(ngrokToken)
		if cipher, err := config.SealSecret(tok); err == nil {
			a.settings.NgrokTokenCipher = cipher
		} else {
			// Non-Windows fallback: 0600 file next to settings.
			if err := config.AtomicWrite(filepath.Join(a.settingsDir, "ngrok-token.txt"),
				[]byte(tok+"\n"), 0600); err != nil {
				return err
			}
			a.settings.NgrokTokenCipher = ""
		}
	}
	return a.saveLocked()
}

func pidFile(dir string) string { return filepath.Join(dir, "tutulebridge.pid") }

func acquireInstance(dir string) error {
	raw, err := os.ReadFile(pidFile(dir))
	if err == nil {
		if pid, e := strconv.Atoi(strings.TrimSpace(string(raw))); e == nil && pid > 0 && processAlive(pid) {
			return fmt.Errorf("tutulebridge already running (pid %d)", pid)
		}
	}
	return os.WriteFile(pidFile(dir), []byte(strconv.Itoa(os.Getpid())+"\n"), 0600)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	procutil.Hide(cmd)
	_ = cmd.Start()
}

// startApp loads settings, starts bridge listeners and the loopback
// panel. Shared by CLI mode and the Wails GUI so both see one state.
func startApp() (*app, string, func(), error) {
	dir, err := config.Dir()
	if err != nil {
		return nil, "", nil, err
	}
	if err := acquireInstance(dir); err != nil {
		return nil, "", nil, err
	}
	cleanup := func() { os.Remove(pidFile(dir)) }
	settings, err := config.Load(filepath.Join(dir, "settings.json"))
	if err != nil {
		cleanup()
		return nil, "", nil, err
	}
	token, err := config.EnsureToken(filepath.Join(dir, "settings.json"), &settings)
	if err != nil {
		cleanup()
		return nil, "", nil, err
	}
	a := &app{settings: settings, settingsDir: dir, token: token, audit: security.NewAuditLog(200), tunnels: tunnel.NewManager()}
	toolsdetect.SetCustomPath("cloudflared", settings.CloudflaredPath)
	toolsdetect.SetCustomPath("ngrok", settings.NgrokPath)
	p, _ := security.ParseProfile(settings.Profile)
	a.profile.Store(p)
	a.mu.Lock()
	err = a.restartLocked()
	a.mu.Unlock()
	if err != nil {
		fmt.Println("bridge:", err)
	}
	panelSrv, err := panel.New(a)
	if err != nil {
		cleanup()
		return nil, "", nil, err
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", settings.PanelPort))
	if err != nil {
		cleanup()
		return nil, "", nil, fmt.Errorf("panel listen failed: %w", err)
	}
	a.panelSrv = &http.Server{Handler: panelSrv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go a.panelSrv.Serve(ln)
	panelURL := fmt.Sprintf("http://127.0.0.1:%d/", settings.PanelPort)
	fmt.Println("Tutulebridge panel:", panelURL)
	if a.loopAddr != "" {
		fmt.Println("MCP loopback: http://" + a.loopAddr + "/mcp (Bearer token required)")
	}
	if a.tailAddr != "" {
		fmt.Println("MCP tailnet:  http://" + a.tailAddr + "/mcp (tailnet only, no token)")
	}
	return a, panelURL, cleanup, nil
}

func (a *app) shutdown() {
	if a.tunnels != nil {
		a.tunnels.StopAll()
	}
	a.mu.Lock()
	if a.publicSrv != nil {
		a.publicSrv.Close()
	}
	if a.br != nil {
		a.br.Stop()
	}
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = a.panelSrv.Shutdown(ctx)
}

func runUp(openPanel bool) error {
	a, panelURL, cleanup, err := startApp()
	if err != nil {
		return err
	}
	defer cleanup()
	if openPanel {
		openBrowser(panelURL)
	}
	startTray(func() { openBrowser(panelURL) }, func() { go func() { a.shutdown(); cleanup() }(); time.Sleep(2 * time.Second); os.Exit(0) })
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	a.shutdown()
	return nil
}

func runStop() error {
	dir, err := config.Dir()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(pidFile(dir))
	if err != nil {
		return fmt.Errorf("tutulebridge is not running")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return fmt.Errorf("invalid pid file")
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := proc.Kill(); err != nil {
		return err
	}
	os.Remove(pidFile(dir))
	fmt.Println("stopped", pid)
	return nil
}

func runStatus() error {
	dir, err := config.Dir()
	if err != nil {
		return err
	}
	settings, err := config.Load(filepath.Join(dir, "settings.json"))
	if err != nil {
		return err
	}
	running := false
	if raw, err := os.ReadFile(pidFile(dir)); err == nil {
		if pid, e := strconv.Atoi(strings.TrimSpace(string(raw))); e == nil && processAlive(pid) {
			running = true
			fmt.Println("running: true (pid", pid, ")")
		}
	}
	if !running {
		fmt.Println("running: false")
	}
	fmt.Println("root:", settings.Root)
	fmt.Println("profile:", settings.Profile)
	fmt.Printf("loopback: 127.0.0.1:%d\npanel: 127.0.0.1:%d\n", settings.Port, settings.PanelPort)
	fmt.Println("tailnet enabled:", settings.TailnetEnabled, "ip:", tailnet.DetectIP())
	return nil
}

func runDoctor() error {
	dir, err := config.Dir()
	if err != nil {
		return err
	}
	settings, err := config.Load(filepath.Join(dir, "settings.json"))
	fmt.Println("config dir:", dir)
	if err != nil {
		fmt.Println("settings: ERROR", err)
	} else {
		fmt.Println("settings: ok, profile", settings.Profile)
		if settings.Root == "" {
			fmt.Println("root: NOT SET (bridge will not start)")
		} else if _, err := bridge.ValidateRoot(settings.Root); err != nil {
			fmt.Println("root: ERROR", err)
		} else {
			fmt.Println("root: ok", settings.Root)
		}
	}
	ip := tailnet.DetectIP()
	if ip == "" {
		fmt.Println("tailnet: no tailnet IP found (Tailscale not running or not logged in)")
	} else {
		fmt.Println("tailnet: ip", ip)
	}
	for _, port := range []int{settings.Port, settings.PanelPort} {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			fmt.Printf("port %d: in use or unavailable (%v)\n", port, err)
		} else {
			fmt.Printf("port %d: free\n", port)
			ln.Close()
		}
	}
	return nil
}

func main() {
	args := os.Args[1:]
	cmd := ""
	if len(args) > 0 {
		cmd = args[0]
	}
	var err error
	switch cmd {
	case "", "gui":
		err = runGUI()
	case "up":
		err = runUp(len(args) > 1 && args[1] == "--open")
	case "open":
		err = runUp(true)
	case "stop":
		err = runStop()
	case "status":
		err = runStatus()
	case "doctor":
		err = runDoctor()
	case "version", "-V", "--version":
		fmt.Println("tutulebridge 0.1.0")
	default:
		// Double-click with no arguments: native GUI window.
		if len(args) == 0 {
			err = runGUI()
		} else {
			fmt.Fprintf(os.Stderr, "usage: tutulebridge [gui|up|open|stop|status|doctor|version]\n")
			os.Exit(2)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tutulebridge:", err)
		os.Exit(1)
	}
}
