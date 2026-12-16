package tunnel

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/tutulebridge/tutulebridge/internal/procutil"
	"github.com/tutulebridge/tutulebridge/internal/toolsdetect"
)

// Mode identifies one public tunnel provider.
type Mode string

const (
	Quick  Mode = "cloudflare-quick"
	Funnel Mode = "tailscale-funnel"
	Named  Mode = "cloudflare-named"
	Ngrok  Mode = "ngrok"
)

var Modes = []Mode{Quick, Funnel, Named, Ngrok}

type State struct {
	Mode    string `json:"mode"`
	Running bool   `json:"running"`
	URL     string `json:"url,omitempty"`
	Error   string `json:"error,omitempty"`
}

type proc struct {
	cmd    *exec.Cmd
	cancel context.CancelFunc
	url    string
	err    string
	done   chan struct{}
	bg     bool
	lines  []string
	// secrets are redacted from captured output and errors.
	secrets []string
}

// StartOptions carries per-mode tunnel settings. Tokens travel via
// child-process environment only, never argv, files, or logs.
type StartOptions struct {
	Domain     string
	NamedToken string
	NgrokToken string
	NgrokPath  string
}

var secretAssignRe = regexp.MustCompile(`(?i)(NGROK_AUTHTOKEN|TUNNEL_TOKEN|authtoken)(\s*[:=]\s*)\S+`)

// redactSecrets strips known secret values and token assignments
// from tunnel output before it reaches the panel or logs.
func redactSecrets(text string, secrets []string) string {
	for _, sec := range secrets {
		if sec != "" {
			text = strings.ReplaceAll(text, sec, "***")
		}
	}
	return secretAssignRe.ReplaceAllString(text, "$1$2***")
}

// envWith returns the process environment with key set to value,
// dropping any inherited entry for the same key (case-insensitive,
// Windows environment names are not case sensitive).
func envWith(key, value string) []string {
	prefix := strings.ToUpper(key) + "="
	out := make([]string, 0, len(os.Environ())+1)
	for _, e := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(e), prefix) {
			continue
		}
		out = append(out, e)
	}
	return append(out, key+"="+value)
}

type Manager struct {
	mu      sync.Mutex
	procs   map[Mode]*proc
	lastErr map[Mode]string
}

func NewManager() *Manager {
	return &Manager{procs: map[Mode]*proc{}, lastErr: map[Mode]string{}}
}

var urlRe = regexp.MustCompile(`https://[A-Za-z0-9.-]+\.(trycloudflare\.com|ts\.net|ngrok-free\.dev|ngrok\.io|ngrok\.app)[^\s"']*`)

// Command builds the external command for a mode. Exported for tests.
// localURL is the loopback public-handler address tunnels forward to.
func Command(mode Mode, localURL string, opts StartOptions) (bin string, args []string, err error) {
	domain := opts.Domain
	switch mode {
	case Quick:
		bin = toolsdetect.LookupPath("cloudflared")
		if bin == "" {
			return "", nil, fmt.Errorf("cloudflared not installed; use the download button on the Cloudflare page")
		}
		return bin, []string{"tunnel", "--no-autoupdate", "--url", localURL}, nil
	case Funnel:
		bin = toolsdetect.LookupPath("tailscale")
		if bin == "" {
			return "", nil, fmt.Errorf("tailscale not installed; use the download button on the Tailscale page")
		}
		port := localURL[strings.LastIndex(localURL, ":")+1:]
		return bin, []string{"funnel", "--bg", port}, nil
	case Named:
		bin = toolsdetect.LookupPath("cloudflared")
		if bin == "" {
			return "", nil, fmt.Errorf("cloudflared not installed; use the download button on the Cloudflare page")
		}
		if domain == "" {
			return "", nil, fmt.Errorf("named tunnel domain not set")
		}
		// Token goes via TUNNEL_TOKEN env, never argv/logs.
		return bin, []string{"tunnel", "--no-autoupdate", "run"}, nil
	case Ngrok:
		bin = strings.TrimSpace(opts.NgrokPath)
		if bin != "" {
			if _, err := os.Stat(bin); err != nil {
				return "", nil, fmt.Errorf("ngrok path not found: %s (pick ngrok.exe on the ngrok page)", bin)
			}
		} else {
			bin = toolsdetect.LookupPath("ngrok")
		}
		if bin == "" {
			return "", nil, fmt.Errorf("ngrok not installed; use the download button on the ngrok page or pick ngrok.exe there")
		}
		if domain == "" {
			return "", nil, fmt.Errorf("ngrok reserved domain not set")
		}
		return bin, []string{"http", localURL, "--url=https://" + domain,
			"--inspect=false", "--log=stdout", "--log-format=json"}, nil
	}
	return "", nil, fmt.Errorf("unknown tunnel mode %q", mode)
}

// Start launches a tunnel process (hidden window) and waits briefly
// for its public URL to appear in output.
func (m *Manager) Start(mode Mode, localURL string, opts StartOptions) error {
	domain, namedToken := opts.Domain, opts.NamedToken
	m.mu.Lock()
	if p, ok := m.procs[mode]; ok {
		select {
		case <-p.done:
		default:
			m.mu.Unlock()
			return fmt.Errorf("%s tunnel already running", mode)
		}
	}
	delete(m.lastErr, mode)
	m.mu.Unlock()

	bin, args, err := Command(mode, localURL, opts)
	if err != nil {
		return err
	}
	if mode == Ngrok {
		if err := VerifyNgrokSignature(bin); err != nil {
			return err
		}
	}
	if mode == Named && namedToken == "" {
		return fmt.Errorf("named tunnel token not set")
	}
	if mode == Funnel {
		return m.startFunnel(bin, args, localURL)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...)
	procutil.Hide(cmd)
	var secrets []string
	if mode == Named {
		// Token via env only, never argv or a plaintext file.
		cmd.Env = envWith("TUNNEL_TOKEN", namedToken)
		secrets = append(secrets, namedToken)
	}
	if mode == Ngrok && opts.NgrokToken != "" {
		// Authtoken via env only. Empty means: fall back to the
		// ngrok local config on this machine (panel says so).
		cmd.Env = envWith("NGROK_AUTHTOKEN", opts.NgrokToken)
		secrets = append(secrets, opts.NgrokToken)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		cancel()
		return fmt.Errorf("start %s: %w", mode, err)
	}
	p := &proc{cmd: cmd, cancel: cancel, done: make(chan struct{}), secrets: secrets}
	if mode == Named {
		p.url = "https://" + domain
	}
	if mode == Ngrok {
		p.url = "https://" + domain
	}
	m.mu.Lock()
	m.procs[mode] = p
	m.mu.Unlock()
	go m.watch(mode, p, stdout)
	go func() {
		err := cmd.Wait()
		m.mu.Lock()
		if err != nil && ctx.Err() == nil && p.err == "" {
			p.err = redactSecrets(fmt.Sprintf("%s exited: %v", mode, err), p.secrets)
		}
		m.mu.Unlock()
		close(p.done)
	}()
	// Named/ngrok URLs are known up front; still watch briefly so an
	// early exit (bad token, domain taken) is reported as a failed
	// start with redacted output instead of a fake running state.
	if mode == Named || mode == Ngrok {
		grace := time.Now().Add(3 * time.Second)
		for time.Now().Before(grace) {
			select {
			case <-p.done:
				m.mu.Lock()
				perr := p.err
				m.mu.Unlock()
				if perr == "" {
					perr = string(mode) + " exited during startup"
				}
				return m.failStart(mode, p, perr)
			case <-time.After(200 * time.Millisecond):
			}
		}
		return nil
	}
	// Wait up to 20s for URL (quick) or early exit.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		url, perr := p.url, p.err
		m.mu.Unlock()
		if url != "" {
			return nil
		}
		if perr != "" {
			return m.failStart(mode, p, perr)
		}
		select {
		case <-p.done:
			m.mu.Lock()
			perr = p.err
			m.mu.Unlock()
			if perr == "" {
				perr = string(mode) + " exited before giving a public URL"
			}
			return m.failStart(mode, p, perr)
		case <-time.After(300 * time.Millisecond):
		}
	}
	return m.failStart(mode, p, string(mode)+" tunnel did not report a public URL within 20s")
}

// startFunnel runs `tailscale funnel --bg <port>`, then polls
// `tailscale funnel status` until serve config exists. Only then
// is the tunnel reported running.
func (m *Manager) startFunnel(bin string, args []string, localURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	procutil.Hide(cmd)
	out, err := cmd.CombinedOutput()
	text := string(out)
	p := &proc{done: make(chan struct{}), bg: true,
		cancel: func() {}, lines: splitLines(text)}
	if u := urlRe.FindString(text); u != "" {
		p.url = strings.TrimRight(u, "/")
	}
	if err != nil {
		low := strings.ToLower(text)
		msg := strings.TrimSpace(text)
		if strings.Contains(low, "funnel is not enabled") || strings.Contains(low, "not enabled on your tailnet") {
			msg = "Funnel not enabled on this tailnet: add nodeAttrs funnel in https://login.tailscale.com/admin/acls then retry. tailscale said: " + truncate(msg, 300)
		}
		if msg == "" {
			msg = fmt.Sprintf("tailscale funnel failed: %v", err)
		}
		return m.failStart(Funnel, p, msg)
	}
	port := localURL[strings.LastIndex(localURL, ":")+1:]
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		st := funnelStatus(bin)
		if strings.Contains(st, port) && !strings.Contains(st, "No serve config") {
			if p.url == "" {
				if u := urlRe.FindString(st); u != "" {
					p.url = strings.TrimRight(u, "/")
				}
			}
			if p.url != "" {
				m.mu.Lock()
				m.procs[Funnel] = p
				m.mu.Unlock()
				return nil
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Not confirmed: turn it back off, report honestly.
	stopFunnel(bin)
	return m.failStart(Funnel, p, "tailscale funnel did not confirm serve config within 15s; status: "+truncate(funnelStatus(bin), 300))
}

func splitLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, truncate(l, 300))
		}
	}
	if len(out) > 20 {
		out = out[len(out)-20:]
	}
	return out
}

func funnelStatus(bin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "funnel", "status")
	procutil.Hide(cmd)
	out, _ := cmd.CombinedOutput()
	return string(out)
}

func stopFunnel(bin string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "funnel", "--https=443", "off")
	procutil.Hide(cmd)
	_ = cmd.Run()
}

// failStart kills a half-started tunnel, records the error for the
// panel, and returns it. No zombie "running" state is left behind.
func (m *Manager) failStart(mode Mode, p *proc, msg string) error {
	msg = redactSecrets(msg, p.secrets)
	m.mu.Lock()
	lines := append([]string(nil), p.lines...)
	if msg == "" {
		msg = p.err
	}
	m.mu.Unlock()
	if len(lines) > 0 {
		msg += " | output: " + strings.Join(lines, " / ")
	}
	if mode == Funnel && !strings.Contains(msg, "admin/acls") {
		msg += " | If Funnel is not enabled: add nodeAttrs funnel at https://login.tailscale.com/admin/acls"
	}
	msg = truncate(msg, 800)
	m.mu.Lock()
	if m.procs[mode] == p {
		delete(m.procs, mode)
	}
	m.lastErr[mode] = msg
	m.mu.Unlock()
	p.cancel()
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
	}
	return fmt.Errorf("%s", msg)
}

func (m *Manager) watch(mode Mode, p *proc, r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 65536), 262144)
	for sc.Scan() {
		line := redactSecrets(sc.Text(), p.secrets)
		m.mu.Lock()
		p.lines = append(p.lines, truncate(line, 300))
		if len(p.lines) > 20 {
			p.lines = p.lines[len(p.lines)-20:]
		}
		m.mu.Unlock()
		if u := urlRe.FindString(line); u != "" {
			m.mu.Lock()
			if p.url == "" {
				p.url = strings.TrimRight(u, "/")
			}
			m.mu.Unlock()
		}
		low := strings.ToLower(line)
		if mode == Funnel && (strings.Contains(low, "funnel is not enabled") || strings.Contains(low, "not enabled on your tailnet") || strings.Contains(low, "nodeattr")) {
			m.mu.Lock()
			if p.err == "" {
				p.err = "Funnel not enabled on this tailnet: add nodeAttrs funnel in https://login.tailscale.com/admin/acls then retry. tailscale said: " + truncate(line, 200)
			}
			m.mu.Unlock()
		}
		if strings.Contains(line, "ERR_NGROK") || strings.Contains(line, "failed to") || strings.Contains(low, "error:") {
			m.mu.Lock()
			if p.err == "" {
				p.err = truncate(line, 300)
			}
			m.mu.Unlock()
		}
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (m *Manager) Stop(mode Mode) {
	m.mu.Lock()
	p := m.procs[mode]
	delete(m.procs, mode)
	m.mu.Unlock()
	if p == nil {
		return
	}
	p.cancel()
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	if p.bg {
		close(p.done)
	} else {
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
		}
	}
	if mode == Funnel {
		// Best effort: turn funnel off so the public endpoint closes.
		if bin := toolsdetect.LookupPath("tailscale"); bin != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, "funnel", "--https=443", "off")
			procutil.Hide(cmd)
			_ = cmd.Run()
		}
	}
}

func (m *Manager) StopAll() {
	for _, mode := range Modes {
		m.Stop(mode)
	}
}

func (m *Manager) States() []State {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]State, 0, len(Modes))
	for _, mode := range Modes {
		st := State{Mode: string(mode), Error: m.lastErr[mode]}
		if p, ok := m.procs[mode]; ok {
			select {
			case <-p.done:
				st.Error = p.err
			default:
				st.Running = true
				st.URL = p.url
				st.Error = p.err
			}
		}
		out = append(out, st)
	}
	return out
}

var sigCache struct {
	mu     sync.Mutex
	path   string
	status string
	at     time.Time
}

// NgrokSignatureStatus reports the Authenticode status of the ngrok
// binary for display on the ngrok page, cached for 5 minutes so
// panel polling does not spawn a check process every refresh.
func NgrokSignatureStatus(path string) string {
	if strings.TrimSpace(path) == "" {
		return "ngrok not found"
	}
	sigCache.mu.Lock()
	if sigCache.path == path && time.Since(sigCache.at) < 5*time.Minute {
		status := sigCache.status
		sigCache.mu.Unlock()
		return status
	}
	sigCache.mu.Unlock()
	status, err := ngrokSignatureStatus(path)
	if err != nil {
		status = "check failed: " + err.Error()
	}
	sigCache.mu.Lock()
	sigCache.path, sigCache.status, sigCache.at = path, status, time.Now()
	sigCache.mu.Unlock()
	return status
}
