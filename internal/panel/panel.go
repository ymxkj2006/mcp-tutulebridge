package panel

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strings"

	"github.com/tutulebridge/tutulebridge/internal/security"
	"github.com/tutulebridge/tutulebridge/internal/tooldl"
	"github.com/tutulebridge/tutulebridge/internal/toolsdetect"
	"github.com/tutulebridge/tutulebridge/internal/tunnel"
)

//go:embed index.html
var indexHTML []byte

//go:embed logo.ico
var logoICO []byte

type State struct {
	Running           bool               `json:"running"`
	Root              string             `json:"root"`
	Profile           string             `json:"profile"`
	Paused            bool               `json:"paused"`
	LoopbackAddr      string             `json:"loopbackAddr"`
	TailnetEnabled    bool               `json:"tailnetEnabled"`
	TailnetAddr       string             `json:"tailnetAddr"`
	TailnetIP         string             `json:"tailnetIP"`
	TokenTail         string             `json:"tokenTail"`
	Error             string             `json:"error,omitempty"`
	Port              int                `json:"port"`
	TailnetPort       int                `json:"tailnetPort"`
	PanelPort         int                `json:"panelPort"`
	Tools             []toolsdetect.Tool `json:"tools"`
	Tunnels           []tunnel.State     `json:"tunnels"`
	NamedDomain       string             `json:"namedDomain"`
	HasNamedToken     bool               `json:"hasNamedToken"`
	NgrokDomain       string             `json:"ngrokDomain"`
	HasNgrokToken     bool               `json:"hasNgrokToken"`
	NgrokTokenTail    string             `json:"ngrokTokenTail"`
	NgrokPath         string             `json:"ngrokPath"`
	CloudflaredPath   string             `json:"cloudflaredPath"`
	Downloads         []tooldl.Progress  `json:"downloads"`
	NgrokSigStatus    string             `json:"ngrokSigStatus"`
	PublicPowerUnlock bool               `json:"publicPowerUnlock"`
}

type Controller interface {
	State() State
	SetProfile(profile string, confirm bool) error
	SetRoot(root string) error
	SetTailnet(enabled bool) error
	SetPaused(paused bool)
	SetPorts(port, tailnetPort int) error
	SetTunnel(mode string, start bool) error
	SetTunnelConfig(namedDomain, namedToken, ngrokDomain, ngrokToken string, publicPower, confirm bool) error
	SetCloudflaredPath(path string) error
	SetNgrokPath(path string) error
	DownloadTool(tool string) error
	Checkpoints() ([]security.Checkpoint, error)
	Rollback(id string) error
	Audit() []security.AuditEntry
	Token() string
	RevealTunnelToken(kind string) (string, error)
}

type Server struct {
	ctrl    Controller
	session string
}

func New(ctrl Controller) (*Server, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &Server{ctrl: ctrl, session: hex.EncodeToString(b)}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.index)
	mux.HandleFunc("/logo.ico", s.logo)
	mux.HandleFunc("/api/state", s.api(s.state))
	mux.HandleFunc("/api/profile", s.api(s.profile))
	mux.HandleFunc("/api/root", s.api(s.root))
	mux.HandleFunc("/api/tailnet", s.api(s.tailnet))
	mux.HandleFunc("/api/pause", s.api(s.pause))
	mux.HandleFunc("/api/checkpoints", s.api(s.checkpoints))
	mux.HandleFunc("/api/rollback", s.api(s.rollback))
	mux.HandleFunc("/api/audit", s.api(s.audit))
	mux.HandleFunc("/api/token", s.api(s.token))
	mux.HandleFunc("/api/reveal-tunnel-token", s.api(s.revealTunnelToken))
	mux.HandleFunc("/api/ports", s.api(s.ports))
	mux.HandleFunc("/api/tunnel", s.api(s.tunnelCtl))
	mux.HandleFunc("/api/tunnel-config", s.api(s.tunnelConfig))
	mux.HandleFunc("/api/cloudflared-path", s.api(s.cloudflaredPath))
	mux.HandleFunc("/api/ngrok-path", s.api(s.ngrokPath))
	mux.HandleFunc("/api/download-tool", s.api(s.downloadTool))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Panel is loopback-only; anything else (including tunnel
		// forwarded requests) gets a plain 404.
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() {
			w.WriteHeader(404)
			return
		}
		h := r.Host
		if hh, _, e := net.SplitHostPort(h); e == nil {
			h = hh
		}
		if h != "127.0.0.1" && h != "localhost" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		w.WriteHeader(404)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "tutulebridge_session", Value: s.session,
		Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(indexHTML)
}

func (s *Server) authed(r *http.Request) bool {
	got := r.Header.Get("X-Tutulebridge-Session")
	if got == "" {
		if c, err := r.Cookie("tutulebridge_session"); err == nil {
			got = c.Value
		}
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.session)) == 1
}

func (s *Server) api(fn func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authed(r) {
			w.WriteHeader(401)
			return
		}
		fn(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}
func writeErr(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(400)
	json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
}
func decode(r *http.Request, v any) error {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 65536)).Decode(v)
}

func (s *Server) state(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.ctrl.State())
}
func (s *Server) profile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Profile string `json:"profile"`
		Confirm bool   `json:"confirm"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.ctrl.SetProfile(strings.TrimSpace(body.Profile), body.Confirm); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.ctrl.State())
}
func (s *Server) root(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Root string `json:"root"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.ctrl.SetRoot(strings.TrimSpace(body.Root)); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.ctrl.State())
}
func (s *Server) tailnet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.ctrl.SetTailnet(body.Enabled); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.ctrl.State())
}
func (s *Server) pause(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Paused bool `json:"paused"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	s.ctrl.SetPaused(body.Paused)
	writeJSON(w, s.ctrl.State())
}
func (s *Server) checkpoints(w http.ResponseWriter, r *http.Request) {
	list, err := s.ctrl.Checkpoints()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, list)
}
func (s *Server) rollback(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.ctrl.Rollback(body.ID); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}
func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.ctrl.Audit())
}
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"token": s.ctrl.Token()})
}

// revealTunnelToken returns a saved tunnel token plaintext for the
// eye button. It sits behind the same gates as every panel API:
// Handler rejects non-loopback sources and non-loopback Host with
// 404, and s.api requires the panel session. POST only, so the
// value never rides a URL. The value is never logged or audited.
func (s *Server) revealTunnelToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	var body struct {
		Kind string `json:"kind"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	tok, err := s.ctrl.RevealTunnelToken(strings.TrimSpace(body.Kind))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"token": tok})
}

func (s *Server) ports(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Port        int `json:"port"`
		TailnetPort int `json:"tailnetPort"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.ctrl.SetPorts(body.Port, body.TailnetPort); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.ctrl.State())
}

func (s *Server) tunnelCtl(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode  string `json:"mode"`
		Start bool   `json:"start"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.ctrl.SetTunnel(body.Mode, body.Start); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.ctrl.State())
}

func (s *Server) tunnelConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NamedDomain string `json:"namedDomain"`
		NamedToken  string `json:"namedToken"`
		NgrokDomain string `json:"ngrokDomain"`
		NgrokToken  string `json:"ngrokToken"`
		PublicPower bool   `json:"publicPower"`
		Confirm     bool   `json:"confirm"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.ctrl.SetTunnelConfig(body.NamedDomain, body.NamedToken,
		body.NgrokDomain, body.NgrokToken, body.PublicPower, body.Confirm); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.ctrl.State())
}

func (s *Server) cloudflaredPath(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.ctrl.SetCloudflaredPath(body.Path); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.ctrl.State())
}

func (s *Server) ngrokPath(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.ctrl.SetNgrokPath(body.Path); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.ctrl.State())
}

// downloadTool starts a one-click official download of
// cloudflared or ngrok; progress rides in State.Downloads.
func (s *Server) downloadTool(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	var body struct {
		Tool string `json:"tool"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.ctrl.DownloadTool(strings.TrimSpace(body.Tool)); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, s.ctrl.State())
}

func (s *Server) logo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/x-icon")
	w.Write(logoICO)
}
