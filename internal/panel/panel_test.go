package panel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tutulebridge/tutulebridge/internal/security"
)

type fakeCtrl struct{ profile string }

func (f *fakeCtrl) State() State { return State{Profile: f.profile, TokenTail: "abcd"} }
func (f *fakeCtrl) SetProfile(p string, confirm bool) error {
	if p == "power" && !confirm {
		return errPower
	}
	f.profile = p
	return nil
}
func (f *fakeCtrl) SetRoot(string) error    { return nil }
func (f *fakeCtrl) SetTailnet(bool) error   { return nil }
func (f *fakeCtrl) SetPaused(bool)          {}
func (f *fakeCtrl) SetPorts(int, int) error { return nil }
func (f *fakeCtrl) Checkpoints() ([]security.Checkpoint, error) {
	return []security.Checkpoint{}, nil
}
func (f *fakeCtrl) Rollback(string) error        { return nil }
func (f *fakeCtrl) Audit() []security.AuditEntry { return []security.AuditEntry{} }
func (f *fakeCtrl) Token() string                { return "secret-token-value" }
func (f *fakeCtrl) RevealTunnelToken(kind string) (string, error) {
	if kind == "ngrok" || kind == "cloudflare-named" {
		return "fake-saved-secret", nil
	}
	return "", errPower
}
func (f *fakeCtrl) SetTunnel(string, bool) error    { return nil }
func (f *fakeCtrl) SetCloudflaredPath(string) error { return nil }
func (f *fakeCtrl) SetNgrokPath(string) error       { return nil }
func (f *fakeCtrl) DownloadTool(string) error       { return nil }
func (f *fakeCtrl) SetTunnelConfig(string, string, string, string, bool, bool) error {
	return nil
}

var errPower = &powerError{}

type powerError struct{}

func (*powerError) Error() string { return "power requires confirmation" }

func TestPanelLoopbackAndSession(t *testing.T) {
	srv, err := New(&fakeCtrl{profile: "standard"})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	// non-loopback source: 404
	req := httptest.NewRequest("GET", "/api/state", nil)
	req.RemoteAddr = "1.2.3.4:5000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("remote code %d", rec.Code)
	}
	// loopback without session: 401
	req = httptest.NewRequest("GET", "/api/state", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	req.Host = "127.0.0.1:48273"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("no session code %d", rec.Code)
	}
	// with session header: 200
	req = httptest.NewRequest("GET", "/api/state", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	req.Host = "127.0.0.1:48273"
	req.Header.Set("X-Tutulebridge-Session", srv.session)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "standard") {
		t.Fatalf("state %d %s", rec.Code, rec.Body.String())
	}
	_ = http.StatusOK
}

func TestRevealTunnelTokenGate(t *testing.T) {
	srv, err := New(&fakeCtrl{profile: "standard"})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	do := func(method, remote, host, body string, session bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/reveal-tunnel-token", strings.NewReader(body))
		req.RemoteAddr = remote
		req.Host = host
		if session {
			req.Header.Set("X-Tutulebridge-Session", srv.session)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	const secret = "fake-saved-secret"
	if rec := do("POST", "1.2.3.4:5000", "127.0.0.1:49273", `{"kind":"ngrok"}`, true); rec.Code != 404 || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("remote reveal code %d", rec.Code)
	}
	if rec := do("POST", "127.0.0.1:5000", "evil.example:49273", `{"kind":"ngrok"}`, true); rec.Code != 404 || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("bad host reveal code %d", rec.Code)
	}
	if rec := do("POST", "127.0.0.1:5000", "127.0.0.1:49273", `{"kind":"ngrok"}`, false); rec.Code != 401 || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("no session reveal code %d", rec.Code)
	}
	if rec := do("GET", "127.0.0.1:5000", "127.0.0.1:49273", "", true); rec.Code != 405 || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("GET reveal code %d", rec.Code)
	}
	if rec := do("POST", "127.0.0.1:5000", "127.0.0.1:49273", `{"kind":"cloudflare-named"}`, true); rec.Code != 200 || !strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("session reveal code %d", rec.Code)
	}
	if rec := do("POST", "127.0.0.1:5000", "127.0.0.1:49273", `{"kind":"bogus"}`, true); rec.Code != 400 || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("bogus kind reveal code %d", rec.Code)
	}
	// State must never carry the saved tunnel token plaintext.
	req := httptest.NewRequest("GET", "/api/state", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	req.Host = "127.0.0.1:49273"
	req.Header.Set("X-Tutulebridge-Session", srv.session)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("state leaks secret, code %d", rec.Code)
	}
}
