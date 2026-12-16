package bridge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tutulebridge/tutulebridge/internal/security"
)

const testToken = "0123456789abcdef0123456789abcdef"

func fixture(t *testing.T, profile security.Profile) (*Bridge, string) {
	t.Helper()
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello world\n"), 0600)
	b, err := New(Options{Root: root, Token: testToken, Timeout: 10 * time.Second,
		Profile: func() security.Profile { return profile }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	return b, root
}

func rpc(t *testing.T, b *Bridge, requireToken, tailnetOnly bool, token, remote, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if remote != "" {
		req.RemoteAddr = remote
	}
	rec := httptest.NewRecorder()
	b.Handler(requireToken, tailnetOnly).ServeHTTP(rec, req)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func callBody(name string, args map[string]string) string {
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	return string(raw)
}

func TestAuthAndTiers(t *testing.T) {
	b, _ := fixture(t, security.Readonly)
	if code, _ := rpc(t, b, true, false, "", "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code != 401 {
		t.Fatalf("no token code %d", code)
	}
	code, out := rpc(t, b, true, false, testToken, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if code != 200 {
		t.Fatalf("code %d", code)
	}
	tools := out["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 6 {
		t.Fatalf("readonly tools %d", len(tools))
	}
	_, out = rpc(t, b, true, false, testToken, "", callBody("write_file", map[string]string{"path": "x.txt", "content": "hi"}))
	if out["result"].(map[string]any)["isError"] != true {
		t.Fatal("readonly write not rejected")
	}
	_, out = rpc(t, b, true, false, testToken, "", callBody("read_file", map[string]string{"path": "hello.txt"}))
	if out["result"].(map[string]any)["isError"] == true {
		t.Fatalf("read failed %v", out)
	}
}

func TestTailnetSourceCheck(t *testing.T) {
	b, _ := fixture(t, security.Standard)
	if code, _ := rpc(t, b, false, true, "", "1.2.3.4:5000", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); code != 403 {
		t.Fatalf("public source code %d", code)
	}
	if code, _ := rpc(t, b, false, true, "", "100.72.145.85:5000", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); code != 200 {
		t.Fatalf("tailnet source code %d", code)
	}
}

func TestWriteSnapshotAndPaths(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "a.txt"), []byte("v1"), 0600)
	cp := &security.Checkpoints{Root: root, Keep: 50}
	b, err := New(Options{Root: root, Token: testToken, Timeout: 10 * time.Second,
		Profile: func() security.Profile { return security.Standard }, Snapshot: cp.Snapshot})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Stop()
	_, out := rpc(t, b, true, false, testToken, "", callBody("write_file", map[string]string{"path": "a.txt", "content": "v2"}))
	if out["result"].(map[string]any)["isError"] == true {
		t.Fatalf("write failed %v", out)
	}
	list, _ := cp.List()
	if len(list) != 1 {
		t.Fatalf("checkpoints %d", len(list))
	}
	for _, p := range []string{"../escape.txt", ".env", "/abs.txt"} {
		_, out = rpc(t, b, true, false, testToken, "", callBody("read_file", map[string]string{"path": p}))
		if out["result"].(map[string]any)["isError"] != true {
			t.Fatalf("path %s not rejected", p)
		}
	}
}

func TestPausedWrites(t *testing.T) {
	root := t.TempDir()
	b, err := New(Options{Root: root, Token: testToken, Timeout: 10 * time.Second,
		Profile: func() security.Profile { return security.Power },
		Paused:  func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Stop()
	_, out := rpc(t, b, true, false, testToken, "", callBody("write_file", map[string]string{"path": "x.txt", "content": "hi"}))
	if out["result"].(map[string]any)["isError"] != true {
		t.Fatal("paused write allowed")
	}
}

func TestStandardAllowlistCommand(t *testing.T) {
	b, _ := fixture(t, security.Standard)
	_, out := rpc(t, b, true, false, testToken, "", callBody("run_command", map[string]string{"command": "echo hi; echo bye"}))
	if out["result"].(map[string]any)["isError"] != true {
		t.Fatal("chained command allowed in standard")
	}
	_ = context.Background
	_ = http.StatusOK
}

func TestInitializeNegotiation(t *testing.T) {
	b, _ := fixture(t, security.Standard)
	for _, tc := range []struct{ client, want string }{
		{"2025-11-25", "2025-11-25"},
		{"2025-06-18", "2025-06-18"},
		{"2025-03-26", "2025-03-26"},
		{"2024-11-05", "2024-11-05"},
		{"2099-01-01", "2025-06-18"},
		{"", "2025-06-18"},
	} {
		body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + tc.client + `","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
		if tc.client == "" {
			body = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
		}
		code, out := rpc(t, b, true, false, testToken, "", body)
		if code != 200 {
			t.Fatalf("client %q code %d", tc.client, code)
		}
		res := out["result"].(map[string]any)
		if res["protocolVersion"] != tc.want {
			t.Fatalf("client %q got %v want %s", tc.client, res["protocolVersion"], tc.want)
		}
		tools := res["capabilities"].(map[string]any)["tools"].(map[string]any)
		if tools["listChanged"] != false {
			t.Fatalf("client %q listChanged %v", tc.client, tools["listChanged"])
		}
		if res["serverInfo"] == nil || res["instructions"] == nil {
			t.Fatalf("client %q missing serverInfo/instructions", tc.client)
		}
	}
	// Notification (no id) must be accepted with 202 and no body result.
	code, _ := rpc(t, b, true, false, testToken, "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if code != 202 {
		t.Fatalf("notifications/initialized code %d want 202", code)
	}
}

// TestResponseContentLength guards the Funnel hang: every MCP reply
// (success, auth reject, notification) must carry an explicit
// Content-Length matching the body so tunnel proxies do not buffer
// waiting for connection close.
func TestResponseContentLength(t *testing.T) {
	b, _ := fixture(t, security.Standard)
	cases := []struct {
		token string
		body  string
		code  int
	}{
		{testToken, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`, 200},
		{testToken, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, 200},
		{"", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, 401},
		{testToken, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202},
	}
	for _, tc := range cases {
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		rec := httptest.NewRecorder()
		b.PublicHandler().ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Fatalf("body %s code %d want %d", tc.body, rec.Code, tc.code)
		}
		cl := rec.Header().Get("Content-Length")
		if cl == "" {
			t.Fatalf("body %s missing Content-Length", tc.body)
		}
		n, err := strconv.Atoi(cl)
		if err != nil || n != rec.Body.Len() {
			t.Fatalf("body %s Content-Length %q body %d", tc.body, cl, rec.Body.Len())
		}
	}
}

// TestPublicHandlerRealServerTiming posts initialize and tools/list
// with a token over a real TCP server (the public-tunnel path) and
// requires complete responses well inside the client timeout.
func TestPublicHandlerRealServerTiming(t *testing.T) {
	b, _ := fixture(t, security.Standard)
	srv := httptest.NewServer(b.PublicHandler())
	defer srv.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	} {
		req, _ := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+testToken)
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("post %s: %v", body, err)
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read %s: %v", body, err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("post %s status %d body %s", body, resp.StatusCode, raw)
		}
		if resp.ContentLength != int64(len(raw)) {
			t.Fatalf("post %s ContentLength %d body %d", body, resp.ContentLength, len(raw))
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("post %s took %v", body, elapsed)
		}
	}
}
