package bridge

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tutulebridge/tutulebridge/internal/security"
	"github.com/tutulebridge/tutulebridge/internal/tailnet"
)

type Options struct {
	Root    string
	Token   string
	Timeout time.Duration
	Profile func() security.Profile
	// PublicPower reports whether power profile is unlocked for
	// public-tunnel requests; otherwise they clamp to standard.
	PublicPower func() bool
	Paused      func() bool
	// Snapshot is called before overwriting an existing file.
	Snapshot func(rel string) error
	Audit    func(security.AuditEntry)
	Log      func(string)
	// Run overrides shell execution (tests).
	Run func(ctx context.Context, command, root string) (string, error)
}

type Bridge struct {
	opts      Options
	root      *os.Root
	srvs      []*http.Server
	ctx       context.Context
	cancel    context.CancelFunc
	once      sync.Once
	limiter   *security.Limiter
	jobsMu    sync.Mutex
	jobs      map[string]*job
	backupsMu sync.Mutex
	backups   map[string]string
}

func New(o Options) (*Bridge, error) {
	root, err := ValidateRoot(o.Root)
	if err != nil {
		return nil, err
	}
	if len(o.Token) < 32 || len(o.Token) > 256 {
		return nil, fmt.Errorf("bridge token length invalid")
	}
	if o.Timeout == 0 {
		o.Timeout = 60 * time.Second
	}
	if o.Timeout < time.Second || o.Timeout > 300*time.Second {
		return nil, fmt.Errorf("command timeout must be 1-300 seconds")
	}
	ro, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	o.Root = root
	if o.Log == nil {
		o.Log = func(string) {}
	}
	if o.Profile == nil {
		o.Profile = func() security.Profile { return security.Standard }
	}
	if o.Paused == nil {
		o.Paused = func() bool { return false }
	}
	if o.Run == nil {
		o.Run = runShell
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Bridge{opts: o, root: ro, ctx: ctx, cancel: cancel,
		limiter: security.NewLimiter(20, 40, 4),
		jobs:    map[string]*job{}, backups: map[string]string{}}, nil
}

// Handler returns the MCP handler. requireToken enforces Bearer auth;
// tailnetOnly rejects non-tailnet sources (scheme-B channel).
func (b *Bridge) Handler(requireToken, tailnetOnly bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.serve(w, r, requireToken, tailnetOnly, false)
	})
}

// PublicHandler serves public-tunnel traffic: Bearer token always
// required, profile clamped to standard unless power is unlocked.
func (b *Bridge) PublicHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.serve(w, r, true, false, true)
	})
}

// Start listens on addr. Loopback and tailnet addresses only.
func (b *Bridge) Start(addr string, requireToken, tailnetOnly bool) (string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(host)
	if ip == nil || !(ip.IsLoopback() || tailnet.IsTailnetIP(ip)) {
		return "", fmt.Errorf("bridge only listens on loopback or tailnet addresses")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	srv := &http.Server{Handler: b.Handler(requireToken, tailnetOnly),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384,
		BaseContext: func(net.Listener) context.Context { return b.ctx }}
	b.srvs = append(b.srvs, srv)
	go srv.Serve(ln)
	return ln.Addr().String(), nil
}

func (b *Bridge) Stop() {
	b.once.Do(func() {
		b.killAllJobs()
		b.cancel()
		for _, srv := range b.srvs {
			ctx, c := context.WithTimeout(context.Background(), 3*time.Second)
			if srv.Shutdown(ctx) != nil {
				srv.Close()
			}
			c()
		}
		b.root.Close()
	})
}

// writeJSON sends one complete JSON response with an explicit
// Content-Length and flushes immediately. Chunked/streamed replies
// can hang behind tunnel proxies (e.g. Tailscale Funnel) that buffer
// until the connection closes, so never stream MCP responses.
func writeJSON(w http.ResponseWriter, code int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"encode error"}}`)
		code = 500
	}
	raw = append(raw, '\n')
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(code)
	_, _ = w.Write(raw)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func reply(w http.ResponseWriter, v any) {
	writeJSON(w, 200, v)
}

// emptyStatus answers a bare status code with Content-Length: 0 so
// proxies and clients never wait for a body that will not come.
func emptyStatus(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(code)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}
func rpcError(w http.ResponseWriter, id any, code int, msg string) {
	reply(w, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
}

// reject answers with an explicit JSON error and an audit entry.
// Never silently drop a connection: callers must see why.
func (b *Bridge) reject(w http.ResponseWriter, r *http.Request, code int, msg string) {
	source := r.RemoteAddr
	if h, _, e := net.SplitHostPort(source); e == nil {
		source = h
	}
	if b.opts.Audit != nil {
		b.opts.Audit(security.AuditEntry{Source: source, Tool: "(rejected)", OK: false,
			Error: msg})
	}
	if b.opts.Log != nil {
		b.opts.Log("rejected " + source + ": " + msg)
	}
	writeJSON(w, code, map[string]any{"error": msg, "source": source})
}

func (b *Bridge) serve(w http.ResponseWriter, r *http.Request, requireToken, tailnetOnly, public bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if tailnetOnly && !tailnet.IsTailnetAddr(r.RemoteAddr) {
		b.reject(w, r, 403, "source is not in the tailnet range 100.64.0.0/10")
		return
	}
	if _, hasOrigin := r.Header["Origin"]; hasOrigin {
		b.reject(w, r, 403, "Origin header not allowed")
		return
	}
	if requireToken {
		want := sha256.Sum256([]byte("Bearer " + b.opts.Token))
		got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			b.reject(w, r, 401, "missing or invalid bearer token")
			return
		}
	}
	if r.URL.Path != "/mcp" {
		emptyStatus(w, 404)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		emptyStatus(w, 405)
		return
	}
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" {
		emptyStatus(w, 415)
		return
	}
	source := r.RemoteAddr
	if h, _, e := net.SplitHostPort(source); e == nil {
		source = h
	}
	release, ok := b.limiter.Acquire(source)
	if !ok {
		w.Header().Set("Retry-After", "1")
		emptyStatus(w, 429)
		return
	}
	defer release()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 3000000))
	if err != nil {
		emptyStatus(w, 413)
		return
	}
	var request struct {
		Version string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if !json.Valid(raw) {
		rpcError(w, nil, -32700, "Parse error")
		return
	}
	if err = json.Unmarshal(raw, &request); err != nil || request.Version != "2.0" || request.Method == "" {
		rpcError(w, nil, -32600, "Invalid request")
		return
	}
	if len(request.ID) == 0 {
		emptyStatus(w, 202)
		return
	}
	var id any
	if err = json.Unmarshal(request.ID, &id); err != nil {
		rpcError(w, nil, -32600, "Invalid id")
		return
	}
	switch id.(type) {
	case string, float64, nil:
	default:
		rpcError(w, nil, -32600, "Invalid id")
		return
	}
	profile := b.opts.Profile()
	if public && profile == security.Power &&
		(b.opts.PublicPower == nil || !b.opts.PublicPower()) {
		profile = security.Standard
	}
	var result any
	switch request.Method {
	case "initialize":
		instructions := fmt.Sprintf("Tutulebridge profile: %s. Only relative project paths are allowed. Shell commands are NOT sandboxed and can access resources outside the project. Standard profile restricts run_command to an allowlist; power profile enables background jobs.", profile)
		result = map[string]any{"protocolVersion": negotiateProtocol(request.Params), "capabilities": map[string]any{"tools": map[string]any{"listChanged": false}}, "serverInfo": map[string]any{"name": "tutulebridge", "version": "0.1.0"}, "instructions": instructions}
	case "ping":
		result = map[string]any{}
	case "tools/list":
		result = map[string]any{"tools": b.tools(profile)}
	case "tools/call":
		text, toolName, pathArg, e := b.call(r.Context(), request.Params, profile)
		if b.opts.Audit != nil {
			entry := security.AuditEntry{Source: source, Profile: string(profile), Tool: toolName, Path: pathArg, OK: e == nil}
			if e != nil {
				entry.Error = e.Error()
			}
			b.opts.Audit(entry)
		}
		if e != nil {
			text = e.Error()
		}
		result = map[string]any{"content": []any{map[string]any{"type": "text", "text": security.Redact(text)}}, "isError": e != nil}
	default:
		rpcError(w, id, -32601, "Method not found")
		return
	}
	reply(w, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

// supportedProtocols lists MCP protocol versions this bridge speaks,
// newest first. Negotiation echoes the client version when supported.
var supportedProtocols = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// negotiateProtocol picks the initialize response protocolVersion:
// the client requested version if supported, else 2025-06-18 (a
// widely supported fallback, per MCP version negotiation rules the
// client then decides whether to continue).
func negotiateProtocol(params json.RawMessage) string {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(params) > 0 {
		_ = json.Unmarshal(params, &p)
	}
	for _, v := range supportedProtocols {
		if p.ProtocolVersion == v {
			return v
		}
	}
	return "2025-06-18"
}

func (b *Bridge) call(ctx context.Context, raw json.RawMessage, profile security.Profile) (string, string, string, error) {
	var p struct {
		Name      string                     `json:"name"`
		Arguments map[string]json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(raw, &p) != nil || p.Arguments == nil {
		return "", p.Name, "", fmt.Errorf("tool arguments must be an object")
	}
	required := map[string][]string{"list_directory": {"path"}, "read_file": {"path"}, "search_files": {"path", "query"}, "write_file": {"path", "content"}, "run_command": {"command"}, "list_processes": {}, "file_info": {"path"}, "read_chunk": {"path", "offset", "length"}, "write_chunk": {"path", "offset", "data"}, "run_job": {"command"}, "job_output": {"job_id", "stream", "offset"}, "job_wait": {"job_id", "timeout_seconds"}, "job_kill": {"job_id"}}
	keys, ok := required[p.Name]
	if !ok {
		return "", p.Name, "", fmt.Errorf("unknown tool")
	}
	if len(keys) != len(p.Arguments) {
		return "", p.Name, "", fmt.Errorf("missing or extra arguments")
	}
	args := map[string]string{}
	for _, key := range keys {
		v, ok := p.Arguments[key]
		if !ok || string(v) == "null" || json.Unmarshal(v, new(string)) != nil {
			return "", p.Name, "", fmt.Errorf("argument %s must be a string", key)
		}
		var s string
		json.Unmarshal(v, &s)
		args[key] = s
	}
	if err := security.Allowed(profile, p.Name, args["command"]); err != nil {
		return "", p.Name, args["path"], err
	}
	if b.opts.Paused() && security.IsWriteTool(p.Name) {
		return "", p.Name, args["path"], fmt.Errorf("writes are paused from the local panel (423)")
	}
	b.opts.Log("call " + p.Name)
	switch p.Name {
	case "run_command":
		command := args["command"]
		if n := utf8.RuneCountInString(command); n == 0 || n > 8000 {
			return "", p.Name, "", fmt.Errorf("command length must be 1-8000")
		}
		ctx, c := context.WithTimeout(ctx, b.opts.Timeout)
		defer c()
		text, err := b.opts.Run(ctx, command, b.opts.Root)
		return text, p.Name, "", err
	case "list_processes":
		text, err := b.listProcesses()
		return text, p.Name, "", err
	case "run_job":
		text, err := b.startJob(ctx, args["command"])
		return text, p.Name, "", err
	case "job_output":
		text, err := b.jobOutput(args["job_id"], args["stream"], args["offset"])
		return text, p.Name, "", err
	case "job_wait":
		text, err := b.jobWait(args["job_id"], args["timeout_seconds"])
		return text, p.Name, "", err
	case "job_kill":
		text, err := b.jobKill(args["job_id"])
		return text, p.Name, "", err
	}
	path, err := b.relative(args["path"])
	if err != nil {
		return "", p.Name, args["path"], err
	}
	var text string
	switch p.Name {
	case "list_directory":
		text, err = b.list(path)
	case "read_file":
		var v []byte
		v, err = b.read(path)
		text = strings.TrimPrefix(string(v), "\ufeff")
	case "search_files":
		text, err = b.search(ctx, path, args["query"])
	case "write_file":
		text, err = b.write(ctx, path, args["content"])
	case "file_info":
		text, err = b.fileInfo(path)
	case "read_chunk":
		text, err = b.readChunk(path, args["offset"], args["length"])
	case "write_chunk":
		text, err = b.writeChunk(ctx, path, args["offset"], args["data"])
	default:
		err = errors.New("tool not implemented")
	}
	return text, p.Name, path, err
}

func (b *Bridge) tools(profile security.Profile) []any {
	visible := security.VisibleTools(profile)
	path := map[string]any{"type": "string", "description": "Relative project path; use . for project root"}
	str := func(n int) any { return map[string]any{"type": "string", "maxLength": n} }
	tool := func(name, desc string, props map[string]any, keys ...string) any {
		return map[string]any{"name": name, "description": desc, "inputSchema": map[string]any{"type": "object", "properties": props, "required": keys, "additionalProperties": false}}
	}
	all := []any{
		tool("list_directory", "List up to 200 immediate entries. No recursive traversal.", map[string]any{"path": path}, "path"),
		tool("read_file", "Read UTF-8 text up to 128 KiB. Rejects links, hidden/credential files, and paths outside the project.", map[string]any{"path": path}, "path"),
		tool("search_files", "Literal case-insensitive search. Up to 300 files, 100 matches, 5 seconds; skips links and sensitive/generated names.", map[string]any{"path": path, "query": str(200)}, "path", "query"),
		tool("list_processes", "List processes: name, PID, exe path, parent PID, start time. Read-only. Arguments must be an empty object {}.", map[string]any{}),
		tool("file_info", "Size, modification time and SHA256 for a project file. Read-only; works for binary files too.", map[string]any{"path": path}, "path"),
		tool("read_chunk", "Read a byte range as base64. offset and length are decimal strings. Single chunk at most 1 MiB. Read-only.", map[string]any{"path": path, "offset": str(20), "length": str(20)}, "path", "offset", "length"),
		tool("write_file", "Create or replace UTF-8 text up to 128 KiB. Parent directory must exist. A checkpoint snapshot is taken before overwriting.", map[string]any{"path": path, "content": str(MaxFile)}, "path", "content"),
		tool("write_chunk", "Write base64 bytes at a byte offset. Checkpoint snapshot plus timestamped backup before first write to an existing file. Single chunk at most 1 MiB; resulting file at most 64 MiB. Parent must exist; append only at file size.", map[string]any{"path": path, "offset": str(20), "data": str(1400000)}, "path", "offset", "data"),
		tool("run_command", "One-shot shell command (PowerShell on Windows, sh elsewhere). NOT SANDBOXED. Standard profile: allowlisted programs only, no chaining. Power profile: full shell.", map[string]any{"command": str(8000)}, "command"),
		tool("run_job", "Power profile only. Start a long command as a background job; output goes to temp files. Default deny: shutdown/restart, kill, delete, format.", map[string]any{"command": str(8000)}, "command"),
		tool("job_output", "Read job output: up to 64 KiB per stream from byte offset.", map[string]any{"job_id": str(64), "stream": str(10), "offset": str(20)}, "job_id", "stream", "offset"),
		tool("job_wait", "Wait for a job, up to timeout_seconds (1-300).", map[string]any{"job_id": str(64), "timeout_seconds": str(10)}, "job_id", "timeout_seconds"),
		tool("job_kill", "Kill only a job started by this bridge.", map[string]any{"job_id": str(64)}, "job_id"),
	}
	out := []any{}
	for _, t := range all {
		name := t.(map[string]any)["name"].(string)
		if visible[name] {
			out = append(out, t)
		}
	}
	return out
}
