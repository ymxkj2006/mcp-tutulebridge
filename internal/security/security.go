package security

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Profile string

const (
	Readonly Profile = "readonly"
	Standard Profile = "standard"
	Power    Profile = "power"
)

func ParseProfile(s string) (Profile, error) {
	switch Profile(strings.ToLower(strings.TrimSpace(s))) {
	case Readonly, Standard, Power:
		return Profile(strings.ToLower(strings.TrimSpace(s))), nil
	}
	return "", fmt.Errorf("invalid profile %q", s)
}

var readonlyTools = map[string]bool{
	"list_directory": true, "read_file": true, "search_files": true,
	"list_processes": true, "file_info": true, "read_chunk": true,
}
var standardTools = map[string]bool{
	"write_file": true, "write_chunk": true, "run_command": true,
}
var powerTools = map[string]bool{
	"run_job": true, "job_output": true, "job_wait": true, "job_kill": true,
}

func KnownTool(name string) bool {
	return readonlyTools[name] || standardTools[name] || powerTools[name]
}

func IsWriteTool(name string) bool {
	return name == "write_file" || name == "write_chunk" || name == "run_command" || name == "run_job"
}

// Allowed reports whether profile may call tool. command is only used for run_command.
func Allowed(p Profile, tool, command string) error {
	if !KnownTool(tool) {
		return fmt.Errorf("unknown tool")
	}
	if readonlyTools[tool] {
		return nil
	}
	if p == Readonly {
		return fmt.Errorf("tool %s requires standard or power profile (current: readonly)", tool)
	}
	if standardTools[tool] {
		if tool == "run_command" && p == Standard {
			return CheckAllowlist(command)
		}
		return nil
	}
	if p != Power {
		return fmt.Errorf("tool %s requires power profile (current: %s)", tool, p)
	}
	return nil
}

func VisibleTools(p Profile) map[string]bool {
	out := map[string]bool{}
	for t := range readonlyTools {
		out[t] = true
	}
	if p == Standard || p == Power {
		for t := range standardTools {
			out[t] = true
		}
	}
	if p == Power {
		for t := range powerTools {
			out[t] = true
		}
	}
	return out
}

var allowlist = map[string]bool{
	"git": true, "rg": true, "go": true, "npm": true, "bun": true,
	"cargo": true, "pytest": true, "python": true, "python3": true,
	"node": true, "ls": true, "dir": true, "cat": true, "type": true,
	"echo": true, "pwd": true, "whoami": true, "hostname": true,
	"get-childitem": true, "get-content": true, "get-location": true,
}

// CheckAllowlist restricts standard-profile run_command to a single
// allowlisted program with no shell chaining or redirection.
func CheckAllowlist(command string) error {
	c := strings.TrimSpace(command)
	if c == "" {
		return fmt.Errorf("empty command")
	}
	if strings.ContainsAny(c, ";&|><`\n\r") || strings.Contains(c, "$(") || strings.Contains(c, "&&") {
		return fmt.Errorf("standard profile: shell chaining/redirection is not allowed; switch to power for full shell")
	}
	fields := strings.Fields(c)
	prog := strings.ToLower(fields[0])
	prog = strings.TrimSuffix(prog, ".exe")
	if i := strings.LastIndexAny(prog, `/\`); i >= 0 {
		prog = prog[i+1:]
	}
	if !allowlist[prog] {
		return fmt.Errorf("standard profile: %q is not in the command allowlist; switch to power for full shell", prog)
	}
	return nil
}

// SensitiveName reports whether a single path element is blocked.
func SensitiveName(name string) bool {
	n := strings.ToLower(name)
	if n == "." {
		return false
	}
	if strings.HasPrefix(n, ".") {
		return true
	}
	switch n {
	case "node_modules", "bin", "obj", "dist", "id_rsa", "id_ed25519",
		"credentials", "auth.json", "ngrok.yml", ".tutulebridge-checkpoints":
		return true
	}
	return strings.HasSuffix(n, ".pem") || strings.HasSuffix(n, ".pfx") ||
		strings.HasSuffix(n, ".key") || strings.HasPrefix(n, "token-") ||
		strings.HasPrefix(n, "arena-accounts-")
}

var redactPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._\-+/=]{8,}`),
	regexp.MustCompile(`(?i)((?:api[_-]?key|token|secret|password)\s*[:=]\s*)[^\s"',}]{4,}`),
	regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`),
	regexp.MustCompile(`(?i)(set-cookie\s*:\s*)[^\r\n]+`),
}

func Redact(s string) string {
	for _, re := range redactPatterns {
		s = re.ReplaceAllString(s, "${1}[redacted]")
	}
	return s
}

type AuditEntry struct {
	Time    string `json:"time"`
	Source  string `json:"source"`
	Profile string `json:"profile"`
	Tool    string `json:"tool"`
	Path    string `json:"path,omitempty"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

type AuditLog struct {
	mu      sync.Mutex
	entries []AuditEntry
	max     int
}

func NewAuditLog(max int) *AuditLog {
	if max <= 0 {
		max = 200
	}
	return &AuditLog{max: max}
}

func (a *AuditLog) Add(e AuditEntry) {
	if e.Time == "" {
		e.Time = time.Now().Format(time.RFC3339)
	}
	e.Error = Redact(e.Error)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, e)
	if len(a.entries) > a.max {
		a.entries = a.entries[len(a.entries)-a.max:]
	}
}

func (a *AuditLog) List() []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]AuditEntry, len(a.entries))
	copy(out, a.entries)
	// newest first
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// Limiter is a per-source token bucket plus concurrency cap.
type Limiter struct {
	mu       sync.Mutex
	buckets  map[string]*bucket
	rate     float64 // tokens per second
	burst    float64
	maxConc  int
	inflight map[string]int
	now      func() time.Time
}
type bucket struct {
	tokens float64
	last   time.Time
}

func NewLimiter(ratePerSec, burst float64, maxConcurrent int) *Limiter {
	return &Limiter{buckets: map[string]*bucket{}, rate: ratePerSec, burst: burst,
		maxConc: maxConcurrent, inflight: map[string]int{}, now: time.Now}
}

// Acquire returns a release func, or false if rate/concurrency exceeded.
func (l *Limiter) Acquire(source string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.maxConc > 0 && l.inflight[source] >= l.maxConc {
		return nil, false
	}
	b, ok := l.buckets[source]
	now := l.now()
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[source] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return nil, false
	}
	b.tokens--
	l.inflight[source]++
	return func() {
		l.mu.Lock()
		l.inflight[source]--
		l.mu.Unlock()
	}, true
}
