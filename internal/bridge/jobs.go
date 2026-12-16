package bridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Background jobs for long commands, so a caller is not stuck behind
// the one-shot run_command path (and its client-side timeout). Job
// stdout/stderr are written to temp files on disk, never held only in
// memory, and job_output pages them back by byte offset.

type job struct {
	id         string
	command    string
	dir        string
	stdoutPath string
	stderrPath string
	child      *exec.Cmd
	done       chan struct{}
	mu         sync.Mutex
	state      string // running, done, killed
	killed     bool
	exitCode   int
	startedAt  time.Time
	finishedAt time.Time
}

func newJobID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// blockedCommand is the default deny list for run_job: shutdown/restart,
// killing processes, and deleting files. job_kill is the only supported
// way to stop a job, and it can only stop jobs this bridge started.
func blockedCommand(command string) string {
	lower := strings.ToLower(command)
	for _, token := range []string{"shutdown", "restart-computer", "stop-computer", "taskkill", "stop-process", "remove-item", "format ", "diskpart", "bcdedit"} {
		if strings.Contains(lower, token) {
			return token
		}
	}
	for _, token := range []string{" del ", " erase ", " rmdir ", " rd "} {
		if strings.Contains(" "+lower+" ", token) {
			return strings.TrimSpace(token)
		}
	}
	return ""
}

func (b *Bridge) lookupJob(id string) (*job, error) {
	if id == "" {
		return nil, fmt.Errorf("job_id 不能为空")
	}
	b.jobsMu.Lock()
	defer b.jobsMu.Unlock()
	j, ok := b.jobs[id]
	if !ok {
		return nil, fmt.Errorf("未知任务：%s", id)
	}
	return j, nil
}

func (b *Bridge) startJob(ctx context.Context, command string) (string, error) {
	if n := len([]rune(command)); n == 0 || n > 8000 {
		return "", fmt.Errorf("命令长度须为 1–8000")
	}
	if token := blockedCommand(command); token != "" {
		return "", fmt.Errorf("命令被默认策略拒绝（含 %s）：请用 job_kill 停本桥任务，不要删文件、杀进程或关机重启", token)
	}
	id, err := newJobID()
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "tutulebridge-job-")
	if err != nil {
		return "", err
	}
	stdoutPath := filepath.Join(dir, "stdout.txt")
	stderrPath := filepath.Join(dir, "stderr.txt")
	outFile, err := os.Create(stdoutPath)
	if err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	errFile, err := os.Create(stderrPath)
	if err != nil {
		outFile.Close()
		os.RemoveAll(dir)
		return "", err
	}
	child, err := startShell(b.ctx, command, b.opts.Root, outFile, errFile)
	if err != nil {
		outFile.Close()
		errFile.Close()
		os.RemoveAll(dir)
		return "", err
	}
	j := &job{id: id, command: command, dir: dir, stdoutPath: stdoutPath, stderrPath: stderrPath, child: child, done: make(chan struct{}), state: "running", exitCode: -1, startedAt: time.Now().UTC()}
	go func() {
		err := child.Wait()
		outFile.Close()
		errFile.Close()
		j.mu.Lock()
		j.finishedAt = time.Now().UTC()
		if j.killed {
			j.state = "killed"
		} else {
			j.state = "done"
		}
		if err == nil {
			j.exitCode = 0
		} else {
			j.exitCode = exitCodeOf(child)
		}
		j.mu.Unlock()
		close(j.done)
	}()
	b.jobsMu.Lock()
	b.jobs[id] = j
	b.jobsMu.Unlock()
	return jsonText(map[string]any{"job_id": id, "state": "running", "started_at": j.startedAt.Format(time.RFC3339)}), nil
}

func (b *Bridge) jobState(j *job) (string, int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.state, j.exitCode
}

func readStreamAt(path string, offset int64, limit int64) (string, int64, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", 0, false, err
	}
	if offset > info.Size() {
		offset = info.Size()
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", 0, false, err
	}
	buf := make([]byte, limit)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return "", 0, false, err
	}
	return string(buf[:n]), info.Size(), offset+int64(n) >= info.Size(), nil
}

func (b *Bridge) jobOutput(jobID, stream, offsetStr string) (string, error) {
	j, err := b.lookupJob(jobID)
	if err != nil {
		return "", err
	}
	if stream != "stdout" && stream != "stderr" && stream != "both" {
		return "", fmt.Errorf("stream 须为 stdout、stderr 或 both")
	}
	offset, err := strconv.ParseInt(strings.TrimSpace(offsetStr), 10, 64)
	if err != nil || offset < 0 {
		return "", fmt.Errorf("offset 须为非负整数")
	}
	state, exitCode := b.jobState(j)
	out := map[string]any{"job_id": j.id, "state": state, "exit_code": exitCode, "started_at": j.startedAt.Format(time.RFC3339)}
	if stream == "stdout" || stream == "both" {
		text, size, eof, err := readStreamAt(j.stdoutPath, offset, 65536)
		if err != nil {
			return "", err
		}
		out["stdout"] = text
		out["stdout_size"] = size
		out["stdout_next_offset"] = offset + int64(len(text))
		out["stdout_eof"] = eof
	}
	if stream == "stderr" || stream == "both" {
		text, size, eof, err := readStreamAt(j.stderrPath, offset, 65536)
		if err != nil {
			return "", err
		}
		out["stderr"] = text
		out["stderr_size"] = size
		out["stderr_next_offset"] = offset + int64(len(text))
		out["stderr_eof"] = eof
	}
	return jsonText(out), nil
}

func (b *Bridge) jobWait(jobID, timeoutStr string) (string, error) {
	j, err := b.lookupJob(jobID)
	if err != nil {
		return "", err
	}
	seconds, err := strconv.Atoi(strings.TrimSpace(timeoutStr))
	if err != nil || seconds < 1 || seconds > 300 {
		return "", fmt.Errorf("timeout_seconds 须为 1–300 的整数")
	}
	select {
	case <-j.done:
	case <-time.After(time.Duration(seconds) * time.Second):
	}
	state, exitCode := b.jobState(j)
	return jsonText(map[string]any{"job_id": j.id, "state": state, "exit_code": exitCode, "timed_out": state == "running"}), nil
}

func (b *Bridge) jobKill(jobID string) (string, error) {
	j, err := b.lookupJob(jobID)
	if err != nil {
		return "", err
	}
	state, _ := b.jobState(j)
	if state != "running" {
		_, exitCode := b.jobState(j)
		return jsonText(map[string]any{"job_id": j.id, "state": state, "exit_code": exitCode}), nil
	}
	j.mu.Lock()
	j.killed = true
	j.mu.Unlock()
	killTree(j.child)
	select {
	case <-j.done:
	case <-time.After(5 * time.Second):
	}
	state, exitCode := b.jobState(j)
	return jsonText(map[string]any{"job_id": j.id, "state": state, "exit_code": exitCode}), nil
}

func (b *Bridge) killAllJobs() {
	b.jobsMu.Lock()
	jobs := make([]*job, 0, len(b.jobs))
	for _, j := range b.jobs {
		jobs = append(jobs, j)
	}
	b.jobsMu.Unlock()
	for _, j := range jobs {
		state, _ := b.jobState(j)
		if state == "running" {
			j.mu.Lock()
			j.killed = true
			j.mu.Unlock()
			killTree(j.child)
		}
	}
}
