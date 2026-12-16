// Package tooldl implements one-click download of the external
// tunnel tools (cloudflared, ngrok) from their official channels
// into the per-user data directory. Binaries are never embedded
// in or redistributed with tutulebridge; each user downloads
// directly from the vendor.
package tooldl

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tutulebridge/tutulebridge/internal/procutil"
)

// Progress is the live state of one tool download, shown in the
// panel/window while it runs and after it finishes or fails.
type Progress struct {
	Tool       string `json:"tool"`
	Running    bool   `json:"running"`
	Done       bool   `json:"done"`
	Phase      string `json:"phase,omitempty"`
	Percent    int    `json:"percent"`
	Downloaded int64  `json:"downloaded"`
	Total      int64  `json:"total"`
	Path       string `json:"path,omitempty"`
	Version    string `json:"version,omitempty"`
	Size       int64  `json:"size,omitempty"`
	Message    string `json:"message,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Official download sources. cloudflared comes from the latest
// Cloudflare GitHub release; ngrok from the ngrok CDN zip linked
// by ngrok.com/download (bin.ngrok.com, legacy bin.equinox.io
// mirror of the same official channel as fallback).
func cloudflaredURLs(goos, goarch string) ([]string, string, error) {
	var asset string
	switch goos {
	case "windows":
		switch goarch {
		case "amd64", "arm64", "386":
			asset = "cloudflared-windows-" + goarch + ".exe"
		}
	case "linux":
		switch goarch {
		case "amd64", "arm64", "386":
			asset = "cloudflared-linux-" + goarch
		}
	}
	if asset == "" {
		return nil, "", fmt.Errorf("one-click cloudflared download is not available for %s/%s; use the official download page", goos, goarch)
	}
	return []string{"https://github.com/cloudflare/cloudflared/releases/latest/download/" + asset}, asset, nil
}

func ngrokURLs(goos, goarch string) ([]string, string, error) {
	var asset, exe string
	switch goos {
	case "windows":
		exe = "ngrok.exe"
		switch goarch {
		case "amd64", "arm64", "386":
			asset = "ngrok-v3-stable-windows-" + goarch + ".zip"
		}
	case "darwin":
		exe = "ngrok"
		switch goarch {
		case "amd64", "arm64":
			asset = "ngrok-v3-stable-darwin-" + goarch + ".zip"
		}
	}
	if asset == "" {
		return nil, "", fmt.Errorf("one-click ngrok download is not available for %s/%s; use the official download page", goos, goarch)
	}
	return []string{
		"https://bin.ngrok.com/c/bNyj1mQVY4c/" + asset,
		"https://bin.equinox.io/c/bNyj1mQVY4c/" + asset,
	}, exe, nil
}

// Download fetches tool ("cloudflared" or "ngrok") into dir,
// reporting progress, and returns the final progress state.
// verifyNgrok (Authenticode check on Windows) must pass before a
// downloaded ngrok.exe is put in place; on failure the temp file
// is removed and any existing ngrok.exe is left untouched.
func Download(tool, dir string, verifyNgrok func(string) error, report func(Progress)) (Progress, error) {
	p := Progress{Tool: tool, Running: true, Phase: "starting"}
	emit := func() {
		if report != nil {
			report(p)
		}
	}
	emit()
	if err := os.MkdirAll(dir, 0700); err != nil {
		p.Running = false
		p.Phase = "failed"
		p.Error = fmt.Sprintf("cannot create tools directory %s: %v", dir, err)
		emit()
		return p, fmt.Errorf("%s", p.Error)
	}
	var err error
	switch tool {
	case "cloudflared":
		err = downloadCloudflared(dir, &p, emit)
	case "ngrok":
		err = downloadNgrok(dir, verifyNgrok, &p, emit)
	default:
		err = fmt.Errorf("unknown tool %q", tool)
	}
	p.Running = false
	if err != nil {
		p.Error = err.Error()
		p.Phase = "failed"
		emit()
		return p, err
	}
	p.Done = true
	p.Phase = "done"
	p.Percent = 100
	emit()
	return p, nil
}

func downloadCloudflared(dir string, p *Progress, emit func()) error {
	urls, asset, err := cloudflaredURLs(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	dest := filepath.Join(dir, asset)
	p.Phase = "downloading from github.com/cloudflare/cloudflared latest release"
	emit()
	size, err := downloadTo(urls, dest, 1<<20, p, emit)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dest, 0755)
	}
	p.Phase = "verifying version"
	emit()
	ver, err := runVersion(dest, "--version")
	if err != nil {
		return fmt.Errorf("downloaded %s (%d bytes) but --version failed, not using it: %w", dest, size, err)
	}
	p.Path, p.Version, p.Size = dest, ver, size
	p.Message = fmt.Sprintf("cloudflared downloaded to %s (%d bytes): %s", dest, size, ver)
	return nil
}

func downloadNgrok(dir string, verifyNgrok func(string) error, p *Progress, emit func()) error {
	urls, exe, err := ngrokURLs(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	zipPath := filepath.Join(dir, "ngrok-download.zip")
	defer os.Remove(zipPath)
	p.Phase = "downloading from official ngrok CDN"
	emit()
	if _, err := downloadTo(urls, zipPath, 1<<20, p, emit); err != nil {
		return err
	}
	p.Phase = "extracting ngrok.exe"
	emit()
	tmpExe := filepath.Join(dir, exe+".part")
	defer os.Remove(tmpExe)
	size, err := extractExe(zipPath, exe, tmpExe)
	if err != nil {
		return err
	}
	if size < 1<<20 {
		return fmt.Errorf("extracted %s is only %d bytes; refusing to use it", exe, size)
	}
	if verifyNgrok != nil {
		p.Phase = "verifying Authenticode signature"
		emit()
		if err := verifyNgrok(tmpExe); err != nil {
			return fmt.Errorf("ngrok signature check failed, refusing to use the downloaded file: %w", err)
		}
	}
	dest := filepath.Join(dir, exe)
	if err := os.Rename(tmpExe, dest); err != nil {
		return fmt.Errorf("cannot put ngrok.exe in place at %s (is ngrok running?): %w", dest, err)
	}
	p.Phase = "verifying version"
	emit()
	ver, err := runVersion(dest, "version")
	if err != nil {
		return fmt.Errorf("ngrok.exe signature is Valid but version check failed, not using it: %w", err)
	}
	p.Path, p.Version, p.Size = dest, ver, size
	p.Message = fmt.Sprintf("ngrok downloaded to %s (%d bytes), signature Valid: %s", dest, size, ver)
	return nil
}

// downloadTo streams the first URL that works to dest (via a
// .part file, renamed only when complete and size-checked).
func downloadTo(urls []string, dest string, minSize int64, p *Progress, emit func()) (int64, error) {
	var lastErr error
	for _, url := range urls {
		size, err := downloadOne(url, dest, minSize, p, emit)
		if err == nil {
			return size, nil
		}
		lastErr = err
	}
	return 0, lastErr
}

func downloadOne(url, dest string, minSize int64, p *Progress, emit func()) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "tutulebridge")
	resp, err := httpClient().Do(req)
	if err != nil {
		return 0, fmt.Errorf("download failed from %s: %w (check network/proxy, or use the official download page)", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("download failed from %s: HTTP %s (check network/proxy, or use the official download page)", url, resp.Status)
	}
	part := dest + ".part"
	f, err := os.Create(part)
	if err != nil {
		return 0, fmt.Errorf("cannot write %s: %w", part, err)
	}
	p.Total = resp.ContentLength
	p.Downloaded = 0
	p.Percent = 0
	emit()
	// Stall guard: abort with a clear error instead of hanging
	// when the connection delivers no bytes (e.g. GitHub CDN
	// unreachable without a proxy).
	var lastByte atomic.Int64
	lastByte.Store(time.Now().Unix())
	var stalled atomic.Bool
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		tick := time.NewTicker(10 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-stopWatch:
				return
			case <-tick.C:
				if time.Now().Unix()-lastByte.Load() > 90 {
					stalled.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	buf := make([]byte, 256<<10)
	var written int64
	lastEmit := int64(-1)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				os.Remove(part)
				return 0, fmt.Errorf("cannot write %s: %w", part, werr)
			}
			written += int64(n)
			lastByte.Store(time.Now().Unix())
			p.Downloaded = written
			if p.Total > 0 {
				p.Percent = int(written * 100 / p.Total)
			}
			if written-lastEmit >= 256<<10 {
				lastEmit = written
				emit()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			os.Remove(part)
			if stalled.Load() {
				return 0, fmt.Errorf("download stalled from %s: no data for 90s after %d bytes (check network/proxy, or use the official download page)", url, written)
			}
			return 0, fmt.Errorf("download interrupted from %s after %d bytes: %w", url, written, rerr)
		}
	}
	if err := f.Close(); err != nil {
		os.Remove(part)
		return 0, fmt.Errorf("cannot finish %s: %w", part, err)
	}
	// Close before rename: Windows refuses to overwrite a file
	// that still has an open handle.
	if p.Total > 0 && written != p.Total {
		os.Remove(part)
		return 0, fmt.Errorf("download size mismatch from %s: got %d bytes, expected %d", url, written, p.Total)
	}
	if written < minSize {
		os.Remove(part)
		return 0, fmt.Errorf("download from %s is only %d bytes; refusing to use it", url, written)
	}
	if err := os.Rename(part, dest); err != nil {
		os.Remove(part)
		return 0, fmt.Errorf("cannot put downloaded file in place at %s (is it running?): %w", dest, err)
	}
	p.Downloaded = written
	if p.Total > 0 {
		p.Percent = 100
	}
	emit()
	return written, nil
}

// extractExe pulls only the named executable out of the zip
// (no path traversal: entry base name must match exactly).
func extractExe(zipPath, exe, dest string) (int64, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, fmt.Errorf("downloaded ngrok zip cannot be opened: %w", err)
	}
	defer r.Close()
	for _, entry := range r.File {
		if filepath.Base(entry.Name) != exe || strings.Contains(entry.Name, "..") {
			continue
		}
		rc, err := entry.Open()
		if err != nil {
			return 0, fmt.Errorf("cannot extract %s from zip: %w", exe, err)
		}
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
		if err != nil {
			rc.Close()
			return 0, fmt.Errorf("cannot write %s: %w", dest, err)
		}
		n, copyErr := io.Copy(f, io.LimitReader(rc, 512<<20))
		rc.Close()
		closeErr := f.Close()
		if copyErr != nil {
			return 0, fmt.Errorf("cannot extract %s from zip: %w", exe, copyErr)
		}
		if closeErr != nil {
			return 0, fmt.Errorf("cannot finish %s: %w", dest, closeErr)
		}
		return n, nil
	}
	return 0, fmt.Errorf("downloaded ngrok zip does not contain %s", exe)
}

func runVersion(path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	procutil.Hide(cmd)
	raw, err := cmd.CombinedOutput()
	line := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
	if err != nil {
		return "", fmt.Errorf("%v (%s)", err, line)
	}
	if line == "" {
		return "", fmt.Errorf("empty version output")
	}
	if len(line) > 160 {
		line = line[:160]
	}
	return line, nil
}
