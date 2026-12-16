package tooldl

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfficialURLs(t *testing.T) {
	urls, asset, err := cloudflaredURLs("windows", "amd64")
	if err != nil || asset != "cloudflared-windows-amd64.exe" ||
		!strings.HasSuffix(urls[0], "/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe") {
		t.Fatalf("cloudflared urls %v %s %v", urls, asset, err)
	}
	urls, exe, err := ngrokURLs("windows", "amd64")
	if err != nil || exe != "ngrok.exe" ||
		!strings.HasSuffix(urls[0], "/ngrok-v3-stable-windows-amd64.zip") ||
		!strings.Contains(urls[0], "ngrok.com/c/") {
		t.Fatalf("ngrok urls %v %s %v", urls, exe, err)
	}
	if _, _, err := cloudflaredURLs("plan9", "amd64"); err == nil {
		t.Fatal("unsupported platform must error clearly")
	}
}

func TestDownloadToSizeCheck(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 2<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.Write(body)
	}))
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "tool.exe")
	p := Progress{Tool: "cloudflared"}
	var lastPercent int
	size, err := downloadTo([]string{srv.URL}, dest, 1<<20, &p, func() { lastPercent = p.Percent })
	if err != nil || size != int64(len(body)) {
		t.Fatalf("download size %d err %v", size, err)
	}
	if lastPercent != 100 {
		t.Fatalf("progress percent %d", lastPercent)
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatal(".part file left behind")
	}
	small := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("tiny"))
	}))
	defer small.Close()
	dest2 := filepath.Join(t.TempDir(), "tool2.exe")
	if _, err := downloadTo([]string{small.URL}, dest2, 1<<20, &p, func() {}); err == nil {
		t.Fatal("tiny download must be refused")
	}
	if _, err := os.Stat(dest2); !os.IsNotExist(err) {
		t.Fatal("tiny download was put in place")
	}
}

func TestExtractExe(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "ngrok.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("ngrok.exe")
	w.Write(bytes.Repeat([]byte("y"), 2<<20))
	w2, _ := zw.Create("../evil.exe")
	w2.Write([]byte("evil"))
	zw.Close()
	f.Close()
	dest := filepath.Join(dir, "ngrok.exe.part")
	size, err := extractExe(zipPath, "ngrok.exe", dest)
	if err != nil || size != 2<<20 {
		t.Fatalf("extract size %d err %v", size, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evil.exe")); !os.IsNotExist(err) {
		t.Fatal("zip traversal entry was extracted")
	}
	zip2 := filepath.Join(dir, "empty.zip")
	f2, _ := os.Create(zip2)
	zw2 := zip.NewWriter(f2)
	w3, _ := zw2.Create("readme.txt")
	w3.Write([]byte("hi"))
	zw2.Close()
	f2.Close()
	if _, err := extractExe(zip2, "ngrok.exe", dest); err == nil {
		t.Fatal("zip without ngrok.exe must error")
	}
}
