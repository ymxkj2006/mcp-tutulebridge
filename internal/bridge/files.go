package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxFile = 131072

func within(path, root string) bool {
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
		root = strings.ToLower(root)
	}
	return path == root || strings.HasPrefix(path, root+string(filepath.Separator))
}
func RejectLinks(path string) error {
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		i, e := os.Lstat(p)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if e == nil && isLink(i) {
			return fmt.Errorf("拒绝符号链接或目录联接：%s", p)
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	return nil
}
func ValidateRoot(root string, blocked ...string) (string, error) {
	if root == "" || !filepath.IsAbs(root) {
		return "", fmt.Errorf("请选择已存在的项目目录（绝对路径）")
	}
	root = filepath.Clean(root)
	if strings.HasPrefix(root, `\\`) || filepath.Dir(root) == root {
		return "", fmt.Errorf("不能选择网络共享或磁盘根目录")
	}
	i, e := os.Stat(root)
	if e != nil || !i.IsDir() {
		return "", fmt.Errorf("项目目录不存在或无法读取")
	}
	if e = RejectLinks(root); e != nil {
		return "", e
	}
	for _, p := range blocked {
		if p != "" {
			p = filepath.Clean(p)
			if within(root, p) || within(p, root) {
				return "", fmt.Errorf("项目目录不能与软件凭据目录重叠")
			}
		}
	}
	return root, nil
}
func sensitive(name string) bool {
	n := strings.ToLower(name)
	if n == "." {
		return false
	}
	if strings.HasPrefix(n, ".") {
		return true
	}
	switch n {
	case "node_modules", "bin", "obj", "dist", "id_rsa", "id_ed25519", "credentials", "auth.json", "ngrok.yml":
		return true
	}
	return strings.HasSuffix(n, ".pem") || strings.HasSuffix(n, ".pfx") || strings.HasSuffix(n, ".key") || strings.HasPrefix(n, "token-") || strings.HasPrefix(n, "arena-accounts-")
}
func (b *Bridge) relative(path string) (string, error) {
	if strings.TrimSpace(path) == "" || strings.ContainsAny(path, ":\x00") || strings.HasPrefix(path, "/") || strings.HasPrefix(path, `\`) {
		return "", fmt.Errorf("只允许项目内相对路径")
	}
	path = strings.ReplaceAll(path, `\`, "/")
	for _, part := range strings.Split(path, "/") {
		if part == ".." || sensitive(part) {
			return "", fmt.Errorf("禁止路径穿越、隐藏目录或常见凭据文件")
		}
		if part != "." && (strings.HasSuffix(part, " ") || strings.HasSuffix(part, ".")) {
			return "", fmt.Errorf("拒绝歧义文件名")
		}
	}
	path = filepath.FromSlash(path)
	if !filepath.IsLocal(path) {
		return "", fmt.Errorf("路径超出项目范围")
	}
	if err := b.noLinks(path); err != nil {
		return "", err
	}
	return filepath.Clean(path), nil
}
func (b *Bridge) noLinks(path string) error {
	for p := filepath.Clean(path); p != "."; p = filepath.Dir(p) {
		i, e := b.root.Lstat(p)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if e == nil && isLink(i) {
			return fmt.Errorf("拒绝符号链接或目录联接")
		}
	}
	return nil
}
func (b *Bridge) read(path string) ([]byte, error) {
	f, e := b.root.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !i.Mode().IsRegular() {
		return nil, fmt.Errorf("只支持普通文本文件")
	}
	if i.Size() > MaxFile {
		return nil, fmt.Errorf("文件超过 128 KiB")
	}
	raw, e := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if e != nil {
		return nil, e
	}
	if len(raw) > MaxFile {
		return nil, fmt.Errorf("文件超过 128 KiB")
	}
	if bytes.ContainsRune(raw, 0) || !utf8.Valid(raw) {
		return nil, fmt.Errorf("只支持 UTF-8 文本，拒绝二进制")
	}
	return raw, nil
}
func jsonText(v any) string { b, _ := json.Marshal(v); return string(b) }
func (b *Bridge) list(path string) (string, error) {
	f, e := b.root.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	type entry struct {
		Name        string `json:"name"`
		Directory   bool   `json:"directory"`
		BlockedLink bool   `json:"blockedLink"`
	}
	out := []entry{}
	seen := 0
	for len(out) < 200 && seen < 2000 {
		items, err := f.ReadDir(64)
		for _, it := range items {
			seen++
			if sensitive(it.Name()) {
				continue
			}
			info, e := b.root.Lstat(filepath.Join(path, it.Name()))
			if e != nil {
				continue
			}
			out = append(out, entry{it.Name(), info.IsDir(), isLink(info)})
			if len(out) >= 200 {
				break
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return jsonText(out), nil
}
func (b *Bridge) search(ctx context.Context, path, query string) (string, error) {
	if n := utf8.RuneCountInString(query); n < 1 || n > 200 {
		return "", fmt.Errorf("搜索内容须为 1–200 个字符")
	}
	deadline := time.Now().Add(5 * time.Second)
	visited, entries := 0, 0
	type match struct {
		Path    string `json:"path"`
		Line    int    `json:"line"`
		Snippet string `json:"snippet"`
	}
	matches := []match{}
	queue := []string{path}
	needle := strings.ToLower(query)
	exhausted := func() bool {
		return visited >= 300 || entries >= 2000 || len(matches) >= 100 || time.Now().After(deadline) || ctx.Err() != nil
	}
	for len(queue) > 0 && !exhausted() {
		dir := queue[0]
		queue = queue[1:]
		if b.noLinks(dir) != nil {
			continue
		}
		f, e := b.root.Open(dir)
		if e != nil {
			continue
		}
		for !exhausted() {
			items, err := f.ReadDir(64)
			for _, it := range items {
				if exhausted() {
					break
				}
				entries++
				if sensitive(it.Name()) {
					continue
				}
				p := filepath.Join(dir, it.Name())
				info, e := b.root.Lstat(p)
				if e != nil || isLink(info) {
					continue
				}
				if info.IsDir() {
					queue = append(queue, p)
					continue
				}
				visited++
				raw, e := b.read(p)
				if e != nil {
					continue
				}
				for i, line := range strings.Split(string(raw), "\n") {
					if exhausted() {
						break
					}
					if strings.Contains(strings.ToLower(line), needle) {
						r := []rune(strings.TrimSuffix(line, "\r"))
						if len(r) > 240 {
							r = r[:240]
						}
						matches = append(matches, match{p, i + 1, string(r)})
					}
				}
			}
			if err != nil {
				break
			}
		}
		f.Close()
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return jsonText(map[string]any{"matches": matches, "visited": visited, "bounded": true}), nil
}
func (b *Bridge) write(ctx context.Context, path, value string) (string, error) {
	if len(value) > MaxFile || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return "", fmt.Errorf("内容必须为不超过 128 KiB 的 UTF-8 文本")
	}
	parent := filepath.Dir(path)
	info, e := b.root.Stat(parent)
	if e != nil || !info.IsDir() {
		return "", fmt.Errorf("父目录不存在")
	}
	before, e := b.read(path)
	exists := e == nil
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	_ = before
	if exists && b.opts.Snapshot != nil {
		if e = b.opts.Snapshot(path); e != nil {
			return "", e
		}
	}
	if e = ctx.Err(); e != nil {
		return "", e
	}
	if e = b.noLinks(path); e != nil {
		return "", e
	}
	current, err := b.read(path)
	if (err == nil) != exists || (exists && !bytes.Equal(current, before)) || (err != nil && !errors.Is(err, os.ErrNotExist)) {
		return "", fmt.Errorf("审批期间文件发生变化，请重试")
	}
	random := make([]byte, 16)
	if _, e = rand.Read(random); e != nil {
		return "", e
	}
	tmp := filepath.Join(parent, ".tutulebridge-"+hex.EncodeToString(random)+".tmp")
	f, e := b.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return "", e
	}
	defer b.root.Remove(tmp)
	_, e = f.WriteString(value)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return "", e
	}
	if ce != nil {
		return "", ce
	}
	if e = ctx.Err(); e != nil {
		return "", e
	}
	if e = b.noLinks(path); e != nil {
		return "", e
	}
	if e = b.root.Rename(tmp, path); e != nil {
		return "", e
	}
	return "文件已写入。", nil
}
