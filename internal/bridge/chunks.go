package bridge

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Chunked file tools. Unlike read_file/write_file (128 KiB UTF-8 text),
// file_info works for any regular file, read_chunk returns base64 bytes,
// and write_chunk writes base64 bytes at an offset. New limits, stated
// in tools/list, are: single chunk at most 1 MiB, resulting file at
// most 64 MiB. All three stay inside the project root and keep the
// existing sensitive-file and link rejection (via relative()).

const (
	chunkMaxBytes = 1048576
	fileMaxBytes  = 67108864
)

func parseOffset(s string) (int64, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("偏移须为非负整数")
	}
	return v, nil
}

func (b *Bridge) fileInfo(path string) (string, error) {
	info, err := b.root.Lstat(path)
	if err != nil {
		return "", err
	}
	if isLink(info) {
		return "", fmt.Errorf("拒绝符号链接或目录联接")
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("只支持普通文件")
	}
	f, err := b.root.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return jsonText(map[string]any{
		"path": path, "name": info.Name(), "size": info.Size(),
		"modified": info.ModTime().Format(time.RFC3339),
		"sha256":   hex.EncodeToString(h.Sum(nil)), "is_directory": false,
	}), nil
}

func (b *Bridge) readChunk(path, offsetStr, lengthStr string) (string, error) {
	offset, err := parseOffset(offsetStr)
	if err != nil {
		return "", err
	}
	length, err := parseOffset(lengthStr)
	if err != nil || length < 1 || length > chunkMaxBytes {
		return "", fmt.Errorf("length 须为 1–1048576 的整数")
	}
	info, err := b.root.Lstat(path)
	if err != nil {
		return "", err
	}
	if isLink(info) {
		return "", fmt.Errorf("拒绝符号链接或目录联接")
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("只支持普通文件")
	}
	f, err := b.root.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	total := info.Size()
	if offset >= total {
		return jsonText(map[string]any{"path": path, "offset": offset, "length": 0, "total_size": total, "eof": true, "data_base64": ""}), nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", err
	}
	buf := make([]byte, length)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return "", err
	}
	return jsonText(map[string]any{
		"path": path, "offset": offset, "length": n, "total_size": total,
		"eof": offset+int64(n) >= total, "data_base64": base64.StdEncoding.EncodeToString(buf[:n]),
	}), nil
}

func (b *Bridge) backupBeforeWrite(path string) (string, error) {
	b.backupsMu.Lock()
	defer b.backupsMu.Unlock()
	if existing, ok := b.backups[path]; ok {
		return existing, nil
	}
	stamp := time.Now().Format("20060102-150405")
	backup := path + ".bak-bridge-" + stamp
	for i := 2; ; i++ {
		if _, err := b.root.Lstat(backup); err != nil {
			break
		}
		backup = fmt.Sprintf("%s.bak-bridge-%s-%d", path, stamp, i)
	}
	src, err := b.root.Open(path)
	if err != nil {
		return "", err
	}
	defer src.Close()
	dst, err := b.root.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	_, copyErr := io.Copy(dst, src)
	syncErr := dst.Sync()
	closeErr := dst.Close()
	if copyErr != nil {
		_ = b.root.Remove(backup)
		return "", copyErr
	}
	if syncErr != nil || closeErr != nil {
		_ = b.root.Remove(backup)
		return "", fmt.Errorf("备份写入失败")
	}
	b.backups[path] = backup
	return backup, nil
}

func (b *Bridge) writeChunk(ctx context.Context, path, offsetStr, dataB64 string) (string, error) {
	offset, err := parseOffset(offsetStr)
	if err != nil {
		return "", err
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(dataB64))
	if err != nil {
		return "", fmt.Errorf("data 须为 base64")
	}
	if len(data) < 1 || len(data) > chunkMaxBytes {
		return "", fmt.Errorf("单片数据须为 1–1048576 字节")
	}
	if offset+int64(len(data)) > fileMaxBytes {
		return "", fmt.Errorf("写后文件超过 64 MiB 上限")
	}
	parent := filepath.Dir(path)
	info, err := b.root.Stat(parent)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("父目录不存在")
	}
	existing, err := b.root.Lstat(path)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if exists {
		if isLink(existing) {
			return "", fmt.Errorf("拒绝符号链接或目录联接")
		}
		if !existing.Mode().IsRegular() {
			return "", fmt.Errorf("只支持普通文件")
		}
		if offset > existing.Size() {
			return "", fmt.Errorf("偏移超出文件末尾，不支持留空洞写入；追加请用偏移等于文件大小")
		}
	} else if offset != 0 {
		return "", fmt.Errorf("新文件只能从偏移 0 写起")
	}
	beforeSize, beforeMod := int64(-1), time.Time{}
	if exists {
		beforeSize, beforeMod = existing.Size(), existing.ModTime()
	}
	if exists && b.opts.Snapshot != nil {
		if err := b.opts.Snapshot(path); err != nil {
			return "", err
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := b.noLinks(path); err != nil {
		return "", err
	}
	current, err := b.root.Lstat(path)
	if (err == nil) != exists || (exists && (current.Size() != beforeSize || !current.ModTime().Equal(beforeMod))) {
		return "", fmt.Errorf("审批期间文件发生变化，请重试")
	}
	backup := ""
	if exists {
		backup, err = b.backupBeforeWrite(path)
		if err != nil {
			return "", err
		}
	}
	f, err := b.root.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return "", err
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		f.Close()
		return "", err
	}
	n, werr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if werr != nil || n != len(data) {
		return "", fmt.Errorf("写入不完整：%v", werr)
	}
	if syncErr != nil || closeErr != nil {
		return "", fmt.Errorf("写入落盘失败")
	}
	after, err := b.root.Stat(path)
	if err != nil {
		return "", err
	}
	return jsonText(map[string]any{"path": path, "offset": offset, "written": n, "size": after.Size(), "backup": backup}), nil
}
