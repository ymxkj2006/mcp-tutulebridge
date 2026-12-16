package security

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Checkpoints stores pre-write snapshots under <root>/.tutulebridge-checkpoints.
type Checkpoints struct {
	Root string
	Keep int
}

type Checkpoint struct {
	ID      string `json:"id"`
	Path    string `json:"path"`
	Created string `json:"created"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
}

func (c *Checkpoints) dir() string {
	return filepath.Join(c.Root, ".tutulebridge-checkpoints")
}

// Snapshot copies root/rel into the checkpoint store. Missing file is a no-op.
func (c *Checkpoints) Snapshot(rel string) error {
	src := filepath.Join(c.Root, rel)
	info, err := os.Lstat(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	if err := os.MkdirAll(c.dir(), 0700); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(rel))
	id := time.Now().Format("20060102-150405.000") + "-" + hex.EncodeToString(sum[:4])
	dst := filepath.Join(c.dir(), id+".bin")
	if err := copyFile(src, dst); err != nil {
		return err
	}
	h, err := hashFile(dst)
	if err != nil {
		return err
	}
	meta := Checkpoint{ID: id, Path: rel, Created: time.Now().Format(time.RFC3339), Size: info.Size(), SHA256: h}
	raw, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(c.dir(), id+".json"), raw, 0600); err != nil {
		return err
	}
	return c.prune()
}

func (c *Checkpoints) List() ([]Checkpoint, error) {
	entries, err := os.ReadDir(c.dir())
	if err != nil {
		if os.IsNotExist(err) {
			return []Checkpoint{}, nil
		}
		return nil, err
	}
	out := []Checkpoint{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(c.dir(), e.Name()))
		if err != nil {
			continue
		}
		var cp Checkpoint
		if json.Unmarshal(raw, &cp) == nil {
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	return out, nil
}

// Rollback restores the checkpointed file over its original path.
func (c *Checkpoints) Rollback(id string) (Checkpoint, error) {
	if id == "" || strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
		return Checkpoint{}, fmt.Errorf("invalid checkpoint id")
	}
	raw, err := os.ReadFile(filepath.Join(c.dir(), id+".json"))
	if err != nil {
		return Checkpoint{}, err
	}
	var cp Checkpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return Checkpoint{}, err
	}
	dst := filepath.Join(c.Root, cp.Path)
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return Checkpoint{}, err
	}
	// Snapshot current state first so rollback itself is reversible.
	_ = c.Snapshot(cp.Path)
	if err := copyFile(filepath.Join(c.dir(), id+".bin"), dst); err != nil {
		return Checkpoint{}, err
	}
	return cp, nil
}

func (c *Checkpoints) prune() error {
	keep := c.Keep
	if keep <= 0 {
		keep = 50
	}
	list, err := c.List()
	if err != nil {
		return err
	}
	if len(list) <= keep {
		return nil
	}
	for _, cp := range list[keep:] {
		os.Remove(filepath.Join(c.dir(), cp.ID+".bin"))
		os.Remove(filepath.Join(c.dir(), cp.ID+".json"))
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
