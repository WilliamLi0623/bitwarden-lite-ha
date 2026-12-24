// Package checkpoint captures everything another host needs to run Lite, and
// restores it into an empty directory.
//
// Bundles are NOT encrypted yet and contain plaintext data-protection keys.
// Only use synthetic data until that is added.
package checkpoint

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
)

const database = "vault.db"

// required must be present or the bundle could not be restored.
var required = []string{"data-protection", "identity.pfx", "identity.pfx.password"}

// Bundle is a self-contained recovery point.
type Bundle struct {
	State string // logical digest: equal content gives an equal digest
	Data  []byte // tar.gz
}

// Sum is the SHA-256 of the packed bundle.
func (b Bundle) Sum() string { return sum(b.Data) }

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Source is a live Lite config directory.
type Source struct{ Dir string }

func sqlite(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "sqlite3", append([]string{"-batch", "-bail"}, args...)...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("sqlite3: %w: %s", err, bytes.TrimSpace(out))
	}
	return strings.TrimSpace(string(out)), nil
}

// Capture uses SQLite's online backup, so it is safe while Lite is running.
func (s Source) Capture(ctx context.Context) (Bundle, error) {
	tmp, err := os.MkdirTemp("", "bwha-capture-")
	if err != nil {
		return Bundle{}, err
	}
	defer os.RemoveAll(tmp)
	// A relative target name avoids quoting a path inside a dot-command.
	src, err := filepath.Abs(filepath.Join(s.Dir, database))
	if err != nil {
		return Bundle{}, err
	}
	if _, err := os.Stat(src); err != nil { // sqlite3 would create a missing file
		return Bundle{}, err
	}
	cmd := exec.CommandContext(ctx, "sqlite3", "-batch", "-bail", src, ".timeout 5000", ".backup copy.db")
	cmd.Dir = tmp
	if out, err := cmd.CombinedOutput(); err != nil {
		return Bundle{}, fmt.Errorf("backup: %w: %s", err, bytes.TrimSpace(out))
	}
	snapshot := filepath.Join(tmp, "copy.db")
	result, err := sqlite(ctx, snapshot, "PRAGMA integrity_check", ".sha3sum")
	if err != nil {
		return Bundle{}, err
	}
	check, content, ok := strings.Cut(result, "\n")
	content = strings.TrimSpace(content)
	if !ok || strings.TrimSpace(check) != "ok" || len(content) < 32 {
		return Bundle{}, errors.New("snapshot failed its integrity check")
	}

	files := map[string][]byte{}
	if files[database], err = os.ReadFile(snapshot); err != nil {
		return Bundle{}, err
	}
	for _, name := range required {
		if err := collect(s.Dir, name, files); err != nil {
			return Bundle{}, err
		}
	}
	return pack(files, content)
}

// Parts digests each table and required file on its own, to show what changed.
func (s Source) Parts(ctx context.Context) (map[string]string, error) {
	bundle, err := s.Capture(ctx)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "bwha-parts-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	dir := filepath.Join(tmp, "x")
	if err := Restore(bundle.Data, bundle.Sum(), dir); err != nil {
		return nil, err
	}
	db := filepath.Join(dir, database)
	list, err := sqlite(ctx, db, "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
	if err != nil {
		return nil, err
	}
	names := strings.Fields(list)
	args := []string{db}
	for _, name := range names {
		args = append(args, ".sha3sum "+name)
	}
	digests, err := sqlite(ctx, args...)
	if err != nil {
		return nil, err
	}
	lines := strings.Fields(digests)
	if len(lines) != len(names) {
		return nil, fmt.Errorf("%d digests for %d tables", len(lines), len(names))
	}
	parts := map[string]string{}
	for i, name := range names {
		parts["table "+name] = lines[i]
	}
	files := map[string][]byte{}
	for _, name := range required {
		if err := collect(dir, name, files); err != nil {
			return nil, err
		}
	}
	for name, data := range files {
		parts["file "+name] = sum(data)
	}
	return parts, nil
}

// Changed lists the names whose digests differ between two results of Parts.
func Changed(a, b map[string]string) []string {
	var names []string
	for name := range a {
		if a[name] != b[name] {
			names = append(names, name)
		}
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func collect(dir, name string, files map[string][]byte) error {
	found := false
	err := filepath.WalkDir(filepath.Join(dir, name), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", d.Name())
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		found = true
		files[filepath.ToSlash(rel)], err = os.ReadFile(p)
		return err
	})
	if err == nil && !found {
		err = fmt.Errorf("%s is empty", name)
	}
	return err
}

func pack(files map[string][]byte, content string) (Bundle, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	state := sha256.New()
	fmt.Fprintln(state, "db", content)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, name := range names {
		if name != database { // the raw file differs between equal databases
			fmt.Fprintln(state, name, sum(files[name]))
		}
		header := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(files[name]))}
		if err := tw.WriteHeader(header); err != nil {
			return Bundle{}, err
		}
		if _, err := tw.Write(files[name]); err != nil {
			return Bundle{}, err
		}
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		return Bundle{}, err
	}
	return Bundle{State: hex.EncodeToString(state.Sum(nil)), Data: buf.Bytes()}, nil
}

// Restore unpacks a verified bundle. The target must not already exist.
func Restore(data []byte, wantSum, dir string) error {
	if sum(data) != wantSum {
		return errors.New("bundle does not match its published digest")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	seen := map[string]bool{}
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if !filepath.IsLocal(header.Name) || header.Typeflag != tar.TypeReg {
			return fmt.Errorf("unsafe bundle entry %q", header.Name)
		}
		target := filepath.Join(dir, filepath.FromSlash(header.Name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			return err
		}
		if err := coordinator.WriteDurable(target, content, os.O_EXCL); err != nil {
			return err
		}
		top, _, _ := strings.Cut(header.Name, "/")
		seen[top] = true
	}
	for _, name := range append([]string{database}, required...) {
		if !seen[name] {
			return fmt.Errorf("bundle is missing %s", name)
		}
	}
	return nil
}

// DirStore is a create-only object store in a local directory.
type DirStore struct {
	Dir string
	// UplinkBitsPerSecond, when set, delays each Put to imitate a slow upload.
	UplinkBitsPerSecond int64
}

func (s DirStore) path(key string) (string, error) {
	if !filepath.IsLocal(key) {
		return "", fmt.Errorf("invalid object key %q", key)
	}
	return filepath.Join(s.Dir, filepath.FromSlash(key)), nil
}

// Put stores an object once and reads it back. Existing objects are never replaced.
func (s DirStore) Put(ctx context.Context, key string, data []byte) error {
	path, err := s.path(key)
	if err != nil {
		return err
	}
	if s.UplinkBitsPerSecond > 0 {
		delay := time.Duration(float64(len(data)*8) / float64(s.UplinkBitsPerSecond) * float64(time.Second))
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := coordinator.WriteDurable(path, data, os.O_EXCL); err != nil {
		return err
	}
	if err := coordinator.SyncDir(filepath.Dir(path)); err != nil {
		return err
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(stored, data) {
		return errors.New("stored object differs from what was sent")
	}
	return nil
}

func (s DirStore) Get(key string) ([]byte, error) {
	path, err := s.path(key)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}
