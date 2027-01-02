package checkpoint

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"filippo.io/age"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
)

const (
	manifestName = "manifest.json"
	maxUnpacked  = 1 << 30
)

// manifest travels inside the encrypted bundle and ties it to one operation, so
// a bundle cannot be passed off as another version even by someone who can
// encrypt to the same recipients.
type manifest struct {
	Format int    `json:"format"`
	Op     string `json:"op"`
	Parent string `json:"parent"`
	State  string `json:"state"`
	Keys   string `json:"keys"`
}

func manifestFor(v coordinator.Version) manifest {
	return manifest{Format: 1, Op: v.Op, Parent: v.Parent, State: v.State, Keys: v.Keys}
}

// Recipients are the public keys every bundle is encrypted to. The node that
// writes bundles needs no private key.
type Recipients struct {
	list []age.Recipient
	id   string
}

// ParseRecipients reads one post-quantum age public key per line. It demands
// two, so that losing one private key never loses the vault.
func ParseRecipients(r io.Reader) (*Recipients, error) {
	list, err := age.ParsePostQuantumRecipients(r)
	if err != nil {
		return nil, err
	}
	unique := map[string]bool{}
	for _, recipient := range list {
		unique[fmt.Sprint(recipient)] = true
	}
	if len(unique) < 2 {
		return nil, errors.New("at least two different recipients are required: a standby and an offline key")
	}
	names := make([]string, 0, len(unique))
	for name := range unique {
		names = append(names, name)
	}
	sort.Strings(names)
	return &Recipients{list: list, id: sum([]byte(strings.Join(names, "\n")))[:16]}, nil
}

// ID changes whenever the set of recipients does.
func (r *Recipients) ID() string { return r.id }

// Seal packs and encrypts a bundle for one version.
func (r *Recipients) Seal(b Bundle, v coordinator.Version) ([]byte, error) {
	if v.State != b.State || v.Keys != r.id {
		return nil, errors.New("version does not describe this bundle")
	}
	head, err := json.Marshal(manifestFor(v))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	sealed, err := age.Encrypt(&out, r.list...)
	if err != nil {
		return nil, err
	}
	zw := gzip.NewWriter(sealed)
	tw := tar.NewWriter(zw)
	add := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := add(manifestName, head); err != nil {
		return nil, err
	}
	for _, name := range b.names() {
		if err := add(name, b.files[name]); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(tw.Close(), zw.Close(), sealed.Close()); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ParseIdentities reads private keys. Classical-only keys are refused.
func ParseIdentities(r io.Reader) ([]age.Identity, error) {
	list, err := age.ParseIdentities(r)
	if err != nil {
		return nil, err
	}
	for _, identity := range list {
		if _, ok := identity.(*age.HybridIdentity); !ok {
			return nil, errors.New("private key is not post-quantum")
		}
	}
	return list, nil
}

// Open decrypts a bundle and checks it completely before returning anything.
func Open(data []byte, v coordinator.Version, identities ...age.Identity) (Bundle, error) {
	if sum(data) != v.Bundle {
		return Bundle{}, errors.New("bundle does not match its published digest")
	}
	plain, err := age.Decrypt(bytes.NewReader(data), identities...)
	if err != nil {
		return Bundle{}, fmt.Errorf("decrypt: %w", err)
	}
	zr, err := gzip.NewReader(io.LimitReader(plain, maxUnpacked))
	if err != nil {
		return Bundle{}, err
	}
	tr := tar.NewReader(io.LimitReader(zr, maxUnpacked))
	files := map[string][]byte{}
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Bundle{}, err
		}
		if _, seen := files[header.Name]; seen || !filepath.IsLocal(header.Name) || header.Typeflag != tar.TypeReg {
			return Bundle{}, fmt.Errorf("unsafe bundle entry %q", header.Name)
		}
		if files[header.Name], err = io.ReadAll(tr); err != nil {
			return Bundle{}, err
		}
	}
	// Reaching the end is what authenticates the last encrypted chunk.
	if _, err := io.Copy(io.Discard, zr); err != nil {
		return Bundle{}, err
	}
	if n, err := io.Copy(io.Discard, plain); err != nil {
		return Bundle{}, err
	} else if n != 0 {
		return Bundle{}, errors.New("unexpected data after the bundle")
	}
	var got manifest
	if err := json.Unmarshal(files[manifestName], &got); err != nil {
		return Bundle{}, fmt.Errorf("manifest: %w", err)
	}
	if got != manifestFor(v) {
		return Bundle{}, errors.New("bundle belongs to a different version")
	}
	delete(files, manifestName)
	present := map[string]bool{}
	for name := range files {
		top, _, _ := strings.Cut(name, "/")
		present[top] = true
	}
	for _, name := range append([]string{database}, required...) {
		if !present[name] {
			return Bundle{}, fmt.Errorf("bundle is missing %s", name)
		}
	}
	return Bundle{State: v.State, files: files}, nil
}

// WriteDir unpacks the bundle. The target must not already exist. If that fails
// halfway, no decrypted file is left behind.
func (b Bundle) WriteDir(dir string) (err error) {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(dir))
		}
	}()
	for _, name := range b.names() {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := coordinator.WriteDurable(target, b.files[name], os.O_EXCL); err != nil {
			return err
		}
	}
	return nil
}
