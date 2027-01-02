package checkpoint

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
)

func newKey(t *testing.T) *age.HybridIdentity {
	t.Helper()
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func recipients(t *testing.T, keys ...*age.HybridIdentity) *Recipients {
	t.Helper()
	var lines []string
	for _, key := range keys {
		lines = append(lines, key.Recipient().String())
	}
	r, err := ParseRecipients(strings.NewReader(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// noise does not compress, so the bundle spans several 64 KiB encrypted chunks.
var noise = func() []byte {
	data := make([]byte, 200_000)
	rand.Read(data)
	return data
}()

func plainBundle() Bundle {
	return Bundle{State: "state", files: map[string][]byte{
		"vault.db":                  noise,
		"data-protection/key-1.xml": []byte("SECRET-KEY"), "identity.pfx": []byte("pfx"), "identity.pfx.password": []byte("pw"),
	}}
}

func seal(t *testing.T, r *Recipients, b Bundle, op string) ([]byte, coordinator.Version) {
	t.Helper()
	v := coordinator.Version{Op: op, Parent: "parent", State: b.State, Keys: r.ID(), Key: op}
	data, err := r.Seal(b, v)
	if err != nil {
		t.Fatal(err)
	}
	v.Bundle = Sum(data)
	return data, v
}

func TestEitherKeyOpensTheBundle(t *testing.T) {
	standby, offline := newKey(t), newKey(t)
	data, v := seal(t, recipients(t, standby, offline), plainBundle(), "op")
	if !bytes.HasPrefix(data, []byte("age-encryption.org/v1\n")) {
		t.Fatal("bundle is not an age file")
	}
	for name, key := range map[string]*age.HybridIdentity{"standby": standby, "offline": offline} {
		got, err := Open(data, v, key)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		dir := filepath.Join(t.TempDir(), "x")
		if err := got.WriteDir(dir); err != nil {
			t.Fatal(err)
		}
		for file, want := range plainBundle().files {
			if data, _ := os.ReadFile(filepath.Join(dir, file)); !bytes.Equal(data, want) {
				t.Fatalf("%s: %s differs", name, file)
			}
		}
		if _, err := os.Stat(filepath.Join(dir, manifestName)); err == nil {
			t.Fatal("the manifest was written into the Lite directory")
		}
		if err := got.WriteDir(dir); err == nil {
			t.Fatal("restored over an existing directory")
		}
		if _, err := os.Stat(filepath.Join(dir, database)); err != nil {
			t.Fatalf("the refused restore touched the existing directory: %v", err)
		}
	}
}

func TestFailedRestoreLeavesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "x")
	// The second name needs a directory where the first one put a file.
	b := Bundle{files: map[string][]byte{"a": []byte("secret"), "a/b": nil}}
	if err := b.WriteDir(dir); err == nil {
		t.Fatal("an impossible bundle was restored")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("decrypted files were left behind: %v", err)
	}
}

func TestOpenRefuses(t *testing.T) {
	standby, offline := newKey(t), newKey(t)
	r := recipients(t, standby, offline)
	data, v := seal(t, r, plainBundle(), "op")
	expect := func(name, want string, data []byte, v coordinator.Version, key *age.HybridIdentity) {
		t.Helper()
		if _, err := Open(data, v, key); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", name, err, want)
		}
	}
	expect("unrelated key", "decrypt", data, v, newKey(t))
	// Below, the digest is recomputed, as if the attacker controlled it too.
	flipped := bytes.Clone(data)
	flipped[len(flipped)/2] ^= 1
	expect("changed object", "digest", flipped, v, standby)
	forged := v
	forged.Bundle = Sum(flipped)
	expect("changed object and digest", "", flipped, forged, standby)
	for _, cut := range []int{1, 16, 65552, len(data) / 2} {
		short := data[:len(data)-cut]
		forged.Bundle = Sum(short)
		expect("truncated", "", short, forged, standby)
	}

	otherData, other := seal(t, r, plainBundle(), "other")
	swapped := v
	swapped.Bundle = other.Bundle
	expect("bundle of another operation", "different version", otherData, swapped, standby)

	incomplete := plainBundle()
	delete(incomplete.files, "identity.pfx.password")
	data, v = seal(t, r, incomplete, "op")
	expect("missing file", "missing identity.pfx.password", data, v, standby)

	escaping := plainBundle()
	escaping.files["../evil"] = nil
	data, v = seal(t, r, escaping, "op")
	expect("path outside the directory", "unsafe", data, v, standby)
}

func TestKeyRules(t *testing.T) {
	a, b, c := newKey(t), newKey(t), newKey(t)
	line := a.Recipient().String()
	if _, err := ParseRecipients(strings.NewReader(line + "\n" + line)); err == nil {
		t.Error("one key listed twice was accepted as two")
	}
	classical, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRecipients(strings.NewReader(line + "\n" + classical.Recipient().String())); err == nil {
		t.Error("a classical recipient was accepted")
	}
	if _, err := ParseIdentities(strings.NewReader(classical.String())); err == nil {
		t.Error("a classical private key was accepted")
	}
	if recipients(t, a, b).ID() != recipients(t, b, a).ID() {
		t.Error("order changed the ID")
	}
	if recipients(t, a, b).ID() == recipients(t, a, c).ID() {
		t.Error("a different key kept the ID")
	}
	// After rotation the removed key must not open new bundles.
	data, v := seal(t, recipients(t, c, b), plainBundle(), "op")
	if _, err := Open(data, v, a); err == nil {
		t.Error("a removed key still opens new bundles")
	}
}
