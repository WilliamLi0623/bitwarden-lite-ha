package checkpoint

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, db, sql string) string {
	t.Helper()
	out, err := exec.Command("sqlite3", db, sql).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestCaptureAndRestore(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 is not installed")
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "vault.db")
	run(t, db, "PRAGMA journal_mode=WAL; CREATE TABLE item(body); INSERT INTO item VALUES('one');")
	for name, text := range map[string]string{
		"data-protection/key-1.xml": "key", "identity.pfx": "pfx", "identity.pfx.password": "pw"} {
		path := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(path), 0o700)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	capture := func() Bundle {
		t.Helper()
		b, err := Source{dir}.Capture(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	first := capture()
	if capture().State != first.State {
		t.Fatal("equal content gave different digests")
	}
	run(t, db, "INSERT INTO item VALUES('two')")
	second := capture()
	before, err := Source{dir}.Parts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	run(t, db, "CREATE TABLE other(x); INSERT INTO item VALUES('temporary')")
	after, err := Source{dir}.Parts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Changed(before, after), ","); got != "table item,table other" {
		t.Fatalf("changed parts: %q", got)
	}
	run(t, db, "DROP TABLE other; DELETE FROM item WHERE body='temporary'")
	if second.State == first.State {
		t.Fatal("a new row did not change the digest")
	}
	os.WriteFile(filepath.Join(dir, "data-protection/key-2.xml"), []byte("rotated"), 0o600)
	if capture().State == second.State {
		t.Fatal("a new key did not change the digest")
	}

	target := filepath.Join(t.TempDir(), "restored")
	if err := Restore(second.Data, second.Sum(), target); err != nil {
		t.Fatal(err)
	}
	if got := run(t, filepath.Join(target, "vault.db"), "SELECT group_concat(body) FROM item"); got != "one,two" {
		t.Fatalf("restored %q", got)
	}
	if err := Restore(second.Data, second.Sum(), target); err == nil {
		t.Fatal("restored over an existing directory")
	}
	if err := Restore(second.Data, first.Sum(), filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("accepted a bundle with the wrong digest")
	}

	os.Remove(filepath.Join(dir, "identity.pfx.password"))
	if _, err := (Source{dir}).Capture(t.Context()); err == nil {
		t.Fatal("captured without the certificate password")
	}
}

func TestStoreNeverOverwrites(t *testing.T) {
	s := DirStore{Dir: t.TempDir()}
	if err := s.Put(t.Context(), "a/b", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(t.Context(), "a/b", []byte("two")); err == nil {
		t.Fatal("object was replaced")
	}
	if got, _ := s.Get("a/b"); string(got) != "one" {
		t.Fatalf("got %q", got)
	}
	if err := s.Put(t.Context(), "../escape", nil); err == nil {
		t.Fatal("key escaped the store")
	}
}
