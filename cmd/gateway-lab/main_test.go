package main

import (
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
)

// Positive control: a silent audit only means something if it can also speak.
func TestAuditorReportsAHiddenWrite(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 is not installed")
	}
	dir := t.TempDir()
	sql := func(statement string) {
		t.Helper()
		if out, err := exec.Command("sqlite3", filepath.Join(dir, "vault.db"), statement).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	sql("CREATE TABLE Device(x); CREATE TABLE Cipher(x)")
	os.Mkdir(filepath.Join(dir, "data-protection"), 0o700)
	for _, name := range []string{"data-protection/key-1.xml", "identity.pfx", "identity.pfx.password"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	audit := auditor(checkpoint.Source{Dir: dir}, slog.New(slog.NewTextHandler(&out, nil)))
	audit("before", "quiet")
	audit("after", "quiet")
	if strings.Contains(out.String(), "changed the vault") {
		t.Fatalf("false alarm: %s", out.String())
	}
	audit("before", "sneaky")
	sql("INSERT INTO Device VALUES(1)")
	audit("after", "sneaky")
	if got := out.String(); !strings.Contains(got, `route=sneaky changed="[table Device]"`) {
		t.Fatalf("hidden write was not reported: %s", got)
	}
}

func TestRedact(t *testing.T) {
	got := redact("/api/ciphers/0b0e7c1a-1111-4222-8333-444455556666/x@y.example/" + strings.Repeat("a", 50))
	if got != "/api/ciphers/{id}/{redacted}/{redacted}" {
		t.Fatal(got)
	}
}

func TestValidateUplinkRejectsEdgeBackend(t *testing.T) {
	if err := validateUplink("", -1); err == nil {
		t.Fatal("negative uplink limit was accepted")
	}
	if err := validateUplink("http://127.0.0.1:8787", 1_000_000); err == nil {
		t.Fatal("edge backend accepted an uplink limit it cannot enforce")
	}
	if err := validateUplink("", 1_000_000); err != nil {
		t.Fatalf("file backend rejected a supported uplink limit: %v", err)
	}
	if err := validateUplink("http://127.0.0.1:8787", 0); err != nil {
		t.Fatalf("edge backend rejected an unset uplink limit: %v", err)
	}
}
