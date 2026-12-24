package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/edge"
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

func TestRouterLetsGoOfAFrozenOwner(t *testing.T) {
	thaw := make(chan struct{})
	frozen := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-thaw }))
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "b") }))
	defer healthy.Close()
	defer frozen.Close()
	defer close(thaw)
	var owner atomic.Pointer[edge.Status]
	owner.Store(&edge.Status{Phase: "ACTIVE", Owner: "a", Epoch: 1, LeaseLeftMS: 1})
	entry := httptest.NewServer(&router{
		status:  func() (edge.Status, error) { return *owner.Load(), nil },
		origins: parseOrigins("a=" + frozen.URL + ",b=" + healthy.URL),
	})
	defer entry.Close()
	time.AfterFunc(300*time.Millisecond, func() {
		owner.Store(&edge.Status{Phase: "ACTIVE", Owner: "b", Epoch: 2, LeaseLeftMS: 1})
	})
	started := time.Now()
	reply, err := http.Get(entry.URL)
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.StatusCode != http.StatusGatewayTimeout || time.Since(started) > 5*time.Second {
		t.Fatalf("got %d after %v", reply.StatusCode, time.Since(started))
	}
	if reply, err = http.Get(entry.URL); err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	if body, _ := io.ReadAll(reply.Body); string(body) != "b" {
		t.Fatalf("the new owner was not used: %q", body)
	}
}

func TestRedact(t *testing.T) {
	got := redact("/api/ciphers/0b0e7c1a-1111-4222-8333-444455556666/x@y.example/" + strings.Repeat("a", 50))
	if got != "/api/ciphers/{id}/{redacted}/{redacted}" {
		t.Fatal(got)
	}
}
