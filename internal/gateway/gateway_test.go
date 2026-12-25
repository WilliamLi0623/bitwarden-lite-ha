package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
)

// vault is a fake Lite: its whole state is one string.
type vault struct {
	mu    sync.Mutex
	state string
	calls atomic.Int64
	serve http.HandlerFunc // replaces the default handler when set
}

func (v *vault) get() string  { v.mu.Lock(); defer v.mu.Unlock(); return v.state }
func (v *vault) add(s string) { v.mu.Lock(); defer v.mu.Unlock(); v.state += s }

func (v *vault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.calls.Add(1)
	if v.serve != nil {
		v.serve(w, r)
		return
	}
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(r.Body)
		v.add(string(body))
	}
	io.WriteString(w, v.get())
}

func (v *vault) Capture(context.Context) (checkpoint.Bundle, error) {
	s := v.get()
	return checkpoint.Bundle{State: "state:" + s}, nil
}

// sealer is a fake: "sealed:" marks what would be ciphertext.
type sealer string

func (s sealer) ID() string { return string(s) }

func (s sealer) Seal(b checkpoint.Bundle, v coordinator.Version) ([]byte, error) {
	if v.Keys != string(s) || v.State != b.State || v.Op == "" || v.Parent == "" {
		return nil, errors.New("incomplete version")
	}
	return []byte("sealed:" + b.State), nil
}

type storeFunc func(string, []byte) error

func (f storeFunc) Put(_ context.Context, key string, data []byte) error { return f(key, data) }

type rig struct {
	*vault
	gateway *Gateway
	coord   *coordinator.Coordinator
	url     string
}

func newRig(t *testing.T, edit func(*Config, *vault)) *rig {
	t.Helper()
	v := &vault{state: "0"}
	upstream := httptest.NewServer(v)
	t.Cleanup(upstream.Close)
	first, _ := v.Capture(t.Context())
	c, err := coordinator.Init(filepath.Join(t.TempDir(), "state.json"),
		coordinator.Version{Op: "init", Bundle: "b", State: first.State, Keys: "keys-1"})
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := c.Takeover("test")
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(upstream.URL)
	config := Config{Upstream: target, Identity: id, Coordinator: c, Source: v, Sealer: sealer("keys-1"),
		Store: storeFunc(func(string, []byte) error { return nil }), WaitTimeout: 5 * time.Second}
	if edit != nil {
		edit(&config, v)
	}
	g := New(config)
	server := httptest.NewServer(g)
	t.Cleanup(server.Close)
	return &rig{v, g, c, server.URL}
}

func (r *rig) do(method, path, body string) (int, string) {
	request, _ := http.NewRequest(method, r.url+path, strings.NewReader(body))
	reply, err := http.DefaultClient.Do(request)
	if err != nil {
		return 0, err.Error()
	}
	defer reply.Body.Close()
	data, _ := io.ReadAll(reply.Body)
	return reply.StatusCode, string(data)
}

func (r *rig) expect(t *testing.T, method, path, body string, status int) string {
	t.Helper()
	got, text := r.do(method, path, body)
	if got != status {
		t.Fatalf("%s %s: got %d %q, want %d", method, path, got, text, status)
	}
	return text
}

// expectQuarantine checks that nothing is served and nothing was published.
func (r *rig) expectQuarantine(t *testing.T) {
	t.Helper()
	if !r.gateway.Quarantined() {
		t.Fatal("not quarantined")
	}
	calls := r.calls.Load()
	r.expect(t, "GET", "/api/sync", "", 503)
	r.expect(t, "POST", "/api/ciphers", "z", 503)
	if r.calls.Load() != calls {
		t.Fatal("Lite was still reached")
	}
	if r.coord.Head().Seq != 1 {
		t.Fatal("unpublished state became the head")
	}
}

func TestNothingLeaksBeforePublish(t *testing.T) {
	uploading, finish := make(chan struct{}), make(chan struct{})
	r := newRig(t, func(c *Config, _ *vault) {
		c.Store = storeFunc(func(string, []byte) error { close(uploading); <-finish; return nil })
	})
	unblock := sync.OnceFunc(func() { close(finish) })
	t.Cleanup(unblock) // so a failure does not hang the server shutdown
	type result struct {
		status, seq int
		body        string
	}
	written, synced := make(chan result, 1), make(chan result, 1)
	go func() {
		s, b := r.do("POST", "/api/ciphers", "A")
		written <- result{s, r.coord.Head().Seq, b}
	}()
	<-uploading
	go func() {
		s, b := r.do("GET", "/api/sync", "")
		synced <- result{s, r.coord.Head().Seq, b}
	}()
	select {
	case got := <-written:
		t.Fatalf("write answered before publish: %+v", got)
	case got := <-synced:
		t.Fatalf("read answered during an unpublished write: %+v", got)
	case <-time.After(300 * time.Millisecond):
	}
	unblock()
	for name, ch := range map[string]chan result{"write": written, "read": synced} {
		if got := <-ch; got != (result{200, 2, "0A"}) {
			t.Fatalf("%s: got %+v", name, got)
		}
	}
}

func TestIconsAndWritesDoNotWaitForEachOther(t *testing.T) {
	const icon = "/icons/example.com/icon.png"
	uploading, finish := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(finish) })
	r := newRig(t, func(c *Config, _ *vault) {
		c.Store = storeFunc(func(string, []byte) error { close(uploading); <-finish; return nil })
	})
	t.Cleanup(unblock)
	written := make(chan int, 1)
	go func() { status, _ := r.do("POST", "/api/ciphers", "A"); written <- status }()
	<-uploading
	r.expect(t, "GET", icon, "", 200) // served although a write is in progress
	unblock()
	if status := <-written; status != 200 {
		t.Fatalf("write got %d", status)
	}

	r = newRig(t, nil)
	fetching, release := make(chan struct{}), make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free)
	r.serve = func(_ http.ResponseWriter, q *http.Request) {
		if q.URL.Path == icon {
			close(fetching)
			<-release
			return
		}
		r.add("A")
	}
	done := make(chan struct{})
	go func() { defer close(done); r.do("GET", icon, "") }()
	<-fetching
	r.expect(t, "POST", "/api/ciphers", "A", 200) // published although an icon is stuck
	free()
	<-done
}

func TestConcurrentWritesFormOneChain(t *testing.T) {
	r := newRig(t, nil)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if status, text := r.do("POST", "/api/ciphers", fmt.Sprintf("<%d>", i)); status != 200 {
				t.Errorf("got %d %s", status, text)
			}
		})
	}
	wg.Wait()
	head := r.coord.Head()
	if head.Seq != 21 || head.State != "state:"+r.get() {
		t.Fatalf("head %+v does not match %q", head, r.get())
	}
}

func TestOnlySealedBytesReachTheStore(t *testing.T) {
	var stored []string
	r := newRig(t, func(c *Config, _ *vault) {
		c.Store = storeFunc(func(_ string, data []byte) error { stored = append(stored, string(data)); return nil })
	})
	r.expect(t, "POST", "/api/ciphers", "A", 200)
	head := r.coord.Head()
	if len(stored) != 1 || stored[0] != "sealed:state:0A" || head.Bundle != checkpoint.Sum([]byte(stored[0])) {
		t.Fatalf("stored %q, head %+v", stored, head)
	}
}

// Ordinary writes must reject a changed recipient set; rekey is explicit.
func TestChangedKeysAreRejectedWithoutRekey(t *testing.T) {
	r := newRig(t, func(c *Config, v *vault) {
		c.Sealer = sealer("keys-2")
		v.serve = func(http.ResponseWriter, *http.Request) {}
	})
	r.expect(t, "POST", "/identity/connect/token", "", 503)
	r.expect(t, "POST", "/identity/connect/token", "", 503)
	if head := r.coord.Head(); head.Seq != 1 || head.Keys != "keys-1" {
		t.Fatalf("head %+v", head)
	}
}

func TestSealFailureIsQuarantined(t *testing.T) {
	r := newRig(t, func(c *Config, _ *vault) { c.Sealer = brokenSealer{} })
	r.expect(t, "POST", "/api/ciphers", "x", 504)
	r.expectQuarantine(t)
}

type brokenSealer struct{}

func (brokenSealer) ID() string { return "keys-1" }
func (brokenSealer) Seal(checkpoint.Bundle, coordinator.Version) ([]byte, error) {
	return nil, errors.New("no entropy")
}

func TestUnchangedVaultPublishesNothing(t *testing.T) {
	for _, status := range []int{400, 500} {
		r := newRig(t, func(_ *Config, v *vault) {
			v.serve = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
		})
		r.expect(t, "POST", "/identity/connect/token", "bad", status)
		if r.coord.Head().Seq != 1 || r.gateway.Quarantined() {
			t.Fatalf("status %d published or quarantined", status)
		}
		r.expect(t, "POST", "/identity/connect/token", "bad", status) // reservation was released
	}
}

func TestDirtyVaultIsQuarantined(t *testing.T) {
	cases := map[string]func(*Config, *vault){
		"error after a local write": func(_ *Config, v *vault) {
			v.serve = func(w http.ResponseWriter, _ *http.Request) { v.add("x"); w.WriteHeader(500) }
		},
		"connection lost after a local write": func(_ *Config, v *vault) {
			v.serve = func(http.ResponseWriter, *http.Request) { v.add("x"); panic(http.ErrAbortHandler) }
		},
		"truncated success": func(_ *Config, v *vault) {
			v.serve = func(w http.ResponseWriter, _ *http.Request) {
				v.add("x")
				w.Header().Set("Content-Length", "100")
				io.WriteString(w, "partial")
			}
		},
		"Lite hangs": func(c *Config, v *vault) {
			c.OpTimeout = 100 * time.Millisecond
			v.serve = func(_ http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				v.add("x")
				<-r.Context().Done()
			}
		},
		"upload fails": func(c *Config, _ *vault) {
			c.Store = storeFunc(func(string, []byte) error { return errors.New("down") })
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, edit)
			r.expect(t, "POST", "/api/ciphers", "x", 504)
			if r.calls.Load() != 1 {
				t.Fatalf("Lite received the write %d times", r.calls.Load())
			}
			r.expectQuarantine(t)
		})
	}
}

func TestTakeoverDuringUpload(t *testing.T) {
	var r *rig
	r = newRig(t, func(c *Config, _ *vault) {
		c.Store = storeFunc(func(string, []byte) error { _, _, err := r.coord.Takeover("other"); return err })
	})
	r.expect(t, "POST", "/api/ciphers", "x", 504)
	r.expectQuarantine(t)
}

func TestTakeoverDuringRead(t *testing.T) {
	r := newRig(t, nil)
	r.serve = func(w http.ResponseWriter, _ *http.Request) {
		r.coord.Takeover("other")
		io.WriteString(w, "stale")
	}
	r.expect(t, "GET", "/api/sync", "", 503)
}

// lossy commits the publish but reports a failure, like a dropped reply.
type lossy struct{ *coordinator.Coordinator }

func (l lossy) Publish(id coordinator.Identity, v coordinator.Version) (coordinator.Version, error) {
	l.Coordinator.Publish(id, v)
	return coordinator.Version{}, errors.New("connection reset")
}

func TestLostPublishReplyIsResolvedByReceipt(t *testing.T) {
	r := newRig(t, func(c *Config, _ *vault) { c.Coordinator = lossy{c.Coordinator.(*coordinator.Coordinator)} })
	r.expect(t, "POST", "/api/ciphers", "A", 200)
	if r.coord.Head().Seq != 2 || r.gateway.Quarantined() {
		t.Fatal("receipt was not used")
	}
}

// slowStore gives up as soon as its context is cancelled, like a real upload.
type slowStore struct{ started chan struct{} }

func (s slowStore) Put(ctx context.Context, _ string, _ []byte) error {
	close(s.started)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(500 * time.Millisecond):
		return nil
	}
}

func TestClientDisconnectDoesNotInterruptPublish(t *testing.T) {
	store := slowStore{make(chan struct{})}
	r := newRig(t, func(c *Config, _ *vault) { c.Store = store })
	ctx, cancel := context.WithCancel(t.Context())
	request, _ := http.NewRequestWithContext(ctx, "POST", r.url+"/api/ciphers", strings.NewReader("A"))
	done := make(chan struct{})
	go func() {
		defer close(done)
		if reply, err := http.DefaultClient.Do(request); err == nil {
			reply.Body.Close()
		}
	}()
	<-store.started
	cancel()
	<-done
	if got := r.expect(t, "GET", "/api/sync", "", 200); got != "0A" || r.coord.Head().Seq != 2 {
		t.Fatalf("got %q at seq %d", got, r.coord.Head().Seq)
	}
}

func TestInternalAndReplayHeadersAreRemoved(t *testing.T) {
	r := newRig(t, nil)
	seen := make(chan http.Header, 1)
	r.serve = func(_ http.ResponseWriter, q *http.Request) { seen <- q.Header }
	request, _ := http.NewRequest("GET", r.url+"/api/sync", nil)
	for _, name := range []string{"X-Bwha-Epoch", "X-Forwarded-For", "Idempotency-Key", "X-Hop"} {
		request.Header.Set(name, "x")
	}
	request.Header.Set("Connection", "X-Hop")
	request.Header.Set("Authorization", "kept")
	reply, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	got := <-seen
	for _, name := range []string{"X-Bwha-Epoch", "X-Forwarded-For", "Idempotency-Key", "X-Hop"} {
		if got.Get(name) != "" {
			t.Errorf("%s reached Lite", name)
		}
	}
	if got.Get("Authorization") != "kept" {
		t.Error("Authorization was dropped")
	}
}

// Official clients sign the user out on 401 or 403.
func TestGatewayErrorsNeverSignTheUserOut(t *testing.T) {
	r := newRig(t, func(c *Config, _ *vault) {
		c.Store = storeFunc(func(string, []byte) error { return errors.New("down") })
	})
	r.expect(t, "POST", "/api/accounts/password/unknown", "", 404)
	r.expect(t, "GET", "/notifications/hub", "", 404)
	r.expect(t, "POST", "/api/ciphers", "x", 504)
	r.expect(t, "GET", "/api/sync", "", 503)
}

func TestClassify(t *testing.T) {
	const id = "/api/ciphers/0b0e7c1a-1111-4222-8333-444455556666"
	cases := []struct {
		method, path string
		want         Class
	}{
		{"GET", "/", Free}, {"GET", "/app/main.js", Free}, {"POST", "/app/main.js", Deny},
		{"GET", "/api/sync", Read}, {"POST", "/identity/connect/token", Write},
		{"POST", "/api/ciphers", Write}, {"DELETE", id, Write}, {"PUT", id + "/restore", Write},
		{"POST", "/api/accounts/key-management/user-key-id", Write},
		{"POST", "/api/accounts/password", Write},
		{"POST", "/api/accounts/key-management/regenerate-keys", Deny},
		{"GET", "/identity/.well-known/openid-configuration", Read},
		{"POST", "/api/folders", Write}, {"DELETE", "/api/folders/0b0e7c1a-1111-4222-8333-444455556666", Write},
		{"GET", "/icons/example.com/icon.png", Free},
		{"DELETE", "/api/folders", Deny}, {"DELETE", "/api/folders/all", Deny},
		{"GET", "/icons/localhost/icon.png", Deny}, {"GET", "/icons/example.com:80/icon.png", Deny},
		{"GET", "/icons/config", Deny}, {"POST", "/icons/example.com/icon.png", Deny},
		{"PUT", "/api/two-factor/authenticator", Write}, {"POST", "/api/two-factor/get-recover", Write},
		{"PUT", "/api/two-factor/email", Deny}, {"PUT", "/api/two-factor/duo", Deny},
		// Unlisted, bulk, or outside v1.
		{"DELETE", "/api/ciphers", Deny}, {"POST", "/api/ciphers/purge", Deny},
		{"POST", "/api/ciphers/bulk-shared-folders", Deny}, {"POST", id + "/share", Deny},
		{"POST", id + "/attachment/v2", Deny},
		{"POST", "/identity/accounts/register/finish", Deny}, {"GET", "/admin", Deny},
		{"GET", "/notifications/hub", Deny}, {"GET", "/api/new-thing", Deny},
		// Spellings Lite could read differently.
		{"GET", "/API/sync", Deny}, {"GET", "/api/%73ync", Deny}, {"GET", "/api//sync", Deny},
		{"GET", "/x/../api/sync", Deny}, {"GET", "/api/sync/", Deny}, {"GET", "/%61pi/ciphers", Deny},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.path, nil)
		if got, _ := Classify(r); got != c.want {
			t.Errorf("%s %s: got %d, want %d", c.method, c.path, got, c.want)
		}
	}
	upgrade := httptest.NewRequest("GET", "/api/sync", nil)
	upgrade.Header.Set("Upgrade", "websocket")
	override := httptest.NewRequest("GET", "/api/sync", nil)
	override.Header.Set("X-HTTP-Method-Override", "DELETE")
	for _, r := range []*http.Request{upgrade, override} {
		if got, _ := Classify(r); got != Deny {
			t.Errorf("%v was allowed", r.Header)
		}
	}
}
