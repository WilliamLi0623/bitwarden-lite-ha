package entry

import (
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/edge"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/edge/edgetest"
)

const lease = 6 * time.Second

// origin is a node's gateway: a real Guard with a replaceable application.
type origin struct {
	name   string
	client *edge.Client
	epoch  atomic.Int64
	app    atomic.Pointer[http.HandlerFunc]
	broken atomic.Pointer[http.HandlerFunc] // answers instead of the guard
	calls  atomic.Int64
	url    string
}

func newOrigin(t *testing.T, name string) *origin {
	o := &origin{name: name}
	guard := Guard{testKey, func() int { return int(o.epoch.Load()) }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.calls.Add(1)
		if app := o.app.Load(); app != nil {
			(*app)(w, r)
			return
		}
		io.WriteString(w, name)
	})}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if broken := o.broken.Load(); broken != nil {
			(*broken)(w, r)
			return
		}
		guard.ServeHTTP(w, r)
	}))
	t.Cleanup(server.CloseClientConnections)
	o.url = server.URL
	return o
}

func (o *origin) run(app http.HandlerFunc)   { o.app.Store(&app) }
func (o *origin) replace(b http.HandlerFunc) { o.broken.Store(&b) }

func (o *origin) lead(t *testing.T) *edge.Session {
	t.Helper()
	for end := time.Now().Add(3 * lease); ; time.Sleep(50 * time.Millisecond) {
		status, err := o.client.Status()
		if err != nil {
			t.Fatal(err)
		}
		id, err := o.client.Claim("boot-"+o.name, status.Head)
		if errors.Is(err, edge.ErrHeld) && time.Now().Before(end) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		s, err := o.client.Open(id, status.Head)
		if err != nil {
			t.Fatal(err)
		}
		o.epoch.Store(int64(id.Epoch))
		t.Cleanup(s.Close)
		return s
	}
}

func drop(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

func TestEntryWorker(t *testing.T) {
	if !edgetest.Installed() {
		t.Skip("run npm ci in edge first")
	}
	a, b := newOrigin(t, "a"), newOrigin(t, "b")
	key := hex.EncodeToString(testKey)
	i, err := edgetest.Start(t.TempDir(), lease, lease, edgetest.Entry{Cluster: "t0",
		Origins: map[string]string{"a": a.url, "b": b.url}, Keys: map[string]string{"a": key, "b": key}})
	if err != nil {
		t.Fatal(err)
	}
	defer i.Stop()
	client := func(node string) *edge.Client {
		c, err := edge.New(i.URL, edgetest.Token("t0", node))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a.client, b.client = client("a"), client("b")
	data := []byte("bundle")
	if err := client("admin").Init(t.Context(), coordinator.Version{Op: "first", Key: "initial/first",
		Bundle: checkpoint.Sum(data), State: checkpoint.Sum(nil), Keys: strings.Repeat("0", 16)}, data); err != nil {
		t.Fatal(err)
	}
	status := func() edge.Status {
		t.Helper()
		s, err := client("monitor").Status()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	do := func(method, path string, header ...string) (int, string, http.Header) {
		t.Helper()
		r, _ := http.NewRequest(method, i.EntryURL+path, strings.NewReader("body"))
		for n := 0; n < len(header); n += 2 {
			r.Header.Set(header[n], header[n+1])
		}
		reply, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer reply.Body.Close()
		text, _ := io.ReadAll(reply.Body)
		if reply.StatusCode == 401 || reply.StatusCode == 403 {
			t.Fatalf("%s %s: status %d would sign the user out", method, path, reply.StatusCode)
		}
		return reply.StatusCode, string(text), reply.Header
	}
	// The entry may remember a route for a second.
	eventually := func(what string, limit time.Duration, done func() bool) {
		t.Helper()
		for end := time.Now().Add(limit); !done(); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting for %s; cluster is %+v", what, status())
			}
		}
	}
	serves := func(node string) func() bool {
		return func() bool { code, text, _ := do("GET", "/api/sync"); return code == 200 && text == node }
	}

	if code, text, _ := do("GET", "/api/sync"); code != 503 || !strings.Contains(text, `"object":"error"`) {
		t.Fatalf("without an owner: %d %s", code, text)
	}
	whole := t // sessions must outlive the subtest that opens them
	first := a.lead(whole)
	eventually("node a", 5*time.Second, serves("a"))

	t.Run("passes requests on faithfully", func(t *testing.T) {
		seen := make(chan *http.Request, 1)
		a.run(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			seen <- r
			w.Header().Set("X-Reply", string(body))
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, "lite says no")
		})
		defer a.app.Store(nil)
		code, text, header := do("POST", "/api/ciphers/x?a=%20b&c=d", "Authorization", "Bearer kept", "X-Bwha-Auth", "forged",
			"X-Forwarded-For", "198.51.100.1", "Idempotency-Key", "again")
		if code != 400 || text != "lite says no" || header.Get("X-Reply") != "body" || header.Get(markHeader) != "" {
			t.Fatalf("got %d %q %v", code, text, header)
		}
		r := <-seen
		if r.RequestURI != "/api/ciphers/x?a=%20b&c=d" || r.Header.Get("Authorization") != "Bearer kept" ||
			r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Idempotency-Key") != "" {
			t.Fatalf("origin saw %s %v", r.RequestURI, r.Header)
		}
	})

	t.Run("refuses live push", func(t *testing.T) {
		before := a.calls.Load()
		if code, _, _ := do("GET", "/notifications/hub", "Upgrade", "websocket", "Connection", "Upgrade"); code != 404 || a.calls.Load() != before {
			t.Fatalf("got %d", code)
		}
	})

	t.Run("refuses internal health path from clients", func(t *testing.T) {
		before := a.calls.Load()
		if code, _, _ := do("GET", "/.bwha/health"); code != 404 || a.calls.Load() != before {
			t.Fatalf("got %d", code)
		}
	})

	t.Run("sends a write only once", func(t *testing.T) {
		before := a.calls.Load()
		a.run(drop)
		defer a.app.Store(nil)
		if code, _, _ := do("POST", "/api/ciphers"); code != 504 || a.calls.Load() != before+1 {
			t.Fatalf("status %d after %d deliveries", code, a.calls.Load()-before)
		}
	})

	t.Run("hides refusals from in between and keeps the only node", func(t *testing.T) {
		a.replace(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
		if code, _, _ := do("GET", "/api/sync"); code != 504 {
			t.Fatalf("got %d", code)
		}
		time.Sleep(5 * time.Second) // three probes, one second apart
		if s := status(); s.Phase != "ACTIVE" || s.Epoch != 1 {
			t.Fatalf("the only node was evicted: %+v", s)
		}
		a.broken.Store(nil)
	})

	t.Run("lets go of a frozen owner", func(t *testing.T) {
		reached := make(chan struct{})
		thaw := make(chan struct{})
		defer close(thaw)
		a.run(func(http.ResponseWriter, *http.Request) {
			close(reached)
			<-thaw
		})
		defer a.app.Store(nil)
		started := time.Now()
		done := make(chan int, 1)
		go func() { code, _, _ := do("POST", "/api/ciphers"); done <- code }()
		select {
		case <-reached:
		case <-time.After(5 * time.Second):
			t.Fatal("frozen request never reached the owner")
		}
		if err := first.Resign(); err != nil {
			t.Fatal(err)
		}
		a.epoch.Store(0)
		b.lead(whole)
		if code := <-done; code != 504 || time.Since(started) > 8*time.Second {
			t.Fatalf("got %d after %v", code, time.Since(started))
		}
		eventually("node b", 5*time.Second, serves("b"))
	})

	// From here a is a healthy standby that checks in regularly.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			if s, err := a.client.Status(); err == nil {
				a.client.Standby(s.Head)
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
			}
		}
	}()

	t.Run("one lost connection evicts nobody", func(t *testing.T) {
		b.run(drop)
		do("GET", "/api/sync")
		b.app.Store(nil)
		time.Sleep(4 * time.Second)
		if s := status(); s.Phase != "ACTIVE" || s.Epoch != 2 {
			t.Fatalf("evicted after a single failure: %+v", s)
		}
	})

	t.Run("evicts an owner that clients cannot reach", func(t *testing.T) {
		b.replace(drop)
		do("GET", "/api/sync")
		eventually("the eviction", 10*time.Second, func() bool { return status().Phase == "EVICTED" })
		evicted := time.Now()
		head := status().Head
		id := coordinator.Identity{Epoch: 2, Boot: "boot-b"}
		if _, err := b.client.Open(id, head); !errors.Is(err, coordinator.ErrRevoked) {
			t.Fatalf("an evicted owner could go on: %v", err)
		}
		if err := b.client.Resign(id); err != nil {
			t.Fatal(err)
		}
		if _, err := a.client.Claim("early", head); !errors.Is(err, edge.ErrHeld) {
			t.Fatalf("claimed while the old owner may still trust its lease: %v", err)
		}
		// Once the wait is over the cluster is free, but not for the node that
		// clients could not reach.
		err := edge.ErrHeld
		for errors.Is(err, edge.ErrHeld) {
			time.Sleep(50 * time.Millisecond)
			_, err = b.client.Claim("back", head)
		}
		if !errors.Is(err, edge.ErrTooSoon) {
			t.Fatalf("the evicted node came back: %v", err)
		}
		if waited := time.Since(evicted); waited < lease/3-500*time.Millisecond || waited >= lease {
			t.Fatalf("the cluster became free after %v", waited)
		}
		a.lead(whole)
		eventually("node a", 5*time.Second, serves("a"))
	})

	t.Run("does not evict twice in a row", func(t *testing.T) {
		b.broken.Store(nil)
		if s, err := b.client.Status(); err != nil {
			t.Fatal(err)
		} else if _, err := b.client.Standby(s.Head); err != nil {
			t.Fatal(err)
		}
		a.replace(drop)
		do("GET", "/api/sync")
		time.Sleep(5 * time.Second)
		if s := status(); s.Phase != "ACTIVE" || s.Epoch != 3 {
			t.Fatalf("evicted again within minutes: %+v", s)
		}
	})
}
