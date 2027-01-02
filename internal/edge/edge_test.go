package edge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/edge/edgetest"
)

// These tests run the real Worker and Durable Object in Cloudflare's local
// runtime, with short leases.
const (
	lease  = 2400 * time.Millisecond
	ticket = 1200 * time.Millisecond
)

var (
	simulator  string // base URL, empty when the tools are not installed
	nextTenant atomic.Int64
)

func TestMain(m *testing.M) {
	if !edgetest.Installed() {
		os.Exit(m.Run())
	}
	state, err := os.MkdirTemp("", "bwha-edge-")
	if err != nil {
		panic(err)
	}
	i, err := edgetest.Start(state, lease, ticket)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	simulator = i.URL
	code := m.Run()
	i.Stop()
	os.RemoveAll(state)
	os.Exit(code)
}

type cluster struct {
	t    *testing.T
	url  string
	name string
}

func newCluster(t *testing.T) *cluster {
	t.Helper()
	if simulator == "" {
		t.Skip("run npm ci in edge first")
	}
	t.Parallel()
	c := &cluster{t, simulator, fmt.Sprintf("t%d", nextTenant.Add(1))}
	data := []byte("first")
	if err := c.node("admin").Init(t.Context(), version("first", "", "initial/first", data), data); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *cluster) node(name string) *Client {
	c.t.Helper()
	client, err := New(c.url, edgetest.Token(c.name, name))
	if err != nil {
		c.t.Fatal(err)
	}
	return client
}

func (c *cluster) head() coordinator.Version {
	c.t.Helper()
	s, err := c.node("a").Status()
	if err != nil {
		c.t.Fatal(err)
	}
	return s.Head
}

func version(op, parent, key string, data []byte) coordinator.Version {
	return coordinator.Version{Op: op, Parent: parent, Key: key, Bundle: checkpoint.Sum(data),
		State: checkpoint.Sum([]byte("state " + op)), Keys: strings.Repeat("0", 16)}
}

// open claims and activates, waiting for an earlier owner to run out.
func (c *cluster) open(node, boot string) *Session {
	c.t.Helper()
	client := c.node(node)
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		head := c.head()
		id, err := client.Claim(boot, head)
		if (errors.Is(err, ErrHeld) || errors.Is(err, ErrStaleHead)) && time.Now().Before(deadline) {
			continue
		}
		if err != nil {
			c.t.Fatal(err)
		}
		s, err := client.Open(id, head)
		if err != nil {
			c.t.Fatal(err)
		}
		c.t.Cleanup(s.Close)
		return s
	}
}

func key(s *Session, op string) string { return fmt.Sprintf("epoch-%d/%s", s.id.Epoch, op) }

func (c *cluster) tryPrepare(s *Session, op string) (coordinator.Version, error) {
	parent, err := s.Reserve(s.id, op)
	if err != nil {
		return coordinator.Version{}, err
	}
	data := []byte("bundle " + op)
	v := version(op, parent.ID(), key(s, op), data)
	return v, s.Put(c.t.Context(), v.Key, data)
}

func (c *cluster) prepare(s *Session, op string) coordinator.Version {
	c.t.Helper()
	v, err := c.tryPrepare(s, op)
	if err != nil {
		c.t.Fatal(err)
	}
	return v
}

func want(t *testing.T, what string, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s: got %v, want %v", what, err, target)
	}
}

func TestPublishAndReceipts(t *testing.T) {
	c := newCluster(t)
	s := c.open("a", "boot")
	v := c.prepare(s, "one")
	if _, ok := s.Receipt("one"); ok {
		t.Fatal("receipt before publish")
	}
	if _, err := s.client.Fetch(t.Context(), v); err == nil {
		t.Fatal("an unpublished object could be fetched")
	}
	first, err := s.Publish(s.id, v)
	if err != nil || first.Seq != 2 || first.Epoch != s.id.Epoch || c.head() != first {
		t.Fatalf("got %+v, %v", first, err)
	}
	if again, err := s.Publish(s.id, v); err != nil || again != first {
		t.Fatalf("repeat: %+v, %v", again, err)
	}
	changed := v
	changed.State = checkpoint.Sum(nil)
	_, err = s.Publish(s.id, changed)
	want(t, "same op, other content", err, coordinator.ErrMismatch)
	if data, err := s.client.Fetch(t.Context(), first); err != nil || string(data) != "bundle one" {
		t.Fatalf("fetch: %q, %v", data, err)
	}
	_, err = s.Reserve(s.id, "one")
	want(t, "reusing a published op", err, coordinator.ErrMismatch)
}

func TestPublishNeedsObjectAndParent(t *testing.T) {
	c := newCluster(t)
	s := c.open("a", "boot")
	parent, err := s.Reserve(s.id, "op")
	if err != nil {
		t.Fatal(err)
	}
	v := version("op", parent.ID(), key(s, "op"), []byte("data"))
	_, err = s.Publish(s.id, v)
	want(t, "missing object", err, ErrMissing)
	if err := s.Put(t.Context(), v.Key, []byte("half")); err != nil {
		t.Fatal(err)
	}
	_, err = s.Publish(s.id, v)
	want(t, "object with other content", err, ErrMissing)
	want(t, "overwriting an object", s.Put(t.Context(), v.Key, []byte("data")), coordinator.ErrMismatch)
	half := version("op", "x:"+v.Bundle, v.Key, []byte("half"))
	_, err = s.Publish(s.id, half)
	want(t, "wrong parent", err, coordinator.ErrMismatch)
	want(t, "key of another op", s.Put(t.Context(), key(s, "other"), []byte("x")), coordinator.ErrMismatch)
	if c.head().Seq != 1 {
		t.Fatal("head moved")
	}
}

func TestOnlyOneCandidateWins(t *testing.T) {
	c := newCluster(t)
	c.open("a", "old").Close()
	time.Sleep(lease)
	head := c.head()
	var won atomic.Int64
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			_, err := c.node([]string{"b", "c"}[i%2]).Claim(fmt.Sprintf("boot%d", i), head)
			if err == nil {
				won.Add(1)
			} else if !errors.Is(err, ErrHeld) {
				t.Errorf("unexpected: %v", err)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("%d candidates won", won.Load())
	}
}

func TestLeaseHoldsWhileRenewedAndOldOwnerStopsFirst(t *testing.T) {
	c := newCluster(t)
	s := c.open("a", "boot")
	head := c.head()
	for end := time.Now().Add(2 * lease); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if _, err := c.node("b").Claim("b", head); !errors.Is(err, ErrHeld) {
			t.Fatalf("claimed a live lease: %v", err)
		}
	}
	// A busy machine may delay one renewal, so allow it to catch up.
	for end := time.Now().Add(lease); s.Check(s.id) != nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a renewing owner is not usable")
		}
	}
	v := c.prepare(s, "late")
	s.Close() // as if the owner lost its network
	var stopped, claimed time.Time
	for claimed.IsZero() {
		if stopped.IsZero() && s.Check(s.id) != nil {
			stopped = time.Now()
		}
		if _, err := c.node("b").Claim("b", head); err == nil {
			claimed = time.Now()
		}
		time.Sleep(10 * time.Millisecond)
	}
	if stopped.IsZero() || claimed.Sub(stopped) < lease/3 {
		t.Fatalf("old owner stopped at %v, new one started at %v", stopped, claimed)
	}
	_, err := s.Publish(s.id, v)
	want(t, "publish after losing the epoch", err, coordinator.ErrRevoked)
	want(t, "renewal after losing the epoch", s.renew(t.Context()), coordinator.ErrRevoked)
	want(t, "upload after losing the epoch", s.Put(t.Context(), key(s, "late"), []byte("x")), coordinator.ErrRevoked)
	if c.head() != head {
		t.Fatal("head moved")
	}
}

func TestExpiredLeaseCannotPublishOrRevive(t *testing.T) {
	c := newCluster(t)
	s := c.open("a", "boot")
	v := c.prepare(s, "op")
	s.Close()
	time.Sleep(lease + 100*time.Millisecond)
	// Nobody has taken over, but the lease is gone all the same.
	_, err := s.Publish(s.id, v)
	want(t, "publish", err, coordinator.ErrRevoked)
	want(t, "renew", s.renew(t.Context()), coordinator.ErrRevoked)
}

func TestOldRenewalNumberIsIgnored(t *testing.T) {
	c := newCluster(t)
	s := c.open("a", "boot")
	s.Close()
	if err := s.renew(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.renewal--
	want(t, "duplicate", s.renew(t.Context()), coordinator.ErrMismatch)
}

func TestLateReadyAndBlocking(t *testing.T) {
	c := newCluster(t)
	head := c.head()
	slow, err := c.node("b").Claim("slow", head)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := c.node("b").Claim("slow", head); err != nil || again != slow {
		t.Fatalf("repeating a claim: %+v, %v", again, err)
	}
	time.Sleep(ticket)
	_, err = c.node("b").Open(slow, head)
	want(t, "ready after the ticket ran out", err, coordinator.ErrRevoked)
	for i := 1; ; i++ {
		_, err := c.node("c").Claim(fmt.Sprint("try", i), head)
		if errors.Is(err, ErrBlocked) {
			if i != 6 {
				t.Fatalf("blocked after %d failed claims", i)
			}
			break
		}
		if err != nil || i > 6 {
			t.Fatalf("claim %d: %v", i, err)
		}
		time.Sleep(ticket)
	}
	if err := c.node("c").Unblock(); err == nil {
		t.Fatal("a node unblocked the cluster")
	}
	if err := c.node("admin").Unblock(); err != nil {
		t.Fatal(err)
	}
	c.open("c", "after")
}

func TestReadyNeedsTheFrozenHead(t *testing.T) {
	c := newCluster(t)
	head := c.head()
	wrong := head
	wrong.Bundle = checkpoint.Sum([]byte("empty vault"))
	_, err := c.node("b").Claim("b", wrong)
	want(t, "claim without proof of the head", err, ErrStaleHead)
	id, err := c.node("b").Claim("b", head)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.node("b").Open(id, wrong)
	want(t, "ready with another head", err, ErrStaleHead)
	_, err = c.node("c").Open(id, head)
	want(t, "ready from another node", err, coordinator.ErrRevoked)
}

// F08 against the real runtime: the lease runs out while a publish is in flight.
func TestPublishRacingTakeover(t *testing.T) {
	var published, lost atomic.Int64
	t.Run("rounds", func(t *testing.T) {
		for i := range 16 {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				c := newCluster(t)
				var s *Session
				var v coordinator.Version
				// The local simulator sometimes stalls for longer than a lease.
				// Set the round up again then; only the race itself is judged.
				for try := 0; ; try++ {
					var err error
					s = c.open("a", fmt.Sprint("old", try))
					if v, err = c.tryPrepare(s, fmt.Sprint("op", try)); err == nil {
						s.Close()
						err = s.renew(t.Context()) // a full lease from a known moment
					}
					if err == nil {
						break
					}
					if try == 5 {
						t.Fatal(err)
					}
					s.Close()
				}
				time.Sleep(time.Until(s.asked.Add(lease + time.Duration(i-8)*3*time.Millisecond)))
				var publishErr error
				var wg sync.WaitGroup
				wg.Go(func() { _, publishErr = s.Publish(s.id, v) })
				next := c.open("b", "new")
				wg.Wait()
				frozen, err := next.Reserve(next.id, "probe")
				if err != nil {
					t.Fatal(err)
				}
				if (frozen.Op == v.Op) != (publishErr == nil) {
					t.Fatalf("publish error %v, but the new owner starts from %s", publishErr, frozen.Op)
				}
				if publishErr == nil {
					published.Add(1)
				} else {
					lost.Add(1)
				}
			})
		}
	})
	t.Logf("publish won %d, takeover won %d", published.Load(), lost.Load())
}

// dropReplies forwards requests but loses the first reply to each listed path.
func dropReplies(t *testing.T, paths ...string) string {
	target, _ := url.Parse(simulator)
	proxy := httputil.NewSingleHostReverseProxy(target)
	var mu sync.Mutex
	left := map[string]bool{}
	for _, p := range paths {
		left[p] = true
	}
	proxy.ModifyResponse = func(r *http.Response) error {
		mu.Lock()
		defer mu.Unlock()
		if left[r.Request.URL.Path] {
			delete(left, r.Request.URL.Path)
			io.Copy(io.Discard, r.Body)
			return errors.New("reply lost")
		}
		return nil
	}
	proxy.ErrorHandler = func(http.ResponseWriter, *http.Request, error) { panic(http.ErrAbortHandler) }
	server := httptest.NewServer(proxy)
	t.Cleanup(server.Close)
	return server.URL
}

func TestLostRepliesAreHarmless(t *testing.T) {
	c := newCluster(t)
	c.url = dropReplies(t, "/v1/claim", "/v1/ready", "/v1/reserve", "/v1/object", "/v1/publish", "/v1/release")
	s := c.open("a", "boot")
	if s.id.Epoch != 1 {
		t.Fatalf("a lost reply cost an epoch: %d", s.id.Epoch)
	}
	v := c.prepare(s, "op")
	if got, err := s.Publish(s.id, v); err != nil || got.Seq != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := s.Reserve(s.id, "unused"); err != nil {
		t.Fatal(err)
	}
	if err := s.Release(s.id, "unused"); err != nil {
		t.Fatal(err)
	}
	// A reservation nobody remembers must not block the next write.
	if _, err := s.Reserve(s.id, "forgotten"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(s.id, "next"); err != nil {
		t.Fatal(err)
	}
}

func TestResignEndsTheLeaseAtOnce(t *testing.T) {
	c := newCluster(t)
	s := c.open("a", "boot")
	if err := s.Resign(); err != nil {
		t.Fatal(err)
	}
	if s.Check(s.id) == nil {
		t.Fatal("still usable after resigning")
	}
	if _, err := c.node("b").Claim("b", c.head()); err != nil {
		t.Fatal(err)
	}
}

func TestResignAbandonsAnUnfinishedWrite(t *testing.T) {
	c := newCluster(t)
	s := c.open("a", "boot")
	v := c.prepare(s, "op")
	if err := s.Resign(); err != nil {
		t.Fatal(err)
	}
	_, err := s.Publish(s.id, v)
	want(t, "publish after resigning", err, coordinator.ErrRevoked)
	next := c.open("b", "next")
	if parent, err := next.Reserve(next.id, "new"); err != nil || parent.Seq != 1 {
		t.Fatalf("got %+v, %v", parent, err)
	}
	want(t, "resigning for the next owner", s.Resign(), coordinator.ErrRevoked)
	if next.Check(next.id) != nil {
		t.Fatal("an old owner ended the new lease")
	}
}

func TestFailedCandidateCanStepAside(t *testing.T) {
	c := newCluster(t)
	id, err := c.node("b").Claim("b", c.head())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.node("b").Resign(id); err != nil {
		t.Fatal(err)
	}
	if _, err := c.node("c").Claim("c", c.head()); err != nil {
		t.Fatalf("the ticket was not given up: %v", err)
	}
}

// The cluster is created, but the answer never arrives.
func TestInitSurvivesALostReply(t *testing.T) {
	if simulator == "" {
		t.Skip("run npm ci in edge first")
	}
	t.Parallel()
	c := &cluster{t, simulator, fmt.Sprintf("t%d", nextTenant.Add(1))}
	admin := c.node("admin")
	lost := false
	admin.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		reply, err := http.DefaultTransport.RoundTrip(r)
		if err == nil && r.URL.Path == "/v1/init" && !lost {
			lost = true
			reply.Body.Close()
			return nil, errors.New("reply lost")
		}
		return reply, err
	})
	data := []byte("first")
	if err := admin.Init(t.Context(), version("first", "", "initial/first", data), data); err != nil || !lost {
		t.Fatalf("lost %v, got %v", lost, err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAccess(t *testing.T) {
	c := newCluster(t)
	data := []byte("again")
	want(t, "second init", c.node("admin").Init(t.Context(), version("again", "", "initial/again", data), data), coordinator.ErrInitialized)
	if err := c.node("a").Init(t.Context(), version("x", "", "initial/x", data), data); err == nil {
		t.Fatal("a node initialized the cluster")
	}
	if _, err := c.node("admin").Claim("x", c.head()); err == nil {
		t.Fatal("the admin token became an owner")
	}
	if _, err := c.node("monitor").Status(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.node("monitor").Claim("x", c.head()); err == nil {
		t.Fatal("the entry token became an owner")
	}
	stranger, _ := New(simulator, strings.Repeat("x", 64))
	if _, err := stranger.Status(); err == nil {
		t.Fatal("an unknown token was accepted")
	}
	other := newClusterNamed(t, c, "t99")
	if s, err := other.node("a").Status(); err != nil || s.Phase != "UNINITIALIZED" {
		t.Fatalf("a token saw another cluster: %+v, %v", s, err)
	}
	if _, err := New("http://coordinator.example.com", "x"); err == nil {
		t.Fatal("plain HTTP to a remote host was accepted")
	}
}

func newClusterNamed(t *testing.T, c *cluster, name string) *cluster { return &cluster{t, c.url, name} }

func TestHistorySurvivesRestart(t *testing.T) {
	if simulator == "" {
		t.Skip("run npm ci in edge first")
	}
	// Not parallel: starting a second simulator stalls the first one for longer
	// than the short leases the other tests rely on.
	state := t.TempDir()
	i, err := edgetest.Start(state, lease, ticket)
	if err != nil {
		t.Fatal(err)
	}
	c := &cluster{t, i.URL, "t0"}
	data := []byte("first")
	if err := c.node("admin").Init(t.Context(), version("first", "", "initial/first", data), data); err != nil {
		t.Fatal(err)
	}
	s := c.open("a", "boot")
	v := c.prepare(s, "op")
	published, err := s.Publish(s.id, v)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	i.Stop() // kills the runtime without a clean shutdown

	if i, err = edgetest.Start(state, lease, ticket); err != nil {
		t.Fatal(err)
	}
	defer i.Stop()
	c.url = i.URL
	if c.head() != published {
		t.Fatalf("head after restart: %+v", c.head())
	}
	want(t, "init after restart", c.node("admin").Init(t.Context(), version("new", "", "initial/new", data), data), coordinator.ErrInitialized)
	if data, err := c.node("b").Fetch(context.Background(), published); err != nil || string(data) != "bundle op" {
		t.Fatalf("fetch after restart: %q, %v", data, err)
	}
}
