package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/edge"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/edge/edgetest"
)

const (
	lease  = 4 * time.Second
	ticket = 8 * time.Second
)

var (
	simulator  string
	nextTenant atomic.Int64
)

func TestMain(m *testing.M) {
	if _, err := exec.LookPath("sqlite3"); err != nil || !edgetest.Installed() {
		if os.Getenv("BWHA_REQUIRE_EDGE") != "" {
			fmt.Println("sqlite3 is not installed")
			os.Exit(1)
		}
		os.Exit(m.Run())
	}
	state, err := os.MkdirTemp("", "bwha-agent-")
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

// fakeLite stores each POST body as a row in the restored database.
type fakeLite struct {
	server  *httptest.Server
	mu      sync.Mutex
	dir     string
	onStart func(dir string) error
	hang    atomic.Bool   // Start never finishes
	gaveUp  atomic.Int64  // how long the last hanging Start was allowed to take
	delay   atomic.Int64  // how long a write takes
	arrived chan struct{} // gets a value when a delayed write reaches Lite
	status  atomic.Int64  // answer to writes, 200 by default
	stuck   atomic.Bool   // the process is there, but requests get no answer
	misses  atomic.Int64  // how many of the next probes get no answer
	probes  atomic.Int64  // how many probes there were
	starts  atomic.Int64
}

func sqlite(dir, sql string) (string, error) {
	out, err := exec.Command("sqlite3", filepath.Join(dir, "vault.db"), ".timeout 5000", sql).CombinedOutput()
	return strings.ReplaceAll(strings.TrimSpace(string(out)), "\r", ""), err
}

func newFakeLite(t *testing.T) *fakeLite {
	f := &fakeLite{arrived: make(chan struct{}, 8)}
	f.status.Store(200)
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		dir := f.dir
		f.mu.Unlock()
		if dir == "" {
			panic(http.ErrAbortHandler)
		}
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			if wait := time.Duration(f.delay.Load()); wait > 0 {
				f.arrived <- struct{}{}
				time.Sleep(wait)
			}
			if _, err := sqlite(dir, fmt.Sprintf("INSERT INTO item VALUES('%s')", body)); err != nil {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(int(f.status.Load()))
			return
		}
		rows, _ := sqlite(dir, "SELECT group_concat(body) FROM item")
		io.WriteString(w, rows)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeLite) Start(ctx context.Context, dir string) error {
	f.starts.Add(1)
	if f.hang.Load() {
		began := time.Now()
		<-ctx.Done()
		f.gaveUp.Store(int64(time.Since(began)))
		return ctx.Err()
	}
	if f.onStart != nil {
		if err := f.onStart(dir); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir = dir
	return nil
}

func (f *fakeLite) Running(context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dir != ""
}
func (f *fakeLite) Answers(ctx context.Context) bool {
	defer f.probes.Add(1)
	if f.misses.Add(-1) >= 0 {
		return false
	}
	if f.stuck.Load() {
		<-ctx.Done()
		return false
	}
	return f.Running(ctx)
}
func (f *fakeLite) Stop() error { f.mu.Lock(); defer f.mu.Unlock(); f.dir = ""; return nil }

type cluster struct {
	t          *testing.T
	name       string
	recipients *checkpoint.Recipients
	key        *age.HybridIdentity
}

func newCluster(t *testing.T) *cluster {
	t.Helper()
	if simulator == "" {
		t.Skip("needs sqlite3 and npm ci in edge")
	}
	t.Parallel()
	key, _ := age.GenerateHybridIdentity()
	offline, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipients, err := checkpoint.ParseRecipients(strings.NewReader(key.Recipient().String() + "\n" + offline.Recipient().String()))
	if err != nil {
		t.Fatal(err)
	}
	c := &cluster{t, fmt.Sprintf("t%d", nextTenant.Add(1)), recipients, key}

	dir := t.TempDir()
	if out, err := sqlite(dir, "CREATE TABLE item(body); INSERT INTO item VALUES('seed')"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	os.Mkdir(filepath.Join(dir, "data-protection"), 0o700)
	for _, name := range []string{"data-protection/key-1.xml", "identity.pfx", "identity.pfx.password"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bundle, err := checkpoint.Source{Dir: dir}.Capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	first := coordinator.Version{Op: "first", Key: "initial/first", State: bundle.State, Keys: recipients.ID()}
	sealed, err := recipients.Seal(bundle, first)
	if err != nil {
		t.Fatal(err)
	}
	first.Bundle = checkpoint.Sum(sealed)
	if err := c.client("admin", simulator).Init(t.Context(), first, sealed); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *cluster) client(node, base string) *edge.Client {
	client, err := edge.New(base, edgetest.Token(c.name, node))
	if err != nil {
		c.t.Fatal(err)
	}
	return client
}

func (c *cluster) status() edge.Status {
	c.t.Helper()
	s, err := c.client("monitor", simulator).Status()
	if err != nil {
		c.t.Fatal(err)
	}
	return s
}

func (c *cluster) wait(what string, done func(edge.Status) bool) edge.Status {
	c.t.Helper()
	for end := time.Now().Add(40 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		s := c.status()
		if done(s) {
			return s
		}
		if time.Now().After(end) {
			c.t.Fatalf("timed out waiting for %s, cluster is %+v", what, s)
		}
	}
}

func (c *cluster) waitActive(node string) edge.Status {
	c.t.Helper()
	return c.wait(node+" to be active", func(s edge.Status) bool { return s.Phase == "ACTIVE" && s.Owner == node && s.LeaseLeftMS > 0 })
}

type node struct {
	*fakeLite
	t   *testing.T
	url string
	cut atomic.Bool // drops the link to the coordinator, both ways
	// How many claims still reach the coordinator without their answer coming back.
	loseClaims atomic.Int64
	yields     atomic.Int64 // how many times it began to let others go first
	fetches    atomic.Int64 // how many bundles it asked for
	onFetch    func()       // runs before a bundle is downloaded, not on the test's goroutine
	stop       func()
	config     Config
}

func (c *cluster) prepare(name string) *node {
	c.t.Helper()
	n := &node{fakeLite: newFakeLite(c.t), t: c.t}
	target, _ := url.Parse(simulator)
	forward := httputil.NewSingleHostReverseProxy(target)
	forward.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	link := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.cut.Load() {
			panic(http.ErrAbortHandler)
		}
		if r.URL.Path == "/v1/claim" && n.loseClaims.Add(-1) >= 0 {
			forward.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		}
		if r.URL.Path == "/v1/object" {
			n.fetches.Add(1)
			if n.onFetch != nil {
				n.onFetch()
			}
		}
		forward.ServeHTTP(w, r)
	}))
	c.t.Cleanup(link.Close)
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		c.t.Fatal(err)
	}
	address := free.Addr().String()
	free.Close()
	upstream, _ := url.Parse(n.server.URL)
	n.url = "http://" + address
	n.config = Config{Client: c.client(name, link.URL), Identities: []age.Identity{c.key}, Recipients: c.recipients,
		Lite: n.fakeLite, Upstream: upstream, Listen: address, WorkDir: c.t.TempDir(), Poll: 300 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(testLog{c.t, name, &n.yields}, nil))}
	return n
}

type testLog struct {
	t    *testing.T
	name string
	// Counts the lines that say the node lets others go first.
	yields *atomic.Int64
}

func (l testLog) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "letting others go first") {
		l.yields.Add(1)
	}
	l.t.Logf("%s %s", l.name, p)
	return len(p), nil
}

func (n *node) run() *node {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- New(n.config).Run(ctx) }()
	n.stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			n.t.Errorf("agent: %v", err)
		}
	})
	n.t.Cleanup(n.stop)
	return n
}

// waitYield waits until the node has seen a free cluster and lets others go first.
func (n *node) waitYield() {
	n.t.Helper()
	for end := time.Now().Add(20 * time.Second); n.yields.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			n.t.Fatal("the node never let others go first")
		}
	}
}

func (n *node) do(method, path, body string) (int, string) {
	request, _ := http.NewRequest(method, n.url+path, strings.NewReader(body))
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	reply, err := client.Do(request)
	if err != nil {
		return 0, err.Error()
	}
	defer reply.Body.Close()
	data, _ := io.ReadAll(reply.Body)
	return reply.StatusCode, string(data)
}

func (n *node) expect(method, path, body string, status int, text string) {
	n.t.Helper()
	got, reply := n.do(method, path, body)
	// 503 means Lite never saw the request, so a client may repeat it. It
	// happens briefly when the simulator stalls and the lease looks old.
	for end := time.Now().Add(10 * time.Second); got == 503 && status != 503 && time.Now().Before(end); {
		time.Sleep(100 * time.Millisecond)
		got, reply = n.do(method, path, body)
	}
	if got != status || (text != "" && reply != text) {
		n.t.Fatalf("%s %s: got %d %q, want %d %q", method, path, got, reply, status, text)
	}
}

func TestPartitionedOwnerIsReplacedAndReturnsAsStandby(t *testing.T) {
	c := newCluster(t)
	a := c.prepare("a").run()
	first := c.waitActive("a")
	a.expect("POST", "/api/ciphers", "kept", 200, "")
	b := c.prepare("b").run()

	a.cut.Store(true)
	// The old owner may still change its own disk, but must not say so.
	if status, _ := a.do("POST", "/api/ciphers", "lost"); status == 200 {
		t.Fatal("a cut-off owner acknowledged a write")
	}
	second := c.waitActive("b")
	if second.Epoch != first.Epoch+1 {
		t.Fatalf("epoch went from %d to %d", first.Epoch, second.Epoch)
	}
	b.expect("GET", "/api/sync", "", 200, "seed,kept")
	if status, body := a.do("GET", "/api/sync", ""); status == 200 {
		t.Fatalf("the old owner still answers: %s", body)
	}
	b.expect("POST", "/api/ciphers", "new", 200, "")

	a.cut.Store(false)
	b.stop()
	c.waitActive("a")
	a.expect("GET", "/api/sync", "", 200, "seed,kept,new")
}

func TestPlannedStopHandsOverBeforeTheLeaseEnds(t *testing.T) {
	c := newCluster(t)
	a := c.prepare("a").run()
	c.waitActive("a")
	a.expect("POST", "/api/ciphers", "kept", 200, "")
	c.prepare("b").run()
	time.Sleep(time.Second) // let the standby fetch the head
	a.stop()
	stopped := time.Now()
	c.wait("b to claim", func(s edge.Status) bool { return s.Owner == "b" })
	if waited := time.Since(stopped); waited > lease/2 {
		t.Fatalf("handover took %v", waited)
	}
	if left, _ := filepath.Glob(filepath.Join(a.config.WorkDir, "epoch-*")); len(left) > 0 {
		t.Fatalf("decrypted data was left behind: %v", left)
	}
}

func TestDirtyVaultIsRebuiltFromTheHead(t *testing.T) {
	c := newCluster(t)
	a := c.prepare("a").run()
	first := c.waitActive("a")
	a.expect("POST", "/api/ciphers", "kept", 200, "")
	a.status.Store(500)
	a.expect("POST", "/api/ciphers", "dirty", 504, "")
	a.status.Store(200)
	c.wait("a new epoch", func(s edge.Status) bool { return s.Phase == "ACTIVE" && s.Epoch > first.Epoch })
	a.expect("GET", "/api/sync", "", 200, "seed,kept")
}

func TestDeadLiteIsReplaced(t *testing.T) {
	c := newCluster(t)
	a := c.prepare("a").run()
	first := c.waitActive("a")
	a.fakeLite.Stop() // as if the container was killed
	c.wait("a new epoch", func(s edge.Status) bool { return s.Phase == "ACTIVE" && s.Epoch > first.Epoch })
	a.expect("GET", "/api/sync", "", 200, "seed")
}

func TestStandbyWithoutTheKeyNeverClaims(t *testing.T) {
	c := newCluster(t)
	stranger, _ := age.GenerateHybridIdentity()
	b := c.prepare("b")
	b.config.Identities = []age.Identity{stranger}
	b.run()
	time.Sleep(2 * time.Second)
	if s := c.status(); s.Epoch != 0 || b.starts.Load() != 0 {
		t.Fatalf("claimed without being able to decrypt: %+v", s)
	}
}

func TestStandbyWithStaleRecipientsNeverClaims(t *testing.T) {
	c := newCluster(t)
	offline, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	stale, err := checkpoint.ParseRecipients(strings.NewReader(c.key.Recipient().String() + "\n" + offline.Recipient().String()))
	if err != nil {
		t.Fatal(err)
	}
	b := c.prepare("b")
	b.config.Recipients = stale
	b.run()
	time.Sleep(2 * time.Second)
	if s := c.status(); s.Epoch != 0 || b.starts.Load() != 0 {
		t.Fatalf("claimed with stale recipients: %+v", s)
	}
}

func TestBrokenCandidateStepsAside(t *testing.T) {
	for name, onStart := range map[string]func(string) error{
		"Lite does not start": func(string) error { return errors.New("no such image") },
		"Lite changes the vault while starting": func(dir string) error {
			_, err := sqlite(dir, "INSERT INTO item VALUES('migrated')")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCluster(t)
			b := c.prepare("b")
			b.onStart = onStart
			b.run()
			c.wait("b to try", func(s edge.Status) bool { return s.Owner == "b" })
			healthy := c.prepare("c").run()
			started := time.Now()
			c.waitActive("c")
			if waited := time.Since(started); waited >= ticket {
				t.Fatalf("the healthy node waited %v for the broken one", waited)
			}
			healthy.expect("GET", "/api/sync", "", 200, "seed")
		})
	}
}

func TestSlowCandidateGivesUpWithinItsStartWindow(t *testing.T) {
	c := newCluster(t)
	b := c.prepare("b")
	b.hang.Store(true)
	b.config.StartTimeout = 300 * time.Millisecond
	b.run()
	c.wait("b to try", func(s edge.Status) bool { return s.Owner == "b" })
	healthy := c.prepare("c").run()
	started := time.Now()
	c.waitActive("c")
	if waited := time.Since(started); waited >= ticket {
		t.Fatalf("the healthy node waited %v for the slow one", waited)
	}
	healthy.expect("GET", "/api/sync", "", 200, "seed")
}

func TestStartWindowEndsWithTheTicket(t *testing.T) {
	c := newCluster(t)
	b := c.prepare("b")
	b.hang.Store(true)
	b.run()
	deadline := time.Now().Add(ticket + 5*time.Second)
	for b.gaveUp.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the candidate kept starting Lite after its ticket had run out")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if took := time.Duration(b.gaveUp.Load()); took > ticket {
		t.Fatalf("Lite was given %v to start, but the ticket lasts %v", took, ticket)
	}
}

func TestPlannedStopFinishesTheWriteThatIsRunning(t *testing.T) {
	c := newCluster(t)
	a := c.prepare("a").run()
	c.waitActive("a")
	// Longer than the 2 s that an owner who lost its lease grants, so that
	// only the long grace of a planned stop lets this write finish.
	a.delay.Store(int64(3 * time.Second))
	status := make(chan int, 1)
	go func() {
		// 503 means Lite never saw the request; see expect.
		code, _ := a.do("POST", "/api/ciphers", "slow")
		for end := time.Now().Add(10 * time.Second); code == 503 && time.Now().Before(end); {
			time.Sleep(100 * time.Millisecond)
			code, _ = a.do("POST", "/api/ciphers", "slow")
		}
		status <- code
	}()
	select {
	case <-a.arrived:
	case code := <-status:
		t.Fatalf("the write ended with %d before it reached Lite", code)
	case <-time.After(20 * time.Second):
		t.Fatal("the write never reached Lite")
	}
	a.stop()
	if code := <-status; code != 200 {
		t.Fatalf("the running write ended with %d", code)
	}
	b := c.prepare("b").run()
	c.waitActive("b")
	b.expect("GET", "/api/sync", "", 200, "seed,slow")
}

func TestHungLiteIsReplaced(t *testing.T) {
	c := newCluster(t)
	a := c.prepare("a")
	a.config.ProbeEvery, a.config.ProbeTimeout = 100*time.Millisecond, 200*time.Millisecond
	a.run()
	first := c.waitActive("a")
	// Long enough for several probes: a healthy Lite must not be given up.
	time.Sleep(2 * time.Second)
	if s := c.status(); s.Epoch != first.Epoch || s.Phase != "ACTIVE" {
		t.Fatalf("a healthy Lite was replaced: %+v", s)
	}
	a.stuck.Store(true) // the container is still there, reads would only time out
	c.wait("a to give up the hung Lite", func(s edge.Status) bool { return s.Epoch > first.Epoch || s.Phase != "ACTIVE" })
	a.stuck.Store(false)
	c.wait("a new epoch", func(s edge.Status) bool { return s.Phase == "ACTIVE" && s.Epoch > first.Epoch })
	a.expect("GET", "/api/sync", "", 200, "seed")
}

func TestOneSlowAnswerDoesNotReplaceLite(t *testing.T) {
	c := newCluster(t)
	a := c.prepare("a")
	a.config.ProbeEvery, a.config.ProbeTimeout = 50*time.Millisecond, time.Second
	a.run()
	first := c.waitActive("a")
	for range 3 { // two misses in a row, then an answer, never three misses
		a.misses.Store(2)
		for seen, end := a.probes.Load(), time.Now().Add(20*time.Second); a.probes.Load() < seen+4; {
			if time.Now().After(end) {
				t.Fatalf("Lite was probed %d times, want %d", a.probes.Load(), seen+4)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if s := c.status(); s.Epoch != first.Epoch || s.Phase != "ACTIVE" {
		t.Fatalf("Lite was replaced after two misses in a row: %+v", s)
	}
}

func TestClaimWhoseAnswerWasLostIsTakenUp(t *testing.T) {
	c := newCluster(t)
	a := c.prepare("a")
	// One call tries four times. All of them reach the coordinator, none answers.
	a.loseClaims.Store(4)
	a.run()
	s := c.waitActive("a")
	// A node that waits for the ticket to run out claims again: epoch 2, one
	// failed claim.
	if s.Epoch != 1 || s.FailedClaims != 0 {
		t.Fatalf("the node waited for its own ticket to run out: %+v", s)
	}
	if left := a.loseClaims.Load(); left > 0 {
		t.Fatalf("%d of the lost claims were never sent", left)
	}
	a.expect("GET", "/api/sync", "", 200, "seed")
}

func TestYieldingStandbyLetsAnotherClaimFirst(t *testing.T) {
	c := newCluster(t)
	b := c.prepare("b")
	b.config.Yield, b.config.Poll = true, 4*time.Second
	b.run()
	b.waitYield()
	c.prepare("c").run()
	if s := c.waitActive("c"); s.Epoch != 1 {
		t.Fatalf("b did not yield: %+v", s)
	}
}

func TestYieldingStandbyTakesOverAloneAndYieldsEachTime(t *testing.T) {
	c := newCluster(t)
	const poll = 3 * time.Second
	b := c.prepare("b")
	b.config.Yield, b.config.Poll = true, poll
	b.run()
	b.waitYield()
	began := time.Now()
	other := c.prepare("c").run()
	c.waitActive("c")
	// Keep b waiting for longer than it yields. That must not count next time.
	time.Sleep(time.Until(began.Add(2 * poll)))
	stopping := time.Now()
	other.stop()
	c.wait("b to claim", func(s edge.Status) bool { return s.Owner == "b" })
	if waited := time.Since(stopping); waited < poll*3/2 {
		t.Fatalf("b yielded for only %v", waited)
	}
	c.waitActive("b")
	b.expect("GET", "/api/sync", "", 200, "seed")
}

func TestYieldingStandbyDoesNotWaitForACandidateThatFailed(t *testing.T) {
	c := newCluster(t)
	broken := c.prepare("c")
	broken.onStart = func(string) error { return errors.New("no such image") }
	broken.run()
	c.wait("c to fail", func(s edge.Status) bool { return s.Phase == "RECOVERING" && s.TicketLeftMS == 0 })
	broken.stop()
	b := c.prepare("b")
	b.config.Yield, b.config.Poll = true, 20*time.Second
	began := time.Now()
	b.run()
	c.waitActive("b")
	if waited := time.Since(began); waited >= b.config.Poll {
		t.Fatalf("b waited %v for a candidate that had failed", waited)
	}
}

func TestYieldingStandbyUsesTheStatusFromAfterItsDownload(t *testing.T) {
	for name, cut := range map[string]bool{"answered": false, "no answer at first": true} {
		t.Run(name, func(t *testing.T) {
			c := newCluster(t)
			b := c.prepare("b")
			b.config.Yield, b.config.Poll = true, 3*time.Second
			other, head := c.client("c", simulator), c.status().Head
			failed := make(chan struct{})
			b.onFetch = sync.OnceFunc(func() { // another candidate claims and fails meanwhile
				defer close(failed)
				id, _, err := other.ClaimTicket("boot", head)
				if err == nil {
					err = other.Resign(id)
				}
				if err != nil {
					t.Error(err)
				}
				b.cut.Store(cut) // this download still goes through
			})
			b.run()
			<-failed
			if cut {
				time.Sleep(3 * time.Second) // longer than one call keeps trying
				b.cut.Store(false)
			}
			c.waitActive("b")
			if n := b.yields.Load(); n != 0 {
				t.Fatalf("b let others go first %d times after a candidate had failed", n)
			}
		})
	}
}

func TestStandbyFetchesWhatWasPublishedDuringItsDownload(t *testing.T) {
	c := newCluster(t)
	a := c.prepare("a").run()
	c.waitActive("a")
	b := c.prepare("b")
	b.config.Yield, b.config.Poll = true, 3*time.Second
	b.onFetch = sync.OnceFunc(func() {
		code, _ := a.do("POST", "/api/ciphers", "new")
		for end := time.Now().Add(10 * time.Second); code == 503 && time.Now().Before(end); { // see expect
			time.Sleep(100 * time.Millisecond)
			code, _ = a.do("POST", "/api/ciphers", "new")
		}
		if code != 200 {
			t.Errorf("the write ended with %d", code)
		}
		a.stop()
	})
	b.run()
	b.waitYield()
	if n := b.fetches.Load(); n != 2 {
		t.Fatalf("b began to wait after %d downloads, want 2", n)
	}
	c.waitActive("b")
	b.expect("GET", "/api/sync", "", 200, "seed,new")
}
