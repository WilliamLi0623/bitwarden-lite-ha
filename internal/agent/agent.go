// Package agent runs one node: it waits as a standby, takes the cluster over
// when its owner is gone, serves while it holds the lease, and steps back to
// standby whenever it can no longer be sure of its data or its authority.
package agent

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"filippo.io/age"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/edge"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/entry"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/gateway"
)

// Lite runs the Bitwarden server on one config directory at a time.
type Lite interface {
	// Start returns once Lite answers requests that need its database.
	Start(ctx context.Context, dir string) error
	Running(ctx context.Context) bool
	// Answers reports whether Lite answers a request that needs its database
	// before ctx ends. A hung Lite is still running.
	Answers(ctx context.Context) bool
	// Stop must be safe to call at any time, also for a leftover instance.
	Stop() error
}

type Config struct {
	Client     *edge.Client
	Identities []age.Identity
	Recipients *checkpoint.Recipients
	Lite       Lite
	Upstream   *url.URL // where Lite listens
	Listen     string   // where the entry reaches this node
	EntryKey   []byte   // shared with the entry; nil accepts unsigned requests (lab only)
	WorkDir    string   // owned by the agent; holds decrypted data while active
	Poll       time.Duration
	// Yield makes this node let others go first: it claims a free cluster only
	// after every other standby has had a chance to look. For hosts on which
	// Lite starts slowly. It never keeps the node from taking over.
	Yield bool
	// Lite gets as long to start as the recovery ticket lasts, since the claim
	// is gone after that. This can only shorten it.
	StartTimeout time.Duration
	// How often the active node asks Lite itself for an answer, and how long
	// one answer may take. Three misses in a row hand the cluster over. Zero
	// means 10 s and 15 s: a small host under load answers slowly, and a wrong
	// alarm costs a whole takeover.
	ProbeEvery, ProbeTimeout time.Duration
	Log                      *slog.Logger
}

const probeMisses = 3

type Agent struct {
	Config
	door *door
	// The newest published bundle, still encrypted, and known to open here.
	head   coordinator.Version
	sealed []byte
	// When the recovery ticket of the current claim runs out, if known.
	ticketUntil time.Time
	// A claim was sent and its outcome never arrived. The coordinator may hold
	// a recovery ticket for this very node.
	claimUnknown bool
	// When a yielding node first saw the cluster free, and in which epoch.
	freeSince time.Time
	freeEpoch int
	// Receives once if the listener fails.
	stopped <-chan error
}

func New(c Config) *Agent { return &Agent{Config: c, door: newDoor()} }

// Run returns when ctx ends, after handing the cluster over if it was active.
func (a *Agent) Run(ctx context.Context) error {
	if err := os.MkdirAll(a.WorkDir, 0o700); err != nil {
		return err
	}
	var handler http.Handler = a.door
	if a.EntryKey != nil {
		handler = entry.Guard{Key: a.EntryKey, Epoch: a.door.Epoch, Next: a.door}
	}
	listener, err := net.Listen("tcp", a.Listen)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	stopped := make(chan error, 1)
	serveDone := make(chan struct{})
	var serveErr error
	go func() {
		serveErr = server.Serve(listener)
		stopped <- serveErr
		close(serveDone)
		cancelRun()
	}()
	defer func() {
		// An answer may still sit in a buffer after its handler has returned.
		// Let it reach the client before the connections are closed.
		flush, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server.Shutdown(flush)
		server.Close()
	}()
	a.stopped = stopped
	for runCtx.Err() == nil {
		// Never reuse what an earlier run left behind, whoever started it.
		if err := a.clear(); err != nil {
			return err
		}
		id, err := a.standby(runCtx)
		if err != nil {
			break
		}
		served, err := a.lead(runCtx, id)
		a.Log.Warn("stepped down", "epoch", id.Epoch, "reason", err)
		if !served && runCtx.Err() == nil {
			// Something is wrong on this node, so let another one try first.
			// Do not keep a half-started Lite and its decrypted data meanwhile.
			if err := a.clear(); err != nil {
				return err
			}
			a.sleep(runCtx, 2*a.Poll)
		}
	}
	clearErr := a.clear()
	if ctx.Err() == nil {
		select {
		case <-serveDone:
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				return errors.Join(fmt.Errorf("gateway listener stopped: %w", serveErr), clearErr)
			}
		default:
		}
	}
	return clearErr
}

func (a *Agent) clear() error {
	if err := a.Lite.Stop(); err != nil {
		return fmt.Errorf("stop Lite: %w", err)
	}
	old, err := filepath.Glob(filepath.Join(a.WorkDir, "epoch-*"))
	if err != nil {
		return err
	}
	for _, dir := range old {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	return nil
}

func (a *Agent) sleep(ctx context.Context, d time.Duration) {
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

// standby waits until this node has claimed the cluster.
func (a *Agent) standby(ctx context.Context) (coordinator.Identity, error) {
	boot := rand.Text()
	a.claimUnknown = false // an older claim used another boot and cannot be taken up
	a.Log.Info("standby")
	for ctx.Err() == nil {
		id, wait := a.look(ctx, boot)
		if id.Epoch > 0 {
			return id, nil
		}
		// Jitter keeps standbys from always asking at the same moment.
		a.sleep(ctx, wait+mathrand.N(a.Poll/20+time.Millisecond))
	}
	return coordinator.Identity{}, ctx.Err()
}

// look checks the cluster once and claims it if it is free. It returns how long
// to wait before looking again.
func (a *Agent) look(ctx context.Context, boot string) (coordinator.Identity, time.Duration) {
	status, err := a.Client.Standby(a.head)
	if err != nil {
		a.Log.Warn("coordinator is unreachable", "error", err)
		return coordinator.Identity{}, a.Poll
	}
	if status.Phase == "UNINITIALIZED" {
		return coordinator.Identity{}, a.Poll
	}
	if status.Phase != "RECOVERING" || status.TicketLeftMS <= 0 {
		a.claimUnknown = false // whatever became of that claim, its ticket is gone
	}
	before := a.head
	// Fetch ahead of time, so a takeover does not start with a download, and
	// never claim with a head this node cannot decrypt.
	if err := a.qualify(ctx, status.Head); err != nil {
		a.Log.Error("not qualified to take over", "seq", status.Head.Seq, "error", err)
		a.head, a.sealed = coordinator.Version{}, nil
		return coordinator.Identity{}, a.Poll
	}
	if status.Head != before {
		// Let the coordinator know at once that this node has the new head.
		// The download may have taken a while, so go on with what it says now.
		if status, err = a.Client.Standby(a.head); err != nil {
			a.Log.Warn("coordinator is unreachable", "error", err)
			return coordinator.Identity{}, a.Poll
		}
	}
	if status.Phase == "BLOCKED" {
		a.Log.Error("cluster is blocked and needs a person")
		return coordinator.Identity{}, a.Poll
	}
	if left := time.Duration(max(status.LeaseLeftMS, status.TicketLeftMS)) * time.Millisecond; left > 0 {
		// The ticket may be this node's own, from a claim whose answer was lost.
		// Claiming again with the same boot returns that claim, or says that
		// someone else holds it. Without this the node would wait for its own
		// ticket to run out.
		mine := a.claimUnknown && status.Phase == "RECOVERING" && status.TicketLeftMS > 0
		if !mine {
			return coordinator.Identity{}, min(left, a.Poll)
		}
	}
	if status.Head != a.head {
		return coordinator.Identity{}, 0 // published during the download: fetch that first
	}
	if left := a.yieldFor(status); left > 0 {
		return coordinator.Identity{}, min(left, a.Poll)
	}
	if ctx.Err() != nil {
		return coordinator.Identity{}, 0 // asked to stop: do not take the cluster now
	}
	asked := time.Now()
	id, ticket, err := a.Client.ClaimTicket(boot, a.head)
	a.claimUnknown = err != nil && !edge.Decided(err)
	if err == nil {
		a.ticketUntil = time.Time{}
		if ticket > 0 {
			a.ticketUntil = asked.Add(ticket)
		}
		a.Log.Warn("claimed", "epoch", id.Epoch, "seq", a.head.Seq, "after", status.Owner)
		return id, 0
	}
	if errors.Is(err, edge.ErrTooSoon) {
		return coordinator.Identity{}, a.Poll
	}
	if a.claimUnknown {
		a.Log.Warn("claim got no answer", "error", err)
		return coordinator.Identity{}, a.Poll / 4
	}
	a.Log.Info("claim refused", "error", err)
	return coordinator.Identity{}, 100 * time.Millisecond
}

// yieldFor returns how much longer this node leaves a free cluster to others.
func (a *Agent) yieldFor(status edge.Status) time.Duration {
	// RECOVERING means that the last candidate failed. That one may well be the
	// node to yield to, and it tries again after two polls. Waiting here would
	// let it fail over and over until the cluster is blocked.
	if !a.Yield || status.Phase == "RECOVERING" {
		return 0
	}
	// Every claim starts a new epoch, so this is the same free spell only as
	// long as the epoch stays the same.
	if a.freeSince.IsZero() || a.freeEpoch != status.Epoch {
		a.freeSince, a.freeEpoch = time.Now(), status.Epoch
		a.Log.Info("cluster is free, letting others go first", "epoch", status.Epoch)
	}
	// Others look once per poll. The other half is for jitter and slow calls.
	return time.Until(a.freeSince.Add(a.Poll * 3 / 2))
}

func recipientID(r *checkpoint.Recipients) string {
	if r == nil {
		return ""
	}
	return r.ID()
}

func (a *Agent) qualify(ctx context.Context, head coordinator.Version) error {
	if a.Recipients == nil || a.Recipients.ID() != head.Keys {
		return fmt.Errorf("recipient set %q does not match published head %q", recipientID(a.Recipients), head.Keys)
	}
	if head == a.head {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	data, err := a.Client.Fetch(ctx, head)
	if err != nil {
		return err
	}
	if _, err := checkpoint.Open(data, head, a.Identities...); err != nil {
		return err
	}
	a.head, a.sealed = head, data
	return nil
}

// lead restores the frozen head, serves it, and reports whether it ever served.
func (a *Agent) lead(ctx context.Context, id coordinator.Identity) (served bool, err error) {
	started := time.Now()
	var session *edge.Session
	defer func() {
		// Hand over at once instead of letting the next node wait.
		var resignErr error
		if session != nil {
			resignErr = session.Resign()
		} else {
			resignErr = a.Client.Resign(id)
		}
		if resignErr != nil && !errors.Is(resignErr, coordinator.ErrRevoked) {
			a.Log.Warn("could not resign", "error", resignErr)
		}
	}()
	stopping := errors.New("asked to stop")
	if ctx.Err() != nil { // the claim went through while a stop came in
		return false, stopping
	}

	bundle, err := checkpoint.Open(a.sealed, a.head, a.Identities...)
	if err != nil {
		return false, err
	}
	dir := filepath.Join(a.WorkDir, fmt.Sprintf("epoch-%d", id.Epoch))
	if err := bundle.WriteDir(dir); err != nil {
		return false, err
	}
	restored := time.Now()
	window := 2 * time.Minute // for a coordinator that does not say
	if !a.ticketUntil.IsZero() {
		window = time.Until(a.ticketUntil)
	}
	if a.StartTimeout > 0 && a.StartTimeout < window {
		window = a.StartTimeout
	}
	startCtx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	if err := a.Lite.Start(startCtx, dir); err != nil {
		return false, fmt.Errorf("start Lite: %w", err)
	}
	launched := time.Now()
	// Lite must be running exactly the published content. An unplanned schema
	// migration, for example, would show up here.
	source := checkpoint.Source{Dir: dir}
	live, err := source.Capture(startCtx)
	if err != nil {
		return false, err
	}
	if live.State != a.head.State {
		return false, errors.New("Lite changed the vault while starting")
	}
	if ctx.Err() != nil {
		return false, stopping
	}
	if session, err = a.Client.Open(id, a.head); err != nil {
		return false, err
	}
	if ctx.Err() != nil { // do not start serving only to stop again
		return false, stopping
	}
	g := gateway.New(gateway.Config{
		Upstream: a.Upstream, Identity: id, Coordinator: session, Source: source,
		Store: session, Sealer: a.Recipients, Log: a.Log,
	})
	a.door.open(id.Epoch, g)
	a.Log.Warn("active", "epoch", id.Epoch, "seq", a.head.Seq,
		"restore_ms", restored.Sub(started).Milliseconds(), "lite_ms", launched.Sub(restored).Milliseconds(),
		"total_ms", time.Since(started).Milliseconds())

	reason := a.watch(ctx, session, g)
	// Let running requests finish: their answers may be the only evidence a
	// client gets. Nothing new can be published once the lease is gone.
	grace := 2 * time.Second
	if ctx.Err() != nil {
		grace = 40 * time.Second
	}
	a.door.shut(grace)
	return true, reason
}

func (a *Agent) watch(ctx context.Context, session *edge.Session, g *gateway.Gateway) error {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	probing, stop := context.WithCancel(ctx)
	defer stop()
	hung := make(chan struct{}, 1)
	probed := make(chan struct{})
	go func() { defer close(probed); a.probe(probing, hung) }()
	// The next epoch must not start with the probe of this one still running.
	defer func() { stop(); <-probed }()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return errors.New("asked to stop")
		case <-hung:
			return errors.New("Lite stopped answering")
		case err := <-a.stopped:
			return fmt.Errorf("gateway stopped: %w", err)
		case <-tick.C:
		}
		switch {
		case session.Lost():
			return errors.New("lost the lease")
		case g.Quarantined():
			return errors.New("the local vault may hold unpublished changes")
		case n%10 == 0 && !a.Lite.Running(ctx) && ctx.Err() == nil:
			return errors.New("Lite is not running")
		}
	}
}

// probe tells hung once Lite has missed several answers in a row. The engine
// only knows whether the process exists, and reads that time out do not mark
// the vault dirty, so nothing else notices a Lite that hangs.
func (a *Agent) probe(ctx context.Context, hung chan<- struct{}) {
	every, limit := a.ProbeEvery, a.ProbeTimeout
	if every <= 0 {
		every = 10 * time.Second
	}
	if limit <= 0 {
		limit = 15 * time.Second
	}
	for missed := 0; ; {
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
		one, cancel := context.WithTimeout(ctx, limit)
		ok := a.Lite.Answers(one)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if ok {
			missed = 0
			continue
		}
		missed++
		a.Log.Warn("Lite did not answer", "missed", missed, "of", probeMisses)
		if missed == probeMisses {
			hung <- struct{}{}
			return
		}
	}
}
