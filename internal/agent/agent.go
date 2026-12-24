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
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/gateway"
)

// Lite runs the Bitwarden server on one config directory at a time.
type Lite interface {
	// Start returns once Lite answers requests that need its database.
	Start(ctx context.Context, dir string) error
	Running(ctx context.Context) bool
	// Stop must be safe to call at any time, also for a leftover instance.
	Stop() error
}

type Config struct {
	Client     *edge.Client
	Identities []age.Identity
	Recipients *checkpoint.Recipients
	Lite       Lite
	Upstream   *url.URL // where Lite listens
	Listen     string   // where the gateway listens while this node is active
	WorkDir    string   // owned by the agent; holds decrypted data while active
	Poll       time.Duration
	Log        *slog.Logger
}

type Agent struct {
	Config
	// The newest published bundle, still encrypted, and known to open here.
	head   coordinator.Version
	sealed []byte
}

func New(c Config) *Agent { return &Agent{Config: c} }

// Run returns when ctx ends, after handing the cluster over if it was active.
func (a *Agent) Run(ctx context.Context) error {
	if err := os.MkdirAll(a.WorkDir, 0o700); err != nil {
		return err
	}
	for ctx.Err() == nil {
		// Never reuse what an earlier run left behind, whoever started it.
		if err := a.clear(); err != nil {
			return err
		}
		id, err := a.standby(ctx)
		if err != nil {
			break
		}
		served, err := a.lead(ctx, id)
		a.Log.Warn("stepped down", "epoch", id.Epoch, "reason", err)
		if !served && ctx.Err() == nil {
			// Something is wrong on this node, so let another one try first.
			a.sleep(ctx, 2*a.Poll)
		}
	}
	return a.clear()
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
	status, err := a.Client.Status()
	if err != nil {
		a.Log.Warn("coordinator is unreachable", "error", err)
		return coordinator.Identity{}, a.Poll
	}
	if status.Phase == "UNINITIALIZED" {
		return coordinator.Identity{}, a.Poll
	}
	// Fetch ahead of time, so a takeover does not start with a download, and
	// never claim with a head this node cannot decrypt.
	if err := a.qualify(ctx, status.Head); err != nil {
		a.Log.Error("not qualified to take over", "seq", status.Head.Seq, "error", err)
		return coordinator.Identity{}, a.Poll
	}
	if status.Phase == "BLOCKED" {
		a.Log.Error("cluster is blocked and needs a person")
		return coordinator.Identity{}, a.Poll
	}
	if left := time.Duration(max(status.LeaseLeftMS, status.TicketLeftMS)) * time.Millisecond; left > 0 {
		return coordinator.Identity{}, min(left, a.Poll)
	}
	id, err := a.Client.Claim(boot, a.head)
	if err == nil {
		a.Log.Warn("claimed", "epoch", id.Epoch, "seq", a.head.Seq, "after", status.Owner)
		return id, 0
	}
	a.Log.Info("claim refused", "error", err)
	return coordinator.Identity{}, 100 * time.Millisecond
}

func (a *Agent) qualify(ctx context.Context, head coordinator.Version) error {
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

	bundle, err := checkpoint.Open(a.sealed, a.head, a.Identities...)
	if err != nil {
		return false, err
	}
	dir := filepath.Join(a.WorkDir, fmt.Sprintf("epoch-%d", id.Epoch))
	if err := bundle.WriteDir(dir); err != nil {
		return false, err
	}
	restored := time.Now()
	startCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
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
	listener, err := net.Listen("tcp", a.Listen)
	if err != nil {
		return false, err
	}
	defer listener.Close()
	if session, err = a.Client.Open(id, a.head); err != nil {
		return false, err
	}
	g := gateway.New(gateway.Config{
		Upstream: a.Upstream, Identity: id, Coordinator: session, Source: source,
		Store: session, Sealer: a.Recipients, Log: a.Log,
	})
	server := &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second}
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()
	a.Log.Warn("active", "epoch", id.Epoch, "seq", a.head.Seq,
		"restore_ms", restored.Sub(started).Milliseconds(), "lite_ms", launched.Sub(restored).Milliseconds(),
		"total_ms", time.Since(started).Milliseconds())

	reason := a.watch(ctx, session, g, failed)
	// Let running requests finish: their answers may be the only evidence a
	// client gets. Nothing new can be published once the lease is gone.
	grace := 2 * time.Second
	if ctx.Err() != nil {
		grace = 40 * time.Second
	}
	stopCtx, stop := context.WithTimeout(context.Background(), grace)
	defer stop()
	if server.Shutdown(stopCtx) != nil {
		server.Close()
	}
	return true, reason
}

func (a *Agent) watch(ctx context.Context, session *edge.Session, g *gateway.Gateway, failed <-chan error) error {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return errors.New("asked to stop")
		case err := <-failed:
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
