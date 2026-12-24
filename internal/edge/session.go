package edge

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
)

// Session is one node's ownership of one epoch. It satisfies the gateway's
// Coordinator and Store.
type Session struct {
	client *Client
	id     coordinator.Identity
	lease  time.Duration

	mu      sync.Mutex
	asked   time.Time // when the newest successful renewal was sent
	renewal int64
	revoked bool

	stop context.CancelFunc
	done chan struct{}
}

// Open makes a claimed epoch active and keeps renewing its lease until Close.
func (c *Client) Open(id coordinator.Identity, running coordinator.Version) (*Session, error) {
	asked := time.Now()
	var out struct {
		LeaseMS int64 `json:"lease_ms"`
	}
	if err := c.post("/v1/ready", owned{Identity: id, Head: running.ID()}, &out); err != nil {
		return nil, err
	}
	if out.LeaseMS <= 0 {
		return nil, errors.New("coordinator gave no lease")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{client: c, id: id, lease: time.Duration(out.LeaseMS) * time.Millisecond,
		asked: asked, stop: cancel, done: make(chan struct{})}
	go s.keep(ctx)
	return s, nil
}

func (s *Session) Identity() coordinator.Identity { return s.id }

// Close stops renewing. The lease then runs out unless Resign ends it sooner.
func (s *Session) Close() { s.stop(); <-s.done }

// Resign hands the cluster over without waiting for the lease to run out.
func (s *Session) Resign() error {
	s.Close()
	s.mu.Lock()
	s.revoked = true
	s.mu.Unlock()
	return s.client.Resign(s.id)
}

// Lost reports whether another node may own the cluster by now. Until then a
// failed Check can still recover.
func (s *Session) Lost() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	return s.revoked || now.Sub(s.asked) >= s.lease || now.Round(0).Sub(s.asked.Round(0)) >= s.lease
}

func (s *Session) keep(ctx context.Context) {
	defer close(s.done)
	ticker := time.NewTicker(s.lease / 6)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if errors.Is(s.renew(ctx), coordinator.ErrRevoked) {
			s.mu.Lock()
			s.revoked = true
			s.mu.Unlock()
			return
		}
	}
}

func (s *Session) renew(ctx context.Context) error {
	s.mu.Lock()
	s.renewal++ // a fresh number each time, so a late duplicate cannot extend the lease
	body := owned{Identity: s.id, Renewal: s.renewal}
	s.mu.Unlock()
	asked := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.lease/6)
	defer cancel()
	if err := s.client.postOnce(ctx, "/v1/renew", body); err != nil {
		return err
	}
	s.mu.Lock()
	s.asked = asked
	s.mu.Unlock()
	return nil
}

// Check trusts the lease for a third of its length, counted from when the last
// successful renewal was sent. The coordinator counts the full length from when
// it arrived, so this node always stops well before another can start. Wall
// time is checked too, because the monotonic clock may stand still while a
// virtual machine is paused.
func (s *Session) Check(id coordinator.Identity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	limit := s.lease / 3
	wall := now.Round(0).Sub(s.asked.Round(0))
	if s.revoked || id != s.id || now.Sub(s.asked) >= limit || wall >= limit || wall < -limit {
		return coordinator.ErrRevoked
	}
	return nil
}

func (s *Session) Reserve(id coordinator.Identity, op string) (coordinator.Version, error) {
	var out struct{ Parent coordinator.Version }
	body := owned{Identity: id, Op: op}
	err := s.client.post("/v1/reserve", body, &out)
	var decided *refusal
	if errors.As(err, &decided) && decided.err == coordinator.ErrBusy && decided.detail != "" {
		// The gateway runs one write at a time and stops for good after an
		// unfinished one. So a leftover here is a reservation whose answer was
		// lost, for a request that never reached Lite.
		if err := s.Release(id, decided.detail); err != nil {
			return coordinator.Version{}, err
		}
		err = s.client.post("/v1/reserve", body, &out)
	}
	return out.Parent, err
}

func (s *Session) Release(id coordinator.Identity, op string) error {
	return s.client.post("/v1/release", owned{Identity: id, Op: op}, nil)
}

func (s *Session) Publish(id coordinator.Identity, v coordinator.Version) (coordinator.Version, error) {
	var out struct{ Version coordinator.Version }
	err := s.client.post("/v1/publish", struct {
		coordinator.Version
		Epoch int    `json:"epoch"`
		Boot  string `json:"boot"`
	}{v, id.Epoch, id.Boot}, &out)
	return out.Version, err
}

func (s *Session) Receipt(op string) (coordinator.Version, bool) {
	var out struct{ Version coordinator.Version }
	err := s.client.post("/v1/receipt", owned{Op: op}, &out)
	return out.Version, err == nil
}

func (s *Session) Put(ctx context.Context, key string, data []byte) error {
	return s.client.put(ctx, key, data, query(s.id))
}
