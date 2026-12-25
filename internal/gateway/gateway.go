// Package gateway withholds every successful write until the snapshot that
// contains it is published.
package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
)

const (
	maxRequest  = 1 << 20
	maxResponse = 64 << 20
	readers     = 16
	maxFree     = 32
	maxQueue    = 64
)

type Coordinator interface {
	Check(coordinator.Identity) error
	Reserve(coordinator.Identity, string) (coordinator.Version, error)
	Release(coordinator.Identity, string) error
	Publish(coordinator.Identity, coordinator.Version) (coordinator.Version, error)
	Receipt(string) (coordinator.Version, bool)
}

type Source interface {
	Capture(context.Context) (checkpoint.Bundle, error)
}

type Store interface {
	Put(ctx context.Context, key string, data []byte) error
}

// Sealer encrypts a bundle for the version it will become.
type Sealer interface {
	ID() string
	Seal(checkpoint.Bundle, coordinator.Version) ([]byte, error)
}

type Config struct {
	Upstream    *url.URL
	Identity    coordinator.Identity
	Coordinator Coordinator
	Source      Source
	Store       Store
	Sealer      Sealer
	Log         *slog.Logger
	WaitTimeout time.Duration // how long a request may queue
	OpTimeout   time.Duration // how long one operation may run in total
	// Reached is called at each named step. Lab builds use it to inject faults.
	Reached func(step string)
	// AuditRead, when set, runs before and after each read, which then runs
	// alone. It exists to find reads that write.
	AuditRead func(stage, route string)
}

type Gateway struct {
	Config
	transport http.RoundTripper
	writer    chan struct{} // held by the single writer
	slots     chan struct{} // one per reader; a writer takes them all
	free      chan struct{} // bounds requests that never touch the vault
	queued    atomic.Int64
	dirty     atomic.Bool
}

func New(c Config) *Gateway {
	if c.WaitTimeout == 0 {
		c.WaitTimeout = 10 * time.Second
	}
	if c.OpTimeout == 0 {
		c.OpTimeout = 30 * time.Second
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.Reached == nil {
		c.Reached = func(string) {}
	}
	return &Gateway{
		Config: c,
		// No compression or proxy: bytes pass through as Lite produced them.
		transport: &http.Transport{DisableCompression: true, MaxIdleConnsPerHost: readers},
		writer:    make(chan struct{}, 1),
		slots:     make(chan struct{}, readers),
		free:      make(chan struct{}, maxFree),
	}
}

// Quarantined reports whether the local vault may hold unpublished changes. It
// never clears: the only way out is a restart from the published head.
func (g *Gateway) Quarantined() bool { return g.dirty.Load() }

type clientIP struct{}

// WithClientIP records an address that the entry vouched for.
func WithClientIP(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, clientIP{}, ip)
}

type response struct {
	status int
	header http.Header
	body   []byte
}

var (
	errUnavailable = errors.New("unavailable") // Lite never saw the request
	errUnknown     = errors.New("unknown")     // it may have taken effect
)

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	class, name := Classify(r)
	if class == Deny {
		// Never 401 or 403: official clients sign the user out on either.
		Fail(w, http.StatusNotFound, "This operation is not enabled.")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	if err != nil {
		Fail(w, http.StatusBadRequest, "The request could not be read.")
		return
	}

	var out *response
	switch class {
	case Free:
		out, err = g.passThrough(r, body)
	case Read:
		out, err = g.read(r, body, name)
	default:
		out, err = g.write(r, body, name)
	}
	switch {
	case errors.Is(err, errUnknown):
		Fail(w, http.StatusGatewayTimeout, "The outcome is unknown. Sync before trying again.")
	case err != nil:
		w.Header().Set("Retry-After", "5")
		Fail(w, http.StatusServiceUnavailable, "The vault is temporarily unavailable.")
	default:
		for key, values := range out.header {
			w.Header()[key] = values
		}
		w.WriteHeader(out.status)
		w.Write(out.body)
	}
}

// Fail answers in the error format that Bitwarden clients display.
func Fail(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"object":"error","message":%q,"validationErrors":null}`, message)
}

func (g *Gateway) usable() error {
	if g.dirty.Load() || g.Coordinator.Check(g.Identity) != nil {
		return errUnavailable
	}
	return nil
}

// acquire takes n reader slots, giving up when ctx ends.
func (g *Gateway) acquire(ctx context.Context, n int) (func(), error) {
	taken := 0
	release := func() {
		for ; taken > 0; taken-- {
			<-g.slots
		}
	}
	for taken < n {
		select {
		case g.slots <- struct{}{}:
			taken++
		case <-ctx.Done():
			release()
			return nil, errUnavailable
		}
	}
	return release, nil
}

func (g *Gateway) enqueue(ctx context.Context) (context.Context, func(), error) {
	if g.queued.Add(1) > maxQueue {
		g.queued.Add(-1)
		return nil, nil, errUnavailable
	}
	wait, cancel := context.WithTimeout(ctx, g.WaitTimeout)
	return wait, func() { cancel(); g.queued.Add(-1) }, nil
}

// passThrough serves files and icons. It still stops when this node is revoked.
func (g *Gateway) passThrough(r *http.Request, body []byte) (*response, error) {
	ctx, cancel := context.WithTimeout(r.Context(), g.WaitTimeout)
	defer cancel()
	select {
	case g.free <- struct{}{}:
		defer func() { <-g.free }()
	case <-ctx.Done():
		return nil, errUnavailable
	}
	if err := g.usable(); err != nil {
		return nil, err
	}
	out, err := g.forward(ctx, r, body)
	if err != nil {
		return nil, errUnavailable
	}
	return out, nil
}

func (g *Gateway) read(r *http.Request, body []byte, name string) (*response, error) {
	wait, dequeue, err := g.enqueue(r.Context())
	if err != nil {
		return nil, err
	}
	share := 1
	if g.AuditRead != nil {
		share = readers
		// Two readers collecting every slot at once would block each other.
		select {
		case g.writer <- struct{}{}:
			defer func() { <-g.writer }()
		case <-wait.Done():
			dequeue()
			return nil, errUnavailable
		}
	}
	release, err := g.acquire(wait, share)
	dequeue()
	if err != nil {
		return nil, err
	}
	defer release()
	// Checked while holding a slot, so no unpublished write can be in view.
	if err := g.usable(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), g.OpTimeout)
	defer cancel()
	if g.AuditRead != nil {
		g.AuditRead("before", name)
		defer g.AuditRead("after", name)
	}
	out, err := g.forward(ctx, r, body)
	if err != nil {
		return nil, errUnavailable
	}
	// The epoch may have been revoked while Lite was answering.
	return out, g.usable()
}

func (g *Gateway) write(r *http.Request, body []byte, name string) (*response, error) {
	wait, dequeue, err := g.enqueue(r.Context())
	if err != nil {
		return nil, err
	}
	defer dequeue()
	select {
	case g.writer <- struct{}{}:
	case <-wait.Done():
		return nil, errUnavailable
	}
	defer func() { <-g.writer }()
	release, err := g.acquire(wait, readers)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := g.usable(); err != nil {
		return nil, err
	}

	op := rand.Text()
	parent, err := g.Coordinator.Reserve(g.Identity, op)
	if err != nil {
		return nil, errUnavailable
	}
	g.Reached("reserved")
	if g.Sealer == nil || g.Sealer.ID() != parent.Keys {
		if releaseErr := g.Coordinator.Release(g.Identity, op); releaseErr != nil {
			return nil, fmt.Errorf("release stale recipient reservation: %w", releaseErr)
		}
		return nil, errUnavailable
	}

	// From here a disconnecting client must not interrupt the operation.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), g.OpTimeout)
	defer cancel()
	out, seq, err := g.execute(ctx, r, body, op, name, parent)
	if err != nil {
		g.dirty.Store(true)
		g.Log.Error("quarantined", "op", op, "route", name, "error", err)
		return nil, errUnknown
	}
	g.Log.Info("write", "op", op, "route", name, "status", out.status, "seq", seq)
	return out, nil
}

// execute runs one reserved operation. Any error means the local vault can no
// longer be trusted to match the published head.
func (g *Gateway) execute(ctx context.Context, r *http.Request, body []byte, op, name string, parent coordinator.Version) (*response, int, error) {
	started := time.Now()
	out, err := g.forward(ctx, r, body)
	if err != nil {
		return nil, 0, fmt.Errorf("forward: %w", err)
	}
	forwarded := time.Now()
	g.Reached("executed")

	bundle, err := g.Source.Capture(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("capture: %w", err)
	}
	captured := time.Now()
	g.Reached("captured")

	if bundle.State == parent.State && parent.Keys == g.Sealer.ID() {
		if err := g.Coordinator.Release(g.Identity, op); err != nil {
			return nil, 0, fmt.Errorf("release: %w", err)
		}
		return out, parent.Seq, nil
	}
	if out.status >= 500 {
		return nil, 0, fmt.Errorf("status %d after changing the vault", out.status)
	}

	version := coordinator.Version{
		Op: op, Parent: parent.ID(), State: bundle.State, Keys: g.Sealer.ID(),
		Key: fmt.Sprintf("epoch-%d/%s", g.Identity.Epoch, op),
	}
	sealed, err := g.Sealer.Seal(bundle, version)
	if err != nil {
		return nil, 0, fmt.Errorf("seal: %w", err)
	}
	version.Bundle = checkpoint.Sum(sealed)
	encrypted := time.Now()
	if err := g.Store.Put(ctx, version.Key, sealed); err != nil {
		return nil, 0, fmt.Errorf("store: %w", err)
	}
	stored := time.Now()
	g.Reached("stored")

	receipt, err := g.Coordinator.Publish(g.Identity, version)
	if err != nil {
		// The commit may have landed even though the call failed.
		found, ok := g.Coordinator.Receipt(op)
		if !ok {
			return nil, 0, fmt.Errorf("publish: %w", err)
		}
		receipt = found
	}
	if receipt.Op != op || receipt.Bundle != version.Bundle {
		return nil, 0, errors.New("receipt does not match this operation")
	}
	g.Reached("published")
	g.Log.Info("published", "op", op, "route", name, "bytes", len(sealed),
		"forward_ms", forwarded.Sub(started).Milliseconds(), "capture_ms", captured.Sub(forwarded).Milliseconds(),
		"seal_ms", encrypted.Sub(captured).Milliseconds(), "store_ms", stored.Sub(encrypted).Milliseconds(), "publish_ms", time.Since(stored).Milliseconds())
	return out, receipt.Seq, nil
}

// dropped headers are hop-by-hop, spoofable, or make Go's transport willing to
// resend a request that Lite may already have executed.
var dropped = []string{
	"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Expect",
	"Idempotency-Key", "X-Idempotency-Key", "Forwarded", "X-Real-Ip",
}

func clean(source http.Header) http.Header {
	header := source.Clone()
	for _, value := range source.Values("Connection") {
		for name := range strings.SplitSeq(value, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range dropped {
		header.Del(name)
	}
	for name := range header {
		if strings.HasPrefix(name, "X-Forwarded-") || strings.HasPrefix(name, "X-Bwha-") {
			delete(header, name)
		}
	}
	return header
}

// forward sends the request once and returns only a complete response.
func (g *Gateway) forward(ctx context.Context, r *http.Request, body []byte) (*response, error) {
	target := *g.Upstream
	target.Path, target.RawPath, target.RawQuery = r.URL.Path, r.URL.RawPath, r.URL.RawQuery
	request, err := http.NewRequestWithContext(ctx, r.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header, request.Host = clean(r.Header), r.Host
	if ip, ok := r.Context().Value(clientIP{}).(netip.Addr); ok {
		request.Header.Set("X-Forwarded-For", ip.String())
	}
	reply, err := g.transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer reply.Body.Close()
	data, err := io.ReadAll(io.LimitReader(reply.Body, maxResponse+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponse {
		return nil, errors.New("response is too large")
	}
	return &response{status: reply.StatusCode, header: clean(reply.Header), body: data}, nil
}
