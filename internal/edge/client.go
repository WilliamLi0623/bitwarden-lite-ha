// Package edge talks to the coordinator Worker and keeps this node's lease.
package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
)

var (
	ErrHeld      = errors.New("another node holds the cluster")
	ErrBlocked   = errors.New("cluster is blocked until a person unblocks it")
	ErrTooSoon   = errors.New("this node was recently evicted")
	ErrStaleHead = errors.New("head changed since it was checked")
	ErrMissing   = errors.New("object is missing or has different content")
	ErrNotFound  = errors.New("not found")
)

var failures = map[string]error{
	"revoked": coordinator.ErrRevoked, "busy": coordinator.ErrBusy, "mismatch": coordinator.ErrMismatch,
	"initialized": coordinator.ErrInitialized, "uninitialized": coordinator.ErrUninitialized,
	"held": ErrHeld, "blocked": ErrBlocked, "stale_head": ErrStaleHead, "too_soon": ErrTooSoon, "object_missing": ErrMissing,
	"not_found": ErrNotFound,
}

// refusal is a definite answer from the coordinator, unlike a network error.
type refusal struct {
	err    error
	detail string
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

// Decided reports whether err is the coordinator's own answer. Any other error
// leaves open whether the call took effect.
func Decided(err error) bool {
	var r *refusal
	return errors.As(err, &r)
}

const (
	callTimeout  = 10 * time.Second
	maxBundle    = 90 << 20
	maxReply     = 1 << 20
	attemptDelay = 200 * time.Millisecond
)

type Client struct {
	base  string
	token string
	http  *http.Client
}

// New accepts plain HTTP only for a local simulator.
func New(base, token string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, errors.New("the coordinator must use HTTPS")
	}
	refuse := func(*http.Request, []*http.Request) error { return errors.New("unexpected redirect") }
	return &Client{strings.TrimSuffix(base, "/"), token, &http.Client{CheckRedirect: refuse}}, nil
}

// once sends one request. A *refusal means the coordinator decided; any other
// error means the outcome is unknown.
func (c *Client) once(ctx context.Context, method, path string, body []byte, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	reply, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer reply.Body.Close()
	data, err := io.ReadAll(io.LimitReader(reply.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("coordinator reply is too large")
	}
	if reply.StatusCode == http.StatusOK {
		return data, nil
	}
	var answer struct{ Error, Detail string }
	json.Unmarshal(data, &answer)
	if err, known := failures[answer.Error]; known {
		return nil, &refusal{err, answer.Detail}
	}
	return nil, fmt.Errorf("coordinator answered %d %s %s", reply.StatusCode, answer.Error, answer.Detail)
}

// send retries unknown outcomes. Every call it is used for is safe to repeat.
func (c *Client) send(ctx context.Context, method, path string, body []byte, limit int64) ([]byte, error) {
	for attempt := time.Duration(1); ; attempt++ {
		data, err := c.once(ctx, method, path, body, limit)
		var decided *refusal
		if err == nil || errors.As(err, &decided) || attempt == 4 {
			return data, err
		}
		select {
		case <-time.After(attempt * attemptDelay):
		case <-ctx.Done():
			return nil, err
		}
	}
}

func (c *Client) post(path string, in, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	data, err := c.send(ctx, http.MethodPost, path, body, maxReply)
	if err != nil || out == nil {
		return err
	}
	return json.Unmarshal(data, out)
}

// postOnce does not retry, for calls whose repetition would mean something new.
func (c *Client) postOnce(ctx context.Context, path string, in any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	_, err = c.once(ctx, http.MethodPost, path, body, maxReply)
	return err
}

type Status struct {
	Phase        string              `json:"phase"`
	Epoch        int                 `json:"epoch"`
	Owner        string              `json:"owner"`
	Head         coordinator.Version `json:"head"`
	LeaseLeftMS  int64               `json:"lease_left_ms"`
	TicketLeftMS int64               `json:"ticket_left_ms"`
	FailedClaims int                 `json:"failed_claims"`
}

func (c *Client) Status() (Status, error) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	var s Status
	data, err := c.send(ctx, http.MethodGet, "/v1/status", nil, maxReply)
	if err == nil {
		err = json.Unmarshal(data, &s)
	}
	return s, err
}

// Standby reports that this node can decrypt proven, and returns the status. A
// zero version reports that it cannot take over.
func (c *Client) Standby(proven coordinator.Version) (Status, error) {
	head := ""
	if proven.Op != "" {
		head = proven.ID()
	}
	var s Status
	err := c.post("/v1/standby", map[string]string{"head": head}, &s)
	return s, err
}

// Fetch downloads a published bundle. The caller checks it with checkpoint.Open.
func (c *Client) Fetch(ctx context.Context, v coordinator.Version) ([]byte, error) {
	return c.send(ctx, http.MethodGet, "/v1/object?op="+url.QueryEscape(v.Op), nil, maxBundle)
}

func (c *Client) put(ctx context.Context, key string, data []byte, query url.Values) error {
	if len(data) > maxBundle {
		return errors.New("bundle is too large")
	}
	query.Set("key", key)
	query.Set("sha256", checkpoint.Sum(data))
	_, err := c.send(ctx, http.MethodPut, "/v1/object?"+query.Encode(), data, maxReply)
	return err
}

// Init uploads and records the first version. It needs the admin token.
func (c *Client) Init(ctx context.Context, first coordinator.Version, data []byte) error {
	if err := c.put(ctx, first.Key, data, url.Values{}); err != nil {
		return err
	}
	err := c.post("/v1/init", first, nil)
	if errors.Is(err, coordinator.ErrInitialized) {
		// Perhaps by this very call, if the answer to an earlier attempt was lost.
		made := first
		made.Seq, made.Epoch, made.Parent = 1, 0, ""
		if s, statusErr := c.Status(); statusErr == nil && s.Head == made {
			return nil
		}
	}
	return err
}

// Unblock needs the admin token.
func (c *Client) Unblock() error { return c.post("/v1/unblock", struct{}{}, nil) }

type owned struct {
	coordinator.Identity
	Head    string `json:"head,omitempty"`
	Op      string `json:"op,omitempty"`
	Renewal int64  `json:"renewal,omitempty"`
}

// Claim starts a new epoch. Call it only after decrypting proven, because it
// takes the cluster away from its previous owner.
func (c *Client) Claim(boot string, proven coordinator.Version) (coordinator.Identity, error) {
	id, _, err := c.ClaimTicket(boot, proven)
	return id, err
}

// ClaimTicket also tells how long the claim lasts unless the node gets ready.
func (c *Client) ClaimTicket(boot string, proven coordinator.Version) (coordinator.Identity, time.Duration, error) {
	var out struct {
		Epoch    int
		TicketMS int64 `json:"ticket_ms"`
	}
	err := c.post("/v1/claim", map[string]string{"boot": boot, "head": proven.ID()}, &out)
	return coordinator.Identity{Epoch: out.Epoch, Boot: boot}, time.Duration(out.TicketMS) * time.Millisecond, err
}

// Resign gives up a claim or lease at once, abandoning any unfinished write.
func (c *Client) Resign(id coordinator.Identity) error {
	return c.post("/v1/resign", owned{Identity: id}, nil)
}

func query(id coordinator.Identity) url.Values {
	return url.Values{"epoch": {strconv.Itoa(id.Epoch)}, "boot": {id.Boot}}
}
