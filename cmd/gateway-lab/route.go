package main

import (
	"context"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/edge"
)

// requestLimit is longer than the gateway may queue and run one request.
const requestLimit = 45 * time.Second

// router stands in for the public entry Worker: it sends each request to the
// node that holds the lease and never retries one that may have run.
type router struct {
	status  func() (edge.Status, error)
	origins map[string]*url.URL

	mu      sync.Mutex
	owner   lead
	expires time.Time
}

// lead is one node's turn as the owner.
type lead struct {
	node  string
	epoch int
}

func (r *router) active() lead {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Now().After(r.expires) {
		r.owner = lead{}
		asked := time.Now()
		if status, err := r.status(); err == nil && status.Phase == "ACTIVE" && status.LeaseLeftMS > 0 {
			r.owner = lead{status.Owner, status.Epoch}
		}
		r.expires = asked.Add(500 * time.Millisecond)
	}
	return r.owner
}

func (r *router) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	owner := r.active()
	origin := r.origins[owner.node]
	if origin == nil {
		w.Header().Set("Retry-After", "2")
		http.Error(w, `{"object":"error","message":"The vault is temporarily unavailable."}`, http.StatusServiceUnavailable)
		return
	}
	// A frozen node keeps connections open and never answers. Let go of the
	// request as soon as that node is no longer the owner, or clients hang.
	ctx, cancel := context.WithTimeout(q.Context(), requestLimit)
	defer cancel()
	go func() {
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if r.active() != owner {
					cancel()
				}
			}
		}
	}()
	proxy := &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(origin)
			p.Out.Host = p.In.Host
			// Go resends requests that carry one of these after a failure.
			p.Out.Header.Del("Idempotency-Key")
			p.Out.Header.Del("X-Idempotency-Key")
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, `{"object":"error","message":"The outcome is unknown. Sync before trying again."}`, http.StatusGatewayTimeout)
		},
	}
	proxy.ServeHTTP(w, q.WithContext(ctx))
}

// parseOrigins reads "a=http://127.0.0.1:8281,b=http://127.0.0.1:8282".
func parseOrigins(list string) map[string]*url.URL {
	origins := map[string]*url.URL{}
	for part := range strings.SplitSeq(list, ",") {
		node, address, ok := strings.Cut(part, "=")
		target, err := url.Parse(address)
		if !ok || err != nil {
			log.Fatalf("bad origin %q", part)
		}
		requireLoopback(target.Host)
		origins[node] = target
	}
	return origins
}
