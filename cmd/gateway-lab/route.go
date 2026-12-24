package main

import (
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// router stands in for the public entry Worker: it sends each request to the
// node that holds the lease and never retries one that may have run.
type router struct {
	cloud   worker
	origins map[string]*url.URL

	mu      sync.Mutex
	owner   string
	expires time.Time
}

func (r *router) active() *url.URL {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Now().After(r.expires) {
		r.owner = ""
		asked := time.Now()
		if status, err := r.cloud.Status(); err == nil && status.Phase == "ACTIVE" && status.LeaseLeftMS > 0 {
			r.owner = status.Owner
		}
		r.expires = asked.Add(500 * time.Millisecond)
	}
	return r.origins[r.owner]
}

func (r *router) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	origin := r.active()
	if origin == nil {
		w.Header().Set("Retry-After", "2")
		http.Error(w, `{"object":"error","message":"The vault is temporarily unavailable."}`, http.StatusServiceUnavailable)
		return
	}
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
	proxy.ServeHTTP(w, q)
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
