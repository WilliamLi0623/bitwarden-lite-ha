package main

import (
	"log"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"time"
)

var (
	guids  = regexp.MustCompile(`[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}`)
	opaque = regexp.MustCompile(`[^/]{40,}|[^/]*[@%][^/]*`)
)

// redact keeps the shape of a path without identifiers, addresses or tokens.
func redact(path string) string {
	return opaque.ReplaceAllString(guids.ReplaceAllString(path, "{id}"), "{redacted}")
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// Unwrap lets ReverseProxy hijack the connection for WebSockets.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// serveTLS stands in for the HTTPS edge and records the shape of each request.
func serveTLS(listen string, target *url.URL, cert, key string) {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Host = r.In.Host
	}}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		recorder := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			logger.Info("request", "method", r.Method, "path", redact(r.URL.EscapedPath()),
				"status", recorder.status, "ms", time.Since(started).Milliseconds())
		}()
		proxy.ServeHTTP(recorder, r)
	})
	server := &http.Server{Addr: listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(server.ListenAndServeTLS(cert, key))
}
