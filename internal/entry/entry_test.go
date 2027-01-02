package entry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testKey = []byte(strings.Repeat("k", 32))

func signature(key []byte, epoch int, expires time.Time, ip, method, target string) string {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "v1\n%d\n%d\n%s\n%s\n%s", epoch, expires.Unix(), ip, method, target)
	return fmt.Sprintf("v1;%d;%d;%s;%s", epoch, expires.Unix(), ip, hex.EncodeToString(mac.Sum(nil)))
}

func TestGuard(t *testing.T) {
	soon := time.Now().Add(time.Minute)
	good := signature(testKey, 3, soon, "203.0.113.9", "POST", "/api/ciphers?x=1")
	cases := map[string]struct {
		auth, method, target string
		epoch                int // the node's
		status               int
		marked               bool
	}{
		"signed":               {good, "POST", "/api/ciphers?x=1", 3, 200, true},
		"unsigned":             {"", "POST", "/api/ciphers?x=1", 3, 404, false},
		"other method":         {good, "DELETE", "/api/ciphers?x=1", 3, 404, false},
		"other query":          {good, "POST", "/api/ciphers?x=2", 3, 404, false},
		"other address":        {strings.Replace(good, "203.0.113.9", "203.0.113.8", 1), "POST", "/api/ciphers?x=1", 3, 404, false},
		"other epoch claimed":  {strings.Replace(good, "v1;3;", "v1;4;", 1), "POST", "/api/ciphers?x=1", 4, 404, false},
		"another node's key":   {signature([]byte(strings.Repeat("x", 32)), 3, soon, "", "GET", "/"), "GET", "/", 3, 404, false},
		"expired":              {signature(testKey, 3, time.Now().Add(-3*time.Minute), "", "GET", "/"), "GET", "/", 3, 404, false},
		"far in the future":    {signature(testKey, 3, time.Now().Add(time.Hour), "", "GET", "/"), "GET", "/", 3, 404, false},
		"for an earlier epoch": {signature(testKey, 2, soon, "", "GET", "/"), "GET", "/", 3, 503, true},
		"node is on standby":   {signature(testKey, 0, soon, "", "GET", "/"), "GET", "/", 0, 503, true},
		"health of a standby":  {signature(testKey, 0, soon, "", "GET", healthPath), "GET", healthPath, 0, 204, true},
		"unsigned health":      {"", "GET", healthPath, 3, 404, false},
		"health, encoded":      {signature(testKey, 3, soon, "", "GET", "/%2ebwha/health"), "GET", "/%2ebwha/health", 3, 200, true},
	}
	for name, c := range cases {
		reached := false
		guard := Guard{testKey, func() int { return c.epoch }, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })}
		r := httptest.NewRequest(c.method, c.target, nil)
		if c.auth != "" {
			r.Header.Set(authHeader, c.auth)
		}
		w := httptest.NewRecorder()
		guard.ServeHTTP(w, r)
		if w.Code != c.status || (w.Header().Get(markHeader) != "") != c.marked || reached != (c.status == 200) {
			t.Errorf("%s: status %d, mark %q, reached %v", name, w.Code, w.Header().Get(markHeader), reached)
		}
		if w.Code == 404 && w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: the refusal could be cached", name)
		}
	}
}
