// Package entry checks that a request came through the public entry Worker and
// was meant for this node's current epoch.
package entry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/gateway"
)

const (
	authHeader = "X-Bwha-Auth"
	markHeader = "X-Bwha-Epoch"
	healthPath = "/.bwha/health"
	// The Worker signs for one minute. Allow this much clock difference too.
	maxAhead  = 3 * time.Minute
	maxBehind = 2 * time.Minute
)

// ParseKey reads the key this node shares with the entry.
func ParseKey(text string) ([]byte, error) {
	key, err := hex.DecodeString(strings.TrimSpace(text))
	if err != nil || len(key) != 32 {
		return nil, errors.New("the entry key must be 64 hex digits")
	}
	return key, nil
}

// Guard lets signed requests through to Next.
type Guard struct {
	Key   []byte
	Epoch func() int // 0 while this node is not active
	Next  http.Handler
}

func (g Guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	epoch, ip, ok := g.verify(r)
	if !ok {
		// Cloudflare caches answers for paths like /x.js, a 404 too. This one must
		// not take the place of the real file.
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
		return
	}
	// Tells the entry that it is really talking to this gateway.
	w.Header().Set(markHeader, strconv.Itoa(g.Epoch()))
	// As it was sent: the entry refuses this path, but signs other spellings of it.
	if r.RequestURI == healthPath {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if epoch != g.Epoch() || epoch == 0 {
		w.Header().Set("Retry-After", "2")
		gateway.Fail(w, http.StatusServiceUnavailable, "The vault is temporarily unavailable.")
		return
	}
	if ip.IsValid() {
		r = r.WithContext(gateway.WithClientIP(r.Context(), ip))
	}
	g.Next.ServeHTTP(w, r)
}

func (g Guard) verify(r *http.Request) (epoch int, ip netip.Addr, ok bool) {
	parts := strings.Split(r.Header.Get(authHeader), ";")
	if len(parts) != 5 || parts[0] != "v1" || len(r.Header.Values(authHeader)) != 1 {
		return 0, ip, false
	}
	mac := hmac.New(sha256.New, g.Key)
	// RequestURI is the target exactly as it was sent.
	mac.Write([]byte(strings.Join([]string{"v1", parts[1], parts[2], parts[3], r.Method, r.RequestURI}, "\n")))
	given, err := hex.DecodeString(parts[4])
	if err != nil || !hmac.Equal(given, mac.Sum(nil)) {
		return 0, ip, false
	}
	expires, err := strconv.ParseInt(parts[2], 10, 64)
	if left := time.Until(time.Unix(expires, 0)); err != nil || left > maxAhead || left < -maxBehind {
		return 0, ip, false
	}
	if parts[3] != "" {
		if ip, err = netip.ParseAddr(parts[3]); err != nil {
			return 0, ip, false
		}
	}
	epoch, err = strconv.Atoi(parts[1])
	return epoch, ip, err == nil
}
