package agent

import (
	"net/http"
	"sync"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/gateway"
)

// door is the node's only listener. It is there on standbys too, so the entry
// can tell whether they are reachable, but serves only while one is active.
type door struct {
	mu      sync.Mutex
	epoch   int
	next    http.Handler
	running int
	idle    *sync.Cond
}

func newDoor() *door {
	d := &door{}
	d.idle = sync.NewCond(&d.mu)
	return d
}

func (d *door) Epoch() int { d.mu.Lock(); defer d.mu.Unlock(); return d.epoch }

func (d *door) open(epoch int, next http.Handler) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.epoch, d.next = epoch, next
}

// shut refuses new requests and gives running ones some time to finish.
func (d *door) shut(grace time.Duration) {
	// The deadline comes first: a timer that fired before it would wake the
	// loop below once, too early, and nothing would wake it again.
	end := time.Now().Add(grace)
	timer := time.AfterFunc(grace, func() { d.mu.Lock(); defer d.mu.Unlock(); d.idle.Broadcast() })
	defer timer.Stop()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.epoch, d.next = 0, nil
	for d.running > 0 && time.Now().Before(end) {
		d.idle.Wait()
	}
}

func (d *door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	next := d.next
	if next != nil {
		d.running++
	}
	d.mu.Unlock()
	if next == nil {
		w.Header().Set("Retry-After", "2")
		gateway.Fail(w, http.StatusServiceUnavailable, "The vault is temporarily unavailable.")
		return
	}
	defer func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.running--; d.running == 0 {
			d.idle.Broadcast()
		}
	}()
	next.ServeHTTP(w, r)
}
