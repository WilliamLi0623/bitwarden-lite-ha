// Package coordinator is a single-host stand-in for the Durable Object that
// will own the authoritative history. It keeps the same rules: one owner per
// epoch, one pending operation, and a head that only moves by compare-and-swap.
//
// It is not a distributed lock and has no leases yet.
package coordinator

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

var (
	ErrRevoked       = errors.New("epoch or process is no longer the owner")
	ErrBusy          = errors.New("another operation is pending")
	ErrMismatch      = errors.New("operation does not match the reservation")
	ErrInitialized   = errors.New("cluster is already initialized")
	ErrUninitialized = errors.New("cluster is not initialized")
)

// Identity names one process start within one epoch.
type Identity struct {
	Epoch int    `json:"epoch"`
	Boot  string `json:"boot"`
}

// Version is one published entry in the authoritative history.
type Version struct {
	Seq    int    `json:"seq"`
	Epoch  int    `json:"epoch"`
	Op     string `json:"op"`
	Parent string `json:"parent"`
	Key    string `json:"key"`    // object holding the bundle
	Bundle string `json:"bundle"` // SHA-256 of the encrypted bundle
	State  string `json:"state"`  // logical digest of the content
	Keys   string `json:"keys"`   // which set of recipients can decrypt it
}

// ID identifies a version and everything before it, through Parent.
func (v Version) ID() string { return v.Op + ":" + v.Bundle }

type pending struct {
	Op     string `json:"op"`
	Parent string `json:"parent"`
}

type state struct {
	Owner   Identity           `json:"owner"`
	Head    Version            `json:"head"`
	Pending *pending           `json:"pending"`
	Commits map[string]Version `json:"commits"` // by op, doubles as the receipts
}

type Coordinator struct {
	mu   sync.Mutex
	path string
	s    state
}

// Open loads existing state. Missing state is an error, never a fresh start.
func Open(path string) (*Coordinator, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrUninitialized
	}
	if err != nil {
		return nil, err
	}
	c := &Coordinator{path: path}
	if err := json.Unmarshal(data, &c.s); err != nil {
		return nil, fmt.Errorf("coordinator state: %w", err)
	}
	if c.s.Head.Seq == 0 || c.s.Commits == nil {
		return nil, errors.New("coordinator state is incomplete")
	}
	return c, nil
}

// Init creates the first version. It refuses to touch existing state.
func Init(path string, first Version) (*Coordinator, error) {
	if _, err := os.Lstat(path); err == nil {
		return nil, ErrInitialized
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	first.Seq, first.Epoch, first.Parent = 1, 0, ""
	c := &Coordinator{path: path}
	if err := c.commit(state{Head: first, Commits: map[string]Version{first.Op: first}}); err != nil {
		return nil, err
	}
	return c, nil
}

// commit makes next durable before it becomes visible.
func (c *Coordinator) commit(next state) error {
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := WriteDurable(c.path+".tmp", data, os.O_TRUNC); err != nil {
		return err
	}
	if err := os.Rename(c.path+".tmp", c.path); err != nil {
		return err
	}
	if err := SyncDir(filepath.Dir(c.path)); err != nil {
		return err
	}
	c.s = next
	return nil
}

// Takeover starts a new epoch, dropping whatever the old owner had pending.
func (c *Coordinator) Takeover(boot string) (Identity, Version, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	next := c.s
	next.Owner = Identity{Epoch: c.s.Owner.Epoch + 1, Boot: boot}
	next.Pending = nil
	if err := c.commit(next); err != nil {
		return Identity{}, Version{}, err
	}
	return next.Owner, next.Head, nil
}

func (c *Coordinator) check(id Identity) error {
	if id.Boot == "" || id != c.s.Owner {
		return ErrRevoked
	}
	return nil
}

// Check reports whether id still owns the cluster.
func (c *Coordinator) Check(id Identity) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.check(id)
}

// Reserve claims the single pending slot and returns the version op builds on.
func (c *Coordinator) Reserve(id Identity, op string) (Version, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.check(id); err != nil {
		return Version{}, err
	}
	if c.s.Pending != nil {
		return Version{}, ErrBusy
	}
	if _, used := c.s.Commits[op]; used {
		return Version{}, ErrMismatch
	}
	next := c.s
	next.Pending = &pending{Op: op, Parent: c.s.Head.ID()}
	if err := c.commit(next); err != nil {
		return Version{}, err
	}
	return c.s.Head, nil
}

// Release drops a reservation that is known to have changed nothing.
func (c *Coordinator) Release(id Identity, op string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.check(id); err != nil {
		return err
	}
	if c.s.Pending == nil || c.s.Pending.Op != op {
		return ErrMismatch
	}
	next := c.s
	next.Pending = nil
	return c.commit(next)
}

// Publish advances the head and stores the receipt in one step. Repeating an
// identical publish returns the first receipt but grants no authority.
func (c *Coordinator) Publish(id Identity, v Version) (Version, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if done, ok := c.s.Commits[v.Op]; ok {
		v.Seq, v.Epoch = done.Seq, done.Epoch // assigned here, not by the caller
		if done != v {
			return Version{}, ErrMismatch
		}
		return done, nil
	}
	if err := c.check(id); err != nil {
		return Version{}, err
	}
	p := c.s.Pending
	if p == nil || p.Op != v.Op || p.Parent != v.Parent || v.Parent != c.s.Head.ID() {
		return Version{}, ErrMismatch
	}
	v.Seq, v.Epoch = c.s.Head.Seq+1, id.Epoch
	next := c.s
	next.Head, next.Pending = v, nil
	next.Commits = make(map[string]Version, len(c.s.Commits)+1)
	for op, old := range c.s.Commits {
		next.Commits[op] = old
	}
	next.Commits[v.Op] = v
	if err := c.commit(next); err != nil {
		return Version{}, err
	}
	return v, nil
}

// Receipt looks up the outcome of op after an unclear publish.
func (c *Coordinator) Receipt(op string) (Version, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.s.Commits[op]
	return v, ok
}

// Head returns the current published version.
func (c *Coordinator) Head() Version {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s.Head
}
