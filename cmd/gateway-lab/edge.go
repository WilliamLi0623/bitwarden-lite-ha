package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/edge"
)

// remote is where published versions come from: local files or the coordinator.
type remote interface {
	Head() coordinator.Version
	Fetch(context.Context, coordinator.Version) ([]byte, error)
}

type files struct {
	*coordinator.Coordinator
	store checkpoint.DirStore
}

func (f files) Fetch(_ context.Context, v coordinator.Version) ([]byte, error) {
	return f.store.Get(v.Key)
}

type worker struct{ *edge.Client }

func (w worker) Head() coordinator.Version {
	status, err := w.Status()
	check(err)
	if status.Phase == "UNINITIALIZED" {
		log.Fatal(coordinator.ErrUninitialized)
	}
	return status.Head
}

func dialEdge(url, tokenPath string) worker {
	requirePrivate(tokenPath)
	token, err := os.ReadFile(tokenPath)
	check(err)
	client, err := edge.New(url, strings.TrimSpace(string(token)))
	check(err)
	return worker{client}
}

// claimed is what recover leaves for serve, so both act as one candidate.
type claimed struct {
	Identity coordinator.Identity `json:"identity"`
	Head     coordinator.Version  `json:"head"`
}

// claim waits for the current owner's lease to run out. prove must confirm that
// this node really has the given version before the cluster changes hands.
func (w worker) claim(prove func(coordinator.Version)) claimed {
	boot := rand.Text()
	var proven coordinator.Version
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(time.Second) {
		if head := w.Head(); head != proven {
			prove(head)
			proven = head
		}
		id, err := w.Claim(boot, proven)
		if err == nil {
			return claimed{id, proven}
		}
		if !errors.Is(err, edge.ErrHeld) && !errors.Is(err, edge.ErrStaleHead) || time.Now().After(deadline) {
			log.Fatal(err)
		}
	}
}

func saveClaim(path string, c claimed) {
	data, err := json.Marshal(c)
	check(err)
	check(coordinator.WriteDurable(path, data, os.O_EXCL))
}

// takeClaim uses a claim once: a restarted process must claim again.
func takeClaim(path string) (claimed, bool) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return claimed{}, false
	}
	check(err)
	check(os.Remove(path))
	var c claimed
	check(json.Unmarshal(data, &c))
	return c, true
}

// reencrypt publishes the bundle again for new recipients.
func reencrypt(ctx context.Context, id coordinator.Identity, c interface {
	Reserve(coordinator.Identity, string) (coordinator.Version, error)
	Publish(coordinator.Identity, coordinator.Version) (coordinator.Version, error)
}, store interface {
	Put(context.Context, string, []byte) error
}, bundle checkpoint.Bundle, recipients *checkpoint.Recipients) {
	op := rand.Text()
	head, err := c.Reserve(id, op)
	check(err)
	next := coordinator.Version{Op: op, Parent: head.ID(), State: bundle.State, Keys: recipients.ID(),
		Key: fmt.Sprintf("epoch-%d/%s", id.Epoch, op)}
	sealed, err := recipients.Seal(bundle, next)
	check(err)
	next.Bundle = checkpoint.Sum(sealed)
	check(store.Put(ctx, next.Key, sealed))
	next, err = c.Publish(id, next)
	check(err)
	fmt.Printf("re-encrypted seq %d as seq %d\n", head.Seq, next.Seq)
}
