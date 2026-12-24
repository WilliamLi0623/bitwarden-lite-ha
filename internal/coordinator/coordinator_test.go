package coordinator

import (
	"errors"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func setup(t *testing.T) (*Coordinator, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	c, err := Init(path, Version{Op: "init", Key: "k0", Bundle: "b0", State: "s0"})
	if err != nil {
		t.Fatal(err)
	}
	return c, path
}

func takeover(t *testing.T, c *Coordinator, boot string) Identity {
	t.Helper()
	id, _, err := c.Takeover(boot)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func reserve(t *testing.T, c *Coordinator, id Identity, op string) Version {
	t.Helper()
	parent, err := c.Reserve(id, op)
	if err != nil {
		t.Fatal(err)
	}
	return Version{Op: op, Parent: parent.ID(), Key: op, Bundle: "b-" + op, State: "s-" + op}
}

func TestMissingStateIsNeverAFreshStart(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "none.json")); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("got %v", err)
	}
	_, path := setup(t)
	if _, err := Init(path, Version{Op: "again"}); !errors.Is(err, ErrInitialized) {
		t.Fatalf("got %v", err)
	}
}

func TestLatePublishAfterTakeoverIsRejected(t *testing.T) {
	c, _ := setup(t)
	old := takeover(t, c, "old")
	v := reserve(t, c, old, "late")
	head := c.Head()
	takeover(t, c, "new")
	if _, err := c.Publish(old, v); !errors.Is(err, ErrRevoked) {
		t.Fatalf("got %v", err)
	}
	if c.Head() != head {
		t.Fatal("head moved")
	}
}

func TestSameBootInAnOlderEpochHasNoAuthority(t *testing.T) {
	c, _ := setup(t)
	old := takeover(t, c, "a")
	takeover(t, c, "a")
	if err := c.Check(old); !errors.Is(err, ErrRevoked) {
		t.Fatalf("got %v", err)
	}
}

func TestReceiptSurvivesTakeoverAndRestart(t *testing.T) {
	c, path := setup(t)
	old := takeover(t, c, "old")
	v := reserve(t, c, old, "op")
	first, err := c.Publish(old, v)
	if err != nil {
		t.Fatal(err)
	}
	takeover(t, c, "new")
	if c, err = Open(path); err != nil {
		t.Fatal(err)
	}
	again, err := c.Publish(old, v)
	if err != nil || again != first {
		t.Fatalf("got %v, %v", again, err)
	}
	if _, err := c.Reserve(old, "next"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("an old receipt restored authority: %v", err)
	}
	v.Bundle = "other"
	if _, err := c.Publish(old, v); !errors.Is(err, ErrMismatch) {
		t.Fatalf("got %v", err)
	}
}

func TestPublishNeedsItsOwnReservation(t *testing.T) {
	c, _ := setup(t)
	id := takeover(t, c, "a")
	v := reserve(t, c, id, "one")
	if _, err := c.Reserve(id, "two"); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
	other := v
	other.Op = "two"
	if _, err := c.Publish(id, other); !errors.Is(err, ErrMismatch) {
		t.Fatalf("got %v", err)
	}
	v.Parent = "elsewhere"
	if _, err := c.Publish(id, v); !errors.Is(err, ErrMismatch) {
		t.Fatalf("got %v", err)
	}
}

// F08: whichever way the race goes, the frozen head decides the outcome.
func TestPublishRacingTakeover(t *testing.T) {
	c, _ := setup(t)
	won := 0
	for i := range 200 {
		id := takeover(t, c, "old"+strconv.Itoa(i))
		v := reserve(t, c, id, "op"+strconv.Itoa(i))
		var frozen Version
		var publishErr, takeoverErr error
		var wg sync.WaitGroup
		wg.Go(func() { _, publishErr = c.Publish(id, v) })
		wg.Go(func() { _, frozen, takeoverErr = c.Takeover("new" + strconv.Itoa(i)) })
		wg.Wait()
		if takeoverErr != nil {
			t.Fatal(takeoverErr)
		}
		if inherited := frozen.Op == v.Op; inherited != (publishErr == nil) {
			t.Fatalf("round %d: published=%v inherited=%v", i, publishErr == nil, inherited)
		}
		if c.Head() != frozen {
			t.Fatalf("round %d: history moved after takeover", i)
		}
		if publishErr == nil {
			won++
		}
	}
	t.Logf("publish won %d of 200 races", won)
}
