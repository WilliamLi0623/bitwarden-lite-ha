// Command gateway-lab runs the gateway prototype against a throwaway Lite
// instance and can kill itself at a chosen step. Never use it with a real vault.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/gateway"
)

const usage = `usage: gateway-lab COMMAND [flags]
  init     publish the first version from a quiet Lite config directory
  serve    take over and run the gateway
  recover  take over and restore the published head into a new directory
  compare  fail unless the live vault equals the published head
  tls      terminate HTTPS in front of -upstream and log request shapes
`

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal(usage)
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	remote := flags.String("remote", "", "directory standing in for the coordinator and object store")
	config := flags.String("config", "", "Lite config directory")
	upstream := flags.String("upstream", "http://127.0.0.1:8080", "Lite address")
	listen := flags.String("listen", "127.0.0.1:8090", "gateway address")
	uplink := flags.Int64("uplink-bps", 0, "imitate an upload link of this many bits per second")
	dieAt := flags.String("die-at", "", "exit at: reserved, executed, captured, partial, stored, published")
	cert := flags.String("cert", "", "tls: certificate file")
	key := flags.String("key", "", "tls: private key file")
	audit := flags.Bool("audit-reads", false, "serve: report reads that change the vault")
	flags.Parse(os.Args[2:])
	if os.Args[1] == "tls" {
		target, err := url.Parse(*upstream)
		check(err)
		requireLoopback(target.Host)
		requireLoopback(*listen)
		serveTLS(*listen, target, *cert, *key)
	}
	if *remote == "" || *config == "" {
		log.Fatal("-remote and -config are required")
	}
	statePath := filepath.Join(*remote, "coordinator.json")
	store := checkpoint.DirStore{Dir: filepath.Join(*remote, "objects"), UplinkBitsPerSecond: *uplink}
	source := checkpoint.Source{Dir: *config}
	ctx := context.Background()

	switch os.Args[1] {
	case "init":
		check(os.MkdirAll(*remote, 0o700))
		bundle, err := source.Capture(ctx)
		check(err)
		first := coordinator.Version{Op: rand.Text(), Bundle: bundle.Sum(), State: bundle.State}
		first.Key = "initial/" + first.Op
		check(store.Put(ctx, first.Key, bundle.Data))
		_, err = coordinator.Init(statePath, first)
		check(err)
		fmt.Println("published initial version")

	case "serve":
		requireLoopback(*listen)
		target, err := url.Parse(*upstream)
		check(err)
		requireLoopback(target.Host)
		c, err := coordinator.Open(statePath)
		check(err)
		requireSame(ctx, source, store, c.Head())
		id, _, err := c.Takeover(rand.Text())
		check(err)
		var objects gateway.Store = store
		if *dieAt == "partial" {
			objects = partialStore{store}
		}
		logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
		var auditRead func(stage, route string)
		if *audit {
			auditRead = auditor(source, logger)
		}
		g := gateway.New(gateway.Config{
			Upstream: target, Identity: id, Coordinator: c, Source: source, Store: objects,
			Log: logger, AuditRead: auditRead,
			Reached: func(step string) {
				if step == *dieAt {
					os.Exit(99)
				}
			},
		})
		server := &http.Server{Addr: *listen, Handler: g, ReadHeaderTimeout: 10 * time.Second}
		log.Fatal(server.ListenAndServe())

	case "recover":
		c, err := coordinator.Open(statePath)
		check(err)
		id, head, err := c.Takeover(rand.Text())
		check(err)
		data, err := store.Get(head.Key)
		check(err)
		check(checkpoint.Restore(data, head.Bundle, *config))
		fmt.Printf("restored seq %d for epoch %d\n", head.Seq, id.Epoch)

	case "compare":
		c, err := coordinator.Open(statePath)
		check(err)
		requireSame(ctx, source, store, c.Head())
		fmt.Printf("live vault equals seq %d\n", c.Head().Seq)

	default:
		log.Fatal(usage)
	}
}

// auditor compares the vault around each read. Changes found before a read came
// from something other than a request, such as a background job.
func auditor(source checkpoint.Source, logger *slog.Logger) func(stage, route string) {
	var last map[string]string
	return func(stage, route string) {
		if route == "static" {
			return
		}
		now, err := source.Parts(context.Background())
		check(err)
		if stage == "after" {
			if changed := checkpoint.Changed(last, now); len(changed) > 0 {
				logger.Warn("read changed the vault", "route", route, "changed", changed)
			} else {
				logger.Info("read left the vault unchanged", "route", route)
			}
		}
		last = now
	}
}

func requireSame(ctx context.Context, source checkpoint.Source, store checkpoint.DirStore, head coordinator.Version) {
	live, err := source.Capture(ctx)
	check(err)
	if live.State != head.State {
		data, err := store.Get(head.Key)
		check(err)
		tmp, err := os.MkdirTemp("", "bwha-compare-")
		check(err)
		published := checkpoint.Source{Dir: filepath.Join(tmp, "x")}
		check(checkpoint.Restore(data, head.Bundle, published.Dir))
		before, err := published.Parts(ctx)
		check(err)
		after, err := source.Parts(ctx)
		check(err)
		fmt.Printf("live vault differs from published seq %d in %v\n", head.Seq, checkpoint.Changed(before, after))
		os.RemoveAll(tmp)
		os.Exit(1)
	}
}

func requireLoopback(address string) {
	host, _, err := net.SplitHostPort(address)
	check(err)
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		log.Fatalf("%s is not a loopback address", address)
	}
}

// partialStore leaves half an object behind and dies.
type partialStore struct{ checkpoint.DirStore }

func (s partialStore) Put(ctx context.Context, key string, data []byte) error {
	err := s.DirStore.Put(ctx, key, data[:len(data)/2])
	if err == nil {
		err = errors.New("unreachable")
		os.Exit(99)
	}
	return err
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
