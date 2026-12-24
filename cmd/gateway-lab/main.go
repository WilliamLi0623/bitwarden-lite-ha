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
	"runtime"
	"time"

	"filippo.io/age"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/gateway"
)

const usage = `usage: gateway-lab COMMAND [flags]
  init     publish the first version from a quiet Lite config directory
  serve    take over and run the gateway
  recover  take over and restore the published head into a new directory
  compare  fail unless the live vault equals the published head
  rekey    re-encrypt the published head for a new set of recipients
  keygen   write a private key and add its public key to -recipients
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
	recipientsPath := flags.String("recipients", "", "file of age public keys to encrypt to")
	identityPath := flags.String("identity", "", "age private key file")
	flags.Parse(os.Args[2:])
	if os.Args[1] == "keygen" {
		keygen(*identityPath, *recipientsPath)
		return
	}
	if os.Args[1] == "tls" {
		target, err := url.Parse(*upstream)
		check(err)
		requireLoopback(target.Host)
		requireLoopback(*listen)
		serveTLS(*listen, target, *cert, *key)
	}
	if *remote == "" || (*config == "" && os.Args[1] != "rekey") {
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
		recipients := loadRecipients(*recipientsPath)
		first := coordinator.Version{Op: rand.Text(), State: bundle.State, Keys: recipients.ID()}
		first.Key = "initial/" + first.Op
		sealed, err := recipients.Seal(bundle, first)
		check(err)
		first.Bundle = checkpoint.Sum(sealed)
		check(store.Put(ctx, first.Key, sealed))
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
		recipients := loadRecipients(*recipientsPath)
		requireSame(ctx, source, store, c.Head(), *identityPath)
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
			Upstream: target, Identity: id, Coordinator: c, Source: source, Store: objects, Sealer: recipients,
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
		// Prove this node can decrypt before it takes the cluster from anyone.
		candidate := c.Head()
		bundle := openVersion(store, candidate, *identityPath)
		id, head, err := c.Takeover(rand.Text())
		check(err)
		if head != candidate {
			bundle = openVersion(store, head, *identityPath)
		}
		check(bundle.WriteDir(*config))
		fmt.Printf("restored seq %d for epoch %d\n", head.Seq, id.Epoch)

	case "compare":
		c, err := coordinator.Open(statePath)
		check(err)
		requireSame(ctx, source, store, c.Head(), *identityPath)
		fmt.Printf("live vault equals seq %d\n", c.Head().Seq)

	case "rekey": // run while no gateway is serving: it takes over the cluster
		c, err := coordinator.Open(statePath)
		check(err)
		recipients := loadRecipients(*recipientsPath)
		bundle := openVersion(store, c.Head(), *identityPath)
		id, head, err := c.Takeover(rand.Text())
		check(err)
		op := rand.Text()
		_, err = c.Reserve(id, op)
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

func requireSame(ctx context.Context, source checkpoint.Source, store checkpoint.DirStore, head coordinator.Version, identityPath string) {
	live, err := source.Capture(ctx)
	check(err)
	if live.State != head.State {
		if identityPath == "" {
			log.Fatalf("live vault differs from published seq %d; pass -identity to see where", head.Seq)
		}
		bundle := openVersion(store, head, identityPath)
		tmp, err := os.MkdirTemp("", "bwha-compare-")
		check(err)
		published := checkpoint.Source{Dir: filepath.Join(tmp, "x")}
		check(bundle.WriteDir(published.Dir))
		before, err := published.Parts(ctx)
		check(err)
		after, err := source.Parts(ctx)
		check(err)
		fmt.Printf("live vault differs from published seq %d in %v\n", head.Seq, checkpoint.Changed(before, after))
		os.RemoveAll(tmp)
		os.Exit(1)
	}
}

func loadRecipients(path string) *checkpoint.Recipients {
	file, err := os.Open(path)
	check(err)
	defer file.Close()
	recipients, err := checkpoint.ParseRecipients(file)
	check(err)
	return recipients
}

func openVersion(store checkpoint.DirStore, v coordinator.Version, identityPath string) checkpoint.Bundle {
	info, err := os.Stat(identityPath)
	check(err)
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		log.Fatalf("%s is readable by other users", identityPath)
	}
	file, err := os.Open(identityPath)
	check(err)
	defer file.Close()
	identities, err := checkpoint.ParseIdentities(file)
	check(err)
	data, err := store.Get(v.Key)
	check(err)
	bundle, err := checkpoint.Open(data, v, identities...)
	check(err)
	return bundle
}

// keygen never overwrites a key and never prints the private half.
func keygen(identityPath, recipientsPath string) {
	identity, err := age.GenerateHybridIdentity()
	check(err)
	check(coordinator.WriteDurable(identityPath, []byte(identity.String()+"\n"), os.O_EXCL))
	check(coordinator.WriteDurable(recipientsPath, []byte(identity.Recipient().String()+"\n"), os.O_APPEND))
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
