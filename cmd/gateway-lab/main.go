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
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"time"

	"filippo.io/age"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/agent"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/coordinator"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/entry"
	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/gateway"
)

const usage = `usage: gateway-lab COMMAND [flags]
  init     publish the first version from a quiet Lite config directory
  serve    take over and run the gateway
  recover  take over and restore the published head into a new directory
  compare  fail unless the live vault equals the published head
  rekey    re-encrypt the published head for a new set of recipients
  agent    run a node that takes over by itself (needs -edge)
  fetch    save the published head, still encrypted, to -out
  keygen   write a private key and add its public key to -recipients
  tls      terminate HTTPS in front of -upstream and log request shapes
`

func validateUplink(edgeURL string, uplink int64) error {
	if uplink < 0 {
		return errors.New("-uplink-bps must be non-negative")
	}
	if edgeURL != "" && uplink > 0 {
		return errors.New("-uplink-bps is unsupported with -edge; refusing an unthrottled measurement")
	}
	return nil
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal(usage)
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	remoteDir := flags.String("remote", "", "directory standing in for the coordinator and object store")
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
	edgeURL := flags.String("edge", "", "coordinator URL, instead of -remote")
	tokenPath := flags.String("token", "", "edge: file holding this node's token")
	claimPath := flags.String("claim", "", "edge: file that carries a claim from recover to serve")
	out := flags.String("out", "", "fetch: target file")
	entryKey := flags.String("entry-key", "", "agent: file with the key shared with the entry")
	name := flags.String("name", "", "agent: container name")
	engine := flags.String("engine", "docker", "agent: docker or podman")
	image := flags.String("image", "", "agent: Lite image pinned by digest")
	envFile := flags.String("env-file", "", "agent: Lite settings")
	poll := flags.Duration("poll", 10*time.Second, "agent: how often a standby checks the cluster")
	yield := flags.Bool("yield", false, "agent: let other standbys claim first, for a host on which Lite starts slowly")
	startTimeout := flags.Duration("start-timeout", 0, "agent: give up starting Lite earlier than the recovery ticket allows")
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
	if (*remoteDir == "") == (*edgeURL == "") {
		log.Fatal("exactly one of -remote and -edge is required")
	}
	if err := validateUplink(*edgeURL, *uplink); err != nil {
		log.Fatal(err)
	}
	if *config == "" && !slices.Contains([]string{"rekey", "fetch"}, os.Args[1]) {
		log.Fatal("-config is required")
	}
	statePath := filepath.Join(*remoteDir, "coordinator.json")
	store := checkpoint.DirStore{Dir: filepath.Join(*remoteDir, "objects"), UplinkBitsPerSecond: *uplink}
	source := checkpoint.Source{Dir: *config}
	ctx := context.Background()
	var cloud worker
	if *edgeURL != "" {
		cloud = dialEdge(*edgeURL, *tokenPath)
	}
	// published opens whichever backend holds the history.
	published := func() remote {
		if *edgeURL != "" {
			return cloud
		}
		c, err := coordinator.Open(statePath)
		check(err)
		return files{c, store}
	}

	switch os.Args[1] {
	case "init":
		bundle, err := source.Capture(ctx)
		check(err)
		recipients := loadRecipients(*recipientsPath)
		first := coordinator.Version{Op: rand.Text(), State: bundle.State, Keys: recipients.ID()}
		first.Key = "initial/" + first.Op
		sealed, err := recipients.Seal(bundle, first)
		check(err)
		first.Bundle = checkpoint.Sum(sealed)
		if *edgeURL != "" {
			check(cloud.Init(ctx, first, sealed))
		} else {
			check(os.MkdirAll(*remoteDir, 0o700))
			check(store.Put(ctx, first.Key, sealed))
			_, err = coordinator.Init(statePath, first)
			check(err)
		}
		fmt.Println("published initial version")

	case "serve":
		requireLoopback(*listen)
		target, err := url.Parse(*upstream)
		check(err)
		requireLoopback(target.Host)
		recipients := loadRecipients(*recipientsPath)
		var id coordinator.Identity
		var authority gateway.Coordinator
		var objects gateway.Store = store
		if *edgeURL != "" {
			same := func(head coordinator.Version) { requireSame(ctx, source, cloud, head, *identityPath) }
			claim, ok := takeClaim(*claimPath)
			if ok {
				same(claim.Head)
			} else {
				claim = cloud.claim(same)
			}
			session, err := cloud.Open(claim.Identity, claim.Head)
			check(err)
			id, authority, objects = claim.Identity, session, session
		} else {
			c, err := coordinator.Open(statePath)
			check(err)
			requireSame(ctx, source, files{c, store}, c.Head(), *identityPath)
			id, _, err = c.Takeover(rand.Text())
			check(err)
			authority = c
		}
		if *dieAt == "partial" {
			objects = partialStore{objects}
		}
		logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
		var auditRead func(stage, route string)
		if *audit {
			auditRead = auditor(source, logger)
		}
		g := gateway.New(gateway.Config{
			Upstream: target, Identity: id, Coordinator: authority, Source: source, Store: objects, Sealer: recipients,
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
		// Prove this node can decrypt before it takes the cluster from anyone.
		var bundle checkpoint.Bundle
		var id coordinator.Identity
		var head coordinator.Version
		if *edgeURL != "" {
			claim := cloud.claim(func(v coordinator.Version) { bundle = openVersion(ctx, cloud, v, *identityPath) })
			id, head = claim.Identity, claim.Head
			check(bundle.WriteDir(*config))
			saveClaim(*claimPath, claim)
		} else {
			c, err := coordinator.Open(statePath)
			check(err)
			from := files{c, store}
			candidate := c.Head()
			bundle = openVersion(ctx, from, candidate, *identityPath)
			id, head, err = c.Takeover(rand.Text())
			check(err)
			if head != candidate {
				bundle = openVersion(ctx, from, head, *identityPath)
			}
			check(bundle.WriteDir(*config))
		}
		fmt.Printf("restored seq %d for epoch %d\n", head.Seq, id.Epoch)

	case "compare":
		from := published()
		head := from.Head()
		requireSame(ctx, source, from, head, *identityPath)
		fmt.Printf("live vault equals seq %d\n", head.Seq)

	case "agent":
		if *edgeURL == "" {
			log.Fatal("agent needs -edge")
		}
		requireLoopback(*listen)
		target, err := url.Parse(*upstream)
		check(err)
		requireLoopback(target.Host)
		port, err := strconv.Atoi(target.Port())
		check(err)
		requirePrivate(*entryKey)
		text, err := os.ReadFile(*entryKey)
		check(err)
		secret, err := entry.ParseKey(string(text))
		check(err)
		stop, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer cancel()
		check(agent.New(agent.Config{
			Client: cloud.Client, Identities: loadIdentities(*identityPath), Recipients: loadRecipients(*recipientsPath),
			Lite:     agent.Container{Engine: *engine, Name: *name, Image: *image, Port: port, EnvFile: *envFile},
			Upstream: target, Listen: *listen, WorkDir: *config, Poll: *poll, Yield: *yield, StartTimeout: *startTimeout, EntryKey: secret,
			Log: slog.New(slog.NewJSONHandler(os.Stdout, nil)),
		}).Run(stop))

	case "fetch":
		from := published()
		data, err := from.Fetch(ctx, from.Head())
		check(err)
		check(coordinator.WriteDurable(*out, data, os.O_EXCL))

	case "rekey": // run while no gateway is serving: it takes over the cluster
		recipients := loadRecipients(*recipientsPath)
		if *edgeURL != "" {
			var bundle checkpoint.Bundle
			claim := cloud.claim(func(v coordinator.Version) { bundle = openVersion(ctx, cloud, v, *identityPath) })
			session, err := cloud.Open(claim.Identity, claim.Head)
			check(err)
			reencrypt(ctx, claim.Identity, session, session, bundle, recipients)
			check(session.Resign())
			return
		}
		c, err := coordinator.Open(statePath)
		check(err)
		bundle := openVersion(ctx, files{c, store}, c.Head(), *identityPath)
		id, _, err := c.Takeover(rand.Text())
		check(err)
		reencrypt(ctx, id, c, store, bundle, recipients)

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

func requireSame(ctx context.Context, source checkpoint.Source, from remote, head coordinator.Version, identityPath string) {
	live, err := source.Capture(ctx)
	check(err)
	if live.State != head.State {
		if identityPath == "" {
			log.Fatalf("live vault differs from published seq %d; pass -identity to see where", head.Seq)
		}
		bundle := openVersion(ctx, from, head, identityPath)
		changed, err := diffAgainstBundle(ctx, source, bundle)
		check(err)
		fmt.Printf("live vault differs from published seq %d in %v\n", head.Seq, changed)
		os.Exit(1)
	}
}

func diffAgainstBundle(ctx context.Context, source checkpoint.Source, bundle checkpoint.Bundle) ([]string, error) {
	tmp, err := os.MkdirTemp("", "bwha-compare-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	restored := checkpoint.Source{Dir: filepath.Join(tmp, "x")}
	if err := bundle.WriteDir(restored.Dir); err != nil {
		return nil, err
	}
	before, err := restored.Parts(ctx)
	if err != nil {
		return nil, err
	}
	after, err := source.Parts(ctx)
	if err != nil {
		return nil, err
	}
	return checkpoint.Changed(before, after), nil
}

func loadRecipients(path string) *checkpoint.Recipients {
	file, err := os.Open(path)
	check(err)
	defer file.Close()
	recipients, err := checkpoint.ParseRecipients(file)
	check(err)
	return recipients
}

func openVersion(ctx context.Context, from remote, v coordinator.Version, identityPath string) checkpoint.Bundle {
	data, err := from.Fetch(ctx, v)
	check(err)
	bundle, err := checkpoint.Open(data, v, loadIdentities(identityPath)...)
	check(err)
	return bundle
}

func loadIdentities(path string) []age.Identity {
	requirePrivate(path)
	file, err := os.Open(path)
	check(err)
	defer file.Close()
	identities, err := checkpoint.ParseIdentities(file)
	check(err)
	return identities
}

func requirePrivate(path string) {
	info, err := os.Stat(path)
	check(err)
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		log.Fatalf("%s is readable by other users", path)
	}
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
type partialStore struct{ gateway.Store }

func (s partialStore) Put(ctx context.Context, key string, data []byte) error {
	err := s.Store.Put(ctx, key, data[:len(data)/2])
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
