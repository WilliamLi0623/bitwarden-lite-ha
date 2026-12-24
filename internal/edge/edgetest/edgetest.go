// Package edgetest runs the real coordinator in Cloudflare's local simulator.
package edgetest

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/WilliamLi0623/bitwarden-lite-ha/internal/checkpoint"
)

// Installed reports whether the tools are there. With BWHA_REQUIRE_EDGE set,
// missing tools end the run instead of skipping it.
func Installed() bool {
	_, err := os.Stat("../../edge/node_modules/wrangler")
	if err != nil && os.Getenv("BWHA_REQUIRE_EDGE") != "" {
		fmt.Println("the coordinator tools are not installed")
		os.Exit(1)
	}
	return err == nil
}

// Token is the synthetic token of a node in clusters t0 to t99.
func Token(cluster, node string) string {
	return checkpoint.Sum([]byte("synthetic " + cluster + "/" + node))
}

// Instance is a running simulator.
type Instance struct {
	URL      string
	EntryURL string // empty without an Entry
	Stop     func()
}

// Entry configures the public entry Worker for one cluster.
type Entry struct {
	Cluster string
	Origins map[string]string // node to URL
	Keys    map[string]string // node to hex key
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func answers(address string, status int) bool {
	reply, err := http.Get(address)
	if err != nil {
		return false
	}
	reply.Body.Close()
	return reply.StatusCode == status
}

// Start runs the coordinator, and the entry if given, with their data in state.
func Start(state string, lease, ticket time.Duration, entries ...Entry) (*Instance, error) {
	tokens := map[string]string{}
	for i := range 100 {
		for _, node := range []string{"admin", "monitor", "a", "b", "c"} {
			name := fmt.Sprintf("t%d", i)
			tokens[name+"/"+node] = checkpoint.Sum([]byte(Token(name, node)))
		}
	}
	data, _ := json.Marshal(tokens)
	env := filepath.Join(state, "tokens.env")
	if err := os.WriteFile(env, []byte("NODE_TOKENS='"+string(data)+"'\n"), 0o600); err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	args := []string{"../../edge/lab.mjs", "--port", fmt.Sprint(port), "--state", state, "--secrets", env,
		"--lease", fmt.Sprint(lease.Milliseconds()), "--ticket", fmt.Sprint(ticket.Milliseconds())}
	i := &Instance{URL: fmt.Sprintf("http://127.0.0.1:%d", port)}
	for _, entry := range entries {
		public, err := freePort()
		if err != nil {
			return nil, err
		}
		keys, _ := json.Marshal(entry.Keys)
		origins, _ := json.Marshal(entry.Origins)
		secrets := filepath.Join(state, "entry.env")
		if err := os.WriteFile(secrets, []byte("ORIGIN_KEYS='"+string(keys)+"'\n"), 0o600); err != nil {
			return nil, err
		}
		args = append(args, "--entry-port", fmt.Sprint(public), "--entry-secrets", secrets,
			"--origins", string(origins), "--cluster", entry.Cluster)
		i.EntryURL = fmt.Sprintf("http://127.0.0.1:%d", public)
	}
	cmd := exec.Command("node", args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	log, err := os.Create(filepath.Join(state, "simulator.log"))
	if err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	i.Stop = func() { stdin.Close(); cmd.Wait(); log.Close() }
	for range 300 {
		// The entry is up once it can ask the coordinator: no owner gives 503.
		if answers(i.URL+"/v1/status", http.StatusUnauthorized) &&
			(i.EntryURL == "" || answers(i.EntryURL, http.StatusServiceUnavailable)) {
			return i, nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	i.Stop()
	text, _ := os.ReadFile(log.Name())
	return nil, fmt.Errorf("simulator did not start: %s", text)
}
