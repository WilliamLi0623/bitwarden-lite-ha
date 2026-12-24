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
	_, err := os.Stat("../../edge/coordinator/node_modules/wrangler")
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
	URL  string
	Stop func()
}

// Start runs the coordinator with its data in state.
func Start(state string, lease, ticket time.Duration) (*Instance, error) {
	tokens := map[string]string{}
	for i := range 100 {
		for _, node := range []string{"admin", "router", "a", "b", "c"} {
			name := fmt.Sprintf("t%d", i)
			tokens[name+"/"+node] = checkpoint.Sum([]byte(Token(name, node)))
		}
	}
	data, _ := json.Marshal(tokens)
	env := filepath.Join(state, "tokens.env")
	if err := os.WriteFile(env, []byte("NODE_TOKENS='"+string(data)+"'\n"), 0o600); err != nil {
		return nil, err
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	cmd := exec.Command("node", "../../edge/coordinator/lab.mjs", "--port", fmt.Sprint(port), "--state", state, "--tokens", env,
		"--lease", fmt.Sprint(lease.Milliseconds()), "--ticket", fmt.Sprint(ticket.Milliseconds()))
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
	i := &Instance{fmt.Sprintf("http://127.0.0.1:%d", port), func() { stdin.Close(); cmd.Wait(); log.Close() }}
	for range 200 {
		if reply, err := http.Get(i.URL + "/v1/status"); err == nil {
			reply.Body.Close()
			if reply.StatusCode == http.StatusUnauthorized {
				return i, nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	i.Stop()
	text, _ := os.ReadFile(log.Name())
	return nil, fmt.Errorf("simulator did not start: %s", text)
}
