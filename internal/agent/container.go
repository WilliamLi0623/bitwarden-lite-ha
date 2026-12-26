package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Container runs Lite in a container that only listens on loopback.
//
// With rootless Podman the network lives entirely in user space, so it leaves
// the host's firewall and routing alone. Docker changes both.
type Container struct {
	Engine  string // "docker" or "podman"
	Name    string
	Image   string // pinned by digest
	Port    int
	EnvFile string // installation ID and other settings, never baked in here
}

func (d Container) engine(ctx context.Context, args ...string) (string, error) {
	// Podman may print warnings to stderr even when all is well.
	var problems bytes.Buffer
	cmd := exec.CommandContext(ctx, d.Engine, args...)
	cmd.Stderr = &problems
	// A helper that inherited the pipes must not keep a killed command waiting.
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", d.Engine, args[0], err, bytes.TrimSpace(problems.Bytes()))
	}
	return strings.TrimSpace(string(out)), nil
}

func (d Container) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"rm", "--force", "--volumes"}
	if d.Engine == "podman" { // Docker already succeeds without a container
		args = append(args, "--ignore", "--time", "5")
	}
	args = append(args, d.Name)
	_, err := d.engine(ctx, args...)
	// After the whole service was killed, Podman's records still name a helper
	// process that is gone, and the first command to notice fails. Debian's
	// Podman 5.4 has repaired them by then, so asking again is enough there.
	// Ubuntu's 4.9 needs to be told, which in turn crashes 5.4: hence the order.
	lost := func(err error) bool {
		return err != nil && d.Engine == "podman" && strings.Contains(err.Error(), "podman system migrate")
	}
	if lost(err) {
		_, err = d.engine(ctx, args...)
	}
	if lost(err) {
		d.engine(ctx, "system", "migrate")
		_, err = d.engine(ctx, args...)
	}
	return err
}

func (d Container) Running(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	state, err := d.engine(ctx, "inspect", "--format", "{{.State.Running}}", d.Name)
	// A slow or unreachable Docker daemon is no proof that Lite is down.
	return state == "true" || (err != nil && !strings.Contains(strings.ToLower(err.Error()), "no such"))
}

func (d Container) Start(ctx context.Context, dir string) error {
	if !strings.Contains(d.Image, "@sha256:") {
		return errors.New("the Lite image must be pinned by digest")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	uid, gid := os.Getuid(), os.Getgid()
	// Never let the engine restart it: only the agent decides when Lite runs.
	args := []string{"run", "--detach", "--name", d.Name, "--restart", "no",
		"--publish", fmt.Sprintf("127.0.0.1:%d:8080", d.Port), "--volume", dir + ":/etc/bitwarden",
		"--env-file", d.EnvFile, "--env", "BW_DB_PROVIDER=sqlite",
		"--env", "BACKUP_DB=0"} // its own backups are not encrypted
	if d.Engine == "podman" {
		// Run as this very user, so the files stay readable for snapshots.
		logs := dir + "-logs"
		if err := os.MkdirAll(logs, 0o700); err != nil {
			return err
		}
		args = append(args, "--userns", "keep-id", "--user", fmt.Sprintf("%d:%d", uid, gid), "--cgroups", "disabled",
			"--network", "slirp4netns",
			"--security-opt", "no-new-privileges", "--cap-drop", "all", "--log-driver", "k8s-file", "--log-opt", "max-size=10mb",
			"--volume", logs+":/var/log/bitwarden", "--tmpfs", "/tmp:rw,mode=1777")
	} else {
		args = append(args, "--env", fmt.Sprintf("PUID=%d", uid), "--env", fmt.Sprintf("PGID=%d", gid))
	}
	if _, err := d.engine(ctx, append(args, d.Image)...); err != nil {
		return err
	}
	for {
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		ok := d.Answers(probe)
		cancel()
		if ok {
			return nil
		}
		if !d.Running(ctx) {
			return errors.New("the Lite container exited")
		}
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Answers asks both services for something that needs the database. Neither
// request changes the vault.
func (d Container) Answers(ctx context.Context) bool {
	ok := func(method, path, body string) bool {
		request, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", d.Port, path), strings.NewReader(body))
		if err != nil {
			return false
		}
		request.Header.Set("Content-Type", "application/json")
		reply, err := http.DefaultClient.Do(request)
		if err != nil {
			return false
		}
		defer reply.Body.Close()
		// The headers alone prove little: the body may never arrive.
		_, err = io.Copy(io.Discard, reply.Body)
		return err == nil && reply.StatusCode == http.StatusOK
	}
	return ok("POST", "/identity/accounts/prelogin/password", `{"email":"ready@example.com"}`) && ok("GET", "/api/config", "")
}
