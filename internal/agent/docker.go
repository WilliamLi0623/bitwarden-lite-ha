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

// Docker runs Lite in a container that only listens on loopback.
type Docker struct {
	Name    string
	Image   string // pinned by digest
	Port    int
	EnvFile string // installation ID and other settings, never baked in here
}

func docker(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, bytes.TrimSpace(out))
	}
	return strings.TrimSpace(string(out)), nil
}

func (d Docker) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// rm --force succeeds when there is no such container.
	_, err := docker(ctx, "rm", "--force", "--volumes", d.Name)
	return err
}

func (d Docker) Running(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	state, err := docker(ctx, "inspect", "--format", "{{.State.Running}}", d.Name)
	// A slow or unreachable Docker daemon is no proof that Lite is down.
	return state == "true" || (err != nil && !strings.Contains(strings.ToLower(err.Error()), "no such"))
}

func (d Docker) Start(ctx context.Context, dir string) error {
	if !strings.Contains(d.Image, "@sha256:") {
		return errors.New("the Lite image must be pinned by digest")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	// Never let Docker restart it: only the agent decides when Lite may run.
	if _, err := docker(ctx, "run", "--detach", "--name", d.Name, "--restart", "no",
		"--publish", fmt.Sprintf("127.0.0.1:%d:8080", d.Port), "--volume", dir+":/etc/bitwarden",
		"--env-file", d.EnvFile, "--env", fmt.Sprintf("PUID=%d", os.Getuid()), "--env", fmt.Sprintf("PGID=%d", os.Getgid()),
		"--env", "BW_DB_PROVIDER=sqlite", "--env", "BACKUP_DB=0", // its own backups are not encrypted
		d.Image); err != nil {
		return err
	}
	for {
		if d.answers(ctx) {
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

// answers asks both services for something that needs the database.
func (d Docker) answers(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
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
		io.Copy(io.Discard, reply.Body)
		return reply.StatusCode == http.StatusOK
	}
	return ok("POST", "/identity/accounts/prelogin/password", `{"email":"ready@example.com"}`) && ok("GET", "/api/config", "")
}
