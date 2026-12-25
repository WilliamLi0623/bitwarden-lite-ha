package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// An engine that warns on stderr must not look like a stopped container.
func TestRunningIgnoresEngineWarnings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script as the engine")
	}
	for name, c := range map[string]struct {
		script string
		want   bool
	}{
		"running with a warning": {"echo 'level=warning msg=cgroups' >&2; echo true", true},
		"stopped with a warning": {"echo 'level=warning msg=cgroups' >&2; echo false", false},
		"no container":           {"echo 'Error: no such object: x' >&2; exit 125", false},
		"engine is broken":       {"echo 'cannot connect' >&2; exit 125", true},
	} {
		engine := filepath.Join(t.TempDir(), "engine")
		if err := os.WriteFile(engine, []byte("#!/bin/sh\n"+c.script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if got := (Container{Engine: engine, Name: "x"}).Running(t.Context()); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}
