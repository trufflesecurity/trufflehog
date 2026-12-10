//go:build unix

package git

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

// TestExecuteClone_CancelDoesNotWaitForChildren puts a fake git on PATH that
// starts a child holding the output pipe open, like index-pack does, then
// cancels the clone.
func TestExecuteClone_CancelDoesNotWaitForChildren(t *testing.T) {
	binDir := t.TempDir()
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	script := "#!/bin/sh\nsleep 60 &\necho $! > " + pidFile + "\nwait\n"
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "git"), []byte(script), 0o755))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	readPID := func() int {
		b, err := os.ReadFile(pidFile)
		if err != nil {
			return 0
		}
		pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return pid
	}
	// cancelling only kills the parent, so the child outlives the clone
	t.Cleanup(func() {
		if pid := readPID(); pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		// cancel once the child has started, or stop when the test ends
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if readPID() > 0 {
					cancel()
					return
				}
			}
		}
	}()

	start := time.Now()
	_, err := executeClone(ctx, cloneParams{
		gitURL:    "https://github.com/trufflesecurity/test_keys.git",
		clonePath: filepath.Join(t.TempDir(), "repo"),
	})
	elapsed := time.Since(start)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "timed out")
	assert.Less(t, elapsed, cmdWaitDelay+5*time.Second, "clone waited for the child process")
}
