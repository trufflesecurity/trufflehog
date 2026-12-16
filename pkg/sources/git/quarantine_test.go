package git

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	gogit "github.com/go-git/go-git/v5"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

func TestCloneEnvStripsQuarantineVars(t *testing.T) {
	input := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/tmp/home",
		"GIT_DIR=.",
		"GIT_WORK_TREE=/tmp/work",
		"GIT_OBJECT_DIRECTORY=/tmp/repo/objects/incoming-123",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES=/tmp/repo/objects",
		"GIT_QUARANTINE_PATH=/tmp/repo/objects/incoming-123",
		"GIT_SSH_COMMAND=ssh -i /tmp/key",
	}

	got := cloneEnv(input)
	require.Equal(t, []string{
		"PATH=/usr/bin:/bin",
		"HOME=/tmp/home",
		"GIT_SSH_COMMAND=ssh -i /tmp/key",
	}, got)
}

type quarantineTestReporter struct {
	chunks []*sources.Chunk
}

func (r *quarantineTestReporter) ChunkOk(_ context.Context, chunk sources.Chunk) error {
	c := chunk
	r.chunks = append(r.chunks, &c)
	return nil
}

func (r *quarantineTestReporter) ChunkErr(_ context.Context, err error) error {
	return err
}

// TestPreReceiveQuarantineHelper is invoked by git-receive-pack as a real pre-receive hook
// during TestPreReceiveQuarantineScan so the live Git quarantine environment is exercised.
func TestPreReceiveQuarantineHelper(t *testing.T) {
	if os.Getenv("TRUFFLEHOG_TEST_PRERECEIVE_HELPER") != "1" {
		return
	}

	oldrev := os.Getenv("TRUFFLEHOG_TEST_OLDREV")
	newrev := os.Getenv("TRUFFLEHOG_TEST_NEWREV")
	expectSecret := os.Getenv("TRUFFLEHOG_TEST_EXPECT_SECRET")
	forbidSecret := os.Getenv("TRUFFLEHOG_TEST_FORBID_SECRET")
	mode := os.Getenv("TRUFFLEHOG_TEST_MODE")

	ctx := context.Background()

	// Exercise the default file://. clone path inside a live quarantine hook.
	clonedPath, _, err := PrepareRepo(ctx, "file://.", "", false, true)
	require.NoError(t, err, "PrepareRepo must succeed inside pre-receive quarantine")
	defer func() { _ = os.RemoveAll(clonedPath) }()

	repo, err := gogit.PlainOpen(clonedPath)
	require.NoError(t, err)

	runScan := func(lowMem bool, withBranch bool) {
		prev := feature.UseGitLowMemoryScan.Swap(lowMem)
		defer feature.UseGitLowMemoryScan.Store(prev)

		g := NewGit(&Config{
			Concurrency: 1,
			SourceMetadataFunc: func(info SourceMetadataInfo) *source_metadatapb.MetaData {
				return &source_metadatapb.MetaData{
					Data: &source_metadatapb.MetaData_Git{
						Git: &source_metadatapb.Git{
							Commit: info.Commit,
							File:   info.File,
						},
					},
				}
			},
		})

		opts := []ScanOption{ScanOptionBare(true)}
		if oldrev != "" && !strings.HasPrefix(oldrev, "0000000000000000000000000000000000000000") {
			opts = append(opts, ScanOptionBaseHash(oldrev))
		}
		if withBranch {
			opts = append(opts, ScanOptionHeadCommit(newrev))
		}

		reporter := &quarantineTestReporter{}
		err := g.ScanRepo(ctx, repo, clonedPath, NewScanOptions(opts...), reporter)
		require.NoError(t, err, "ScanRepo failed (lowMem=%v, withBranch=%v)", lowMem, withBranch)

		var foundExpected, foundForbidden bool
		for _, ch := range reporter.chunks {
			data := string(ch.Data)
			if strings.Contains(data, expectSecret) {
				foundExpected = true
			}
			if forbidSecret != "" && strings.Contains(data, forbidSecret) {
				foundForbidden = true
			}
		}
		require.True(t, foundExpected, "expected quarantined secret %q not found (mode=%s, lowMem=%v, withBranch=%v, chunks=%d)", expectSecret, mode, lowMem, withBranch, len(reporter.chunks))
		require.False(t, foundForbidden, "old secret %q should not be rescanned when --since-commit is set (mode=%s, lowMem=%v, withBranch=%v)", forbidSecret, mode, lowMem, withBranch)
	}

	// Test both standard and low-memory git scan paths, both without --branch (exact #4035 repro)
	// and with --branch "$newrev".
	runScan(false, false)
	runScan(true, false)
	runScan(false, true)
	runScan(true, true)
}

func TestPreReceiveQuarantineScan(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}

	tmpDir := t.TempDir()
	bareDir := filepath.Join(tmpDir, "origin.git")
	workDir := filepath.Join(tmpDir, "work")

	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		if dir != "" {
			cmd.Dir = dir
		}
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "git %v failed: %s", args, string(out))
		return strings.TrimSpace(string(out))
	}

	runGit("", "init", "--bare", bareDir)
	// Override any global core.hooksPath so the repo's own hooks/pre-receive runs.
	runGit(bareDir, "config", "core.hooksPath", filepath.Join(bareDir, "hooks"))
	runGit("", "clone", bareDir, workDir)
	runGit(workDir, "config", "user.email", "tester@example.com")
	runGit(workDir, "config", "user.name", "Tester")

	testBinary, err := os.Executable()
	require.NoError(t, err)

	installHook := func(mode, expectSecret, forbidSecret string) {
		t.Helper()
		hookPath := filepath.Join(bareDir, "hooks", "pre-receive")
		script := fmt.Sprintf(`#!/bin/sh
set -e
while read oldrev newrev refname; do
  TRUFFLEHOG_TEST_PRERECEIVE_HELPER=1 \
  TRUFFLEHOG_TEST_OLDREV="$oldrev" \
  TRUFFLEHOG_TEST_NEWREV="$newrev" \
  TRUFFLEHOG_TEST_MODE=%q \
  TRUFFLEHOG_TEST_EXPECT_SECRET=%q \
  TRUFFLEHOG_TEST_FORBID_SECRET=%q \
  %q -test.v -test.run '^TestPreReceiveQuarantineHelper$'
done
`, mode, expectSecret, forbidSecret, testBinary)
		require.NoError(t, os.WriteFile(hookPath, []byte(script), 0o755))
	}

	// 1. Initial push (oldrev = 0000...): quarantined commit must be scanned and found.
	installHook("initial-push", "QUARANTINE_SECRET_FIRST_PUSH", "")
	require.NoError(t, os.WriteFile(filepath.Join(workDir, "first.txt"), []byte("token=QUARANTINE_SECRET_FIRST_PUSH\n"), 0o644))
	runGit(workDir, "add", "first.txt")
	runGit(workDir, "commit", "-m", "initial commit")
	runGit(workDir, "push", "origin", "HEAD")

	// 2. Subsequent push (--since-commit=oldrev): only the new quarantined commit must be scanned.
	installHook("second-push", "QUARANTINE_SECRET_SECOND_PUSH", "QUARANTINE_SECRET_FIRST_PUSH")
	require.NoError(t, os.WriteFile(filepath.Join(workDir, "second.txt"), []byte("token=QUARANTINE_SECRET_SECOND_PUSH\n"), 0o644))
	runGit(workDir, "add", "second.txt")
	runGit(workDir, "commit", "-m", "second commit")
	runGit(workDir, "push", "origin", "HEAD")
}
