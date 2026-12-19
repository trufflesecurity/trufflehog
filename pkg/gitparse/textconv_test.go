package gitparse

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v failed: %s", args, string(out))
}

// TestRepoPathSkipsTextconvFilters verifies that git log does not invoke
// textconv filters (such as Git for Windows' astextplain for .pdf/.doc files),
// which previously failed in the restricted environment and truncated history.
func TestRepoPathSkipsTextconvFilters(t *testing.T) {
	repo := t.TempDir()
	runGitCmd(t, repo, "init")
	runGitCmd(t, repo, "config", "user.name", "Test User")
	runGitCmd(t, repo, "config", "user.email", "test@example.com")
	// Configure a broken textconv filter for *.pdf to deterministically reproduce
	// the failure across all platforms (mirroring astextplain on Windows).
	runGitCmd(t, repo, "config", "diff.brokenpdf.textconv", "nonexistent-textconv-binary")

	// Commit 1 (older): contains a target string that must still be scanned.
	require.NoError(t, os.WriteFile(filepath.Join(repo, "older.txt"), []byte("OLDER_COMMIT_TOKEN_12345\n"), 0o600))
	runGitCmd(t, repo, "add", "older.txt")
	runGitCmd(t, repo, "commit", "-m", "add older file")

	// Commit 2 (newer): adds .gitattributes + a .pdf file matching the textconv filter.
	require.NoError(t, os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.pdf diff=brokenpdf\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "sample.pdf"), []byte("%PDF-1.4\nhello\n"), 0o600))
	runGitCmd(t, repo, "add", ".gitattributes", "sample.pdf")
	runGitCmd(t, repo, "commit", "-m", "add pdf with textconv")

	parser := NewParser()
	ctx := context.Background()
	diffs, err := parser.RepoPath(ctx, repo, "", "", nil, false)
	require.NoError(t, err)

	foundOlder := false
	for d := range diffs {
		if d.PathB == "older.txt" {
			foundOlder = true
		}
	}
	require.True(t, foundOlder, "git log must continue past .pdf commits with textconv configured")
}
