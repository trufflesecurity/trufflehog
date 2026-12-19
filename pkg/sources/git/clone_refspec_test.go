package git

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

func execGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v failed: %s", args, string(out))
	return strings.TrimSpace(string(out))
}

// TestCloneFileURLWithCollidingRefNamespaces reproduces #5390: a local repo
// containing both refs/heads/remotes/archive/stable and refs/remotes/archive/stable
// previously failed to clone via file:// with "multiple updates for ref ... not allowed".
func TestCloneFileURLWithCollidingRefNamespaces(t *testing.T) {
	srcRepo := t.TempDir()
	execGit(t, srcRepo, "init")
	execGit(t, srcRepo, "config", "user.name", "Test User")
	execGit(t, srcRepo, "config", "user.email", "test@example.com")

	require.NoError(t, os.WriteFile(filepath.Join(srcRepo, "a.txt"), []byte("commit-1\n"), 0o600))
	execGit(t, srcRepo, "add", "a.txt")
	execGit(t, srcRepo, "commit", "-m", "first commit")
	commit1 := execGit(t, srcRepo, "rev-parse", "HEAD")

	require.NoError(t, os.WriteFile(filepath.Join(srcRepo, "b.txt"), []byte("commit-2\n"), 0o600))
	execGit(t, srcRepo, "add", "b.txt")
	execGit(t, srcRepo, "commit", "-m", "second commit")
	commit2 := execGit(t, srcRepo, "rev-parse", "HEAD")

	execGit(t, srcRepo, "update-ref", "refs/heads/remotes/archive/stable", commit1)
	execGit(t, srcRepo, "update-ref", "refs/remotes/archive/stable", commit2)
	execGit(t, srcRepo, "update-ref", "refs/pull/42/head", commit2)

	fileURL := "file://" + filepath.ToSlash(srcRepo)
	if !strings.HasPrefix(fileURL, "file:///") {
		fileURL = "file:///" + strings.TrimPrefix(fileURL, "file://")
	}

	cloneDir := filepath.Join(t.TempDir(), "clone")
	repo, err := executeClone(context.Background(), cloneParams{
		gitURL:    fileURL,
		clonePath: cloneDir,
	})
	require.NoError(t, err)
	require.NotNil(t, repo)

	// Both the branch (via default origin/*) and the non-branch ref (via refs/trufflehog/*) exist.
	gotBranch := execGit(t, cloneDir, "rev-parse", "refs/remotes/origin/remotes/archive/stable")
	require.Equal(t, commit1, gotBranch)
	gotRemoteRef := execGit(t, cloneDir, "rev-parse", "refs/trufflehog/remotes/archive/stable")
	require.Equal(t, commit2, gotRemoteRef)

	// TryAdditionalBaseRefs must also resolve non-branch refs stored under refs/trufflehog/.
	resolved, err := TryAdditionalBaseRefs(repo, "pull/42/head")
	require.NoError(t, err)
	require.Equal(t, commit2, resolved.String())
}
