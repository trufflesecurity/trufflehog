package git

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

func TestExcludeCommitsFile_SourceInitAndScan(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}

	repoDir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "git %v failed: %s", args, string(out))
		return strings.TrimSpace(string(out))
	}

	runGit("init")
	runGit("config", "user.email", "tester@example.com")
	runGit("config", "user.name", "Tester")

	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "c1.txt"), []byte("PATCH_SECRET_C1\n"), 0o600))
	runGit("add", "c1.txt")
	runGit("commit", "-m", "MESSAGE_SECRET_C1")
	c1 := runGit("rev-parse", "HEAD")

	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "c2.txt"), []byte("PATCH_SECRET_C2\n"), 0o600))
	runGit("add", "c2.txt")
	runGit("commit", "-m", "MESSAGE_SECRET_C2")
	c2 := runGit("rev-parse", "HEAD")

	// Also add a staged (uncommitted) file to ensure ScanStaged is unaffected.
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "staged.txt"), []byte("STAGED_SECRET_VALUE\n"), 0o600))
	runGit("add", "staged.txt")

	t.Run("malformed exclude file fails in Init before scanning", func(t *testing.T) {
		badFile := filepath.Join(t.TempDir(), "bad.txt")
		require.NoError(t, os.WriteFile(badFile, []byte("# comment\nnot-a-hash\n"), 0o600))

		conn, err := anypb.New(&sourcespb.Git{
			Directories:        []string{repoDir},
			ExcludeCommitsFile: badFile,
		})
		require.NoError(t, err)

		s := &Source{}
		err = s.Init(context.Background(), "test-git", 1, 1, false, conn, 1)
		require.Error(t, err)
		require.Contains(t, err.Error(), "line 2")
	})

	t.Run("missing exclude file fails in Init", func(t *testing.T) {
		conn, err := anypb.New(&sourcespb.Git{
			Directories:        []string{repoDir},
			ExcludeCommitsFile: filepath.Join(t.TempDir(), "missing.txt"),
		})
		require.NoError(t, err)

		s := &Source{}
		err = s.Init(context.Background(), "test-git", 1, 1, false, conn, 1)
		require.Error(t, err)
	})

	for _, lowMem := range []bool{false, true} {
		mode := "standard"
		if lowMem {
			mode = "low-memory"
		}
		t.Run(mode+"/excludes patch and commit metadata while preserving ancestors and staged changes", func(t *testing.T) {
			prev := feature.UseGitLowMemoryScan.Swap(lowMem)
			defer feature.UseGitLowMemoryScan.Store(prev)

			excludeFile := filepath.Join(t.TempDir(), "exclude.txt")
			require.NoError(t, os.WriteFile(excludeFile, []byte("# skip c2\n"+strings.ToUpper(c2)+"\n"), 0o600))

			conn, err := anypb.New(&sourcespb.Git{
				Directories:        []string{repoDir},
				ExcludeCommitsFile: excludeFile,
			})
			require.NoError(t, err)

			s := &Source{}
			require.NoError(t, s.Init(context.Background(), "test-git", 1, 1, false, conn, 1))

			chunksChan := make(chan *sources.Chunk, 64)
			go func() {
				_ = s.Chunks(context.Background(), chunksChan)
				close(chunksChan)
			}()

			var allData strings.Builder
			seenCommits := make(map[string]bool)
			for ch := range chunksChan {
				allData.Write(ch.Data)
				allData.WriteByte('\n')
				if md := ch.SourceMetadata.GetGit(); md != nil && md.Commit != "" {
					seenCommits[md.Commit] = true
				}
			}

			combined := allData.String()
			require.True(t, seenCommits[c1], "ancestor c1 should be scanned")
			require.False(t, seenCommits[c2], "excluded c2 should not be scanned")
			require.Contains(t, combined, "PATCH_SECRET_C1")
			require.Contains(t, combined, "MESSAGE_SECRET_C1")
			require.NotContains(t, combined, "PATCH_SECRET_C2")
			require.NotContains(t, combined, "MESSAGE_SECRET_C2")
			require.Contains(t, combined, "STAGED_SECRET_VALUE", "staged changes must still be scanned")
		})
	}
}
