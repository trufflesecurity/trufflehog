package git

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// scanFileChanges scans every ref of repo and returns, for each file, the
// commits whose change to it reached the scan.
func scanFileChanges(t *testing.T, repo string) map[string][]string {
	t.Helper()
	g := NewGit(&Config{
		SourceName:  "test",
		SourceType:  sourcespb.SourceType_SOURCE_TYPE_GIT,
		Concurrency: 1,
		SourceMetadataFunc: func(info SourceMetadataInfo) *source_metadatapb.MetaData {
			return &source_metadatapb.MetaData{Data: &source_metadatapb.MetaData_Git{
				Git: &source_metadatapb.Git{Commit: info.Commit, File: info.File},
			}}
		},
	})
	gitRepo, err := RepoFromPath(repo)
	require.NoError(t, err)

	chunks := make(chan *sources.Chunk, 64)
	go func() {
		defer close(chunks)
		assert.NoError(t, g.ScanRepo(context.Background(), gitRepo, repo, NewScanOptions(), sources.ChanReporter{Ch: chunks}))
	}()

	got := map[string][]string{}
	for chunk := range chunks {
		meta := chunk.SourceMetadata.GetGit()
		if meta.GetFile() != "" {
			got[meta.GetFile()] = append(got[meta.GetFile()], meta.GetCommit())
		}
	}
	return got
}

func TestScanChangesOnce(t *testing.T) {
	repo := newCatFileTestRepo(t)
	write := func(name, content string) {
		require.NoError(t, os.WriteFile(filepath.Join(repo, name), []byte(content), 0o644))
		runGitForTest(t, repo, nil, "add", name)
	}
	// c.txt is changed at both ends, so each copy of its change has two hunks.
	lines := make([]string, 20)
	for i := range lines {
		lines[i] = fmt.Sprintf("line %d", i+1)
	}
	twoHunks := "first\n" + strings.Join(lines[1:19], "\n") + "\nlast\n"
	write("a.txt", "base\n")
	write("c.txt", strings.Join(lines, "\n")+"\n")
	runGitForTest(t, repo, nil, "commit", "--quiet", "-m", "base")
	base := runGitForTest(t, repo, nil, "rev-parse", "HEAD")

	// The same change to a.txt on two branches, as a pull request and its
	// rebased copy would have it. b.txt gets the same content as a new file.
	runGitForTest(t, repo, nil, "checkout", "--quiet", "-b", "one")
	write("a.txt", "base\nchanged line\n")
	write("c.txt", twoHunks)
	runGitForTest(t, repo, nil, "commit", "--quiet", "-m", "change on one")
	runGitForTest(t, repo, nil, "checkout", "--quiet", "-b", "two", base)
	write("a.txt", "base\nchanged line\n")
	write("c.txt", twoHunks)
	runGitForTest(t, repo, nil, "commit", "--quiet", "-m", "same change on two")
	write("b.txt", "base\nchanged line\n")
	runGitForTest(t, repo, nil, "commit", "--quiet", "-m", "same content, other path")

	t.Run("off", func(t *testing.T) {
		got := scanFileChanges(t, repo)
		assert.Len(t, got["a.txt"], 3, "the base commit and both copies of the change")
		assert.Len(t, got["b.txt"], 1)
		assert.Len(t, got["c.txt"], 5, "the base commit and two hunks in each copy")
	})

	t.Run("on", func(t *testing.T) {
		feature.GitScanChangesOnce.Store(true)
		t.Cleanup(func() { feature.GitScanChangesOnce.Store(false) })

		got := scanFileChanges(t, repo)
		assert.Len(t, got["a.txt"], 2, "the base commit and one copy of the change")
		assert.Len(t, got["b.txt"], 1, "a change at another path is still scanned")
		assert.Len(t, got["c.txt"], 3, "the base commit and both hunks of one copy")
	})
}

// TestScanChangesOnceKeepsHeadCopy checks that when a change is both on the
// default branch and on a newer pull request ref, the default branch's commit is
// the one scanned.
func TestScanChangesOnceKeepsHeadCopy(t *testing.T) {
	repo := newCatFileTestRepo(t)
	commit := func(content, date string) string {
		t.Helper()
		require.NoError(t, os.WriteFile(filepath.Join(repo, "a.txt"), []byte(content), 0o644))
		runGitForTest(t, repo, nil, "add", "a.txt")
		cmd := exec.Command("git", "-C", repo, "commit", "--quiet", "-m", "at "+date)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return runGitForTest(t, repo, nil, "rev-parse", "HEAD")
	}

	runGitForTest(t, repo, nil, "checkout", "--quiet", "-b", "main")
	base := commit("base\n", "2026-01-01T00:00:00Z")
	onMain := commit("base\nchanged line\n", "2026-01-02T00:00:00Z")
	runGitForTest(t, repo, nil, "checkout", "--quiet", "-b", "pr", base)
	onPR := commit("base\nchanged line\n", "2026-01-03T00:00:00Z")
	runGitForTest(t, repo, nil, "checkout", "--quiet", "main")

	feature.GitScanChangesOnce.Store(true)
	t.Cleanup(func() { feature.GitScanChangesOnce.Store(false) })

	got := scanFileChanges(t, repo)
	assert.ElementsMatch(t, []string{base, onMain}, got["a.txt"], "the pull request copy at %s is the one skipped", onPR)
}
