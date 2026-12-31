package git

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

func newDedupeTestGit(fileBackedDiffs bool) *Git {
	return NewGit(&Config{
		SourceName:             "test",
		SourceType:             sourcespb.SourceType_SOURCE_TYPE_GIT,
		Concurrency:            1,
		UseCustomContentWriter: fileBackedDiffs,
		SourceMetadataFunc: func(info SourceMetadataInfo) *source_metadatapb.MetaData {
			return &source_metadatapb.MetaData{Data: &source_metadatapb.MetaData_Git{
				Git: &source_metadatapb.Git{Commit: info.Commit, File: info.File},
			}}
		},
	})
}

// changeReporter records, for each file, the commits whose change to it reached
// the scan. It refuses the first chunk of the file named by failOnce.
type changeReporter struct {
	failOnce string
	got      map[string][]string
}

func (r *changeReporter) ChunkOk(_ context.Context, chunk sources.Chunk) error {
	meta := chunk.SourceMetadata.GetGit()
	file := meta.GetFile()
	if file == "" {
		return nil
	}
	if file == r.failOnce {
		r.failOnce = ""
		return errors.New("refused by the test")
	}
	if r.got == nil {
		r.got = make(map[string][]string)
	}
	r.got[file] = append(r.got[file], meta.GetCommit())
	return nil
}

func (r *changeReporter) ChunkErr(context.Context, error) error { return nil }

func scanRepoForTest(t *testing.T, g *Git, repo string, reporter *changeReporter, opts ...ScanOption) error {
	t.Helper()
	gitRepo, err := RepoFromPath(repo)
	require.NoError(t, err)
	return g.ScanRepo(context.Background(), gitRepo, repo, NewScanOptions(opts...), reporter)
}

// scanFileChanges scans every ref of repo and returns, for each file, the
// commits whose change to it reached the scan.
func scanFileChanges(t *testing.T, repo string, opts ...ScanOption) map[string][]string {
	t.Helper()
	var reporter changeReporter
	require.NoError(t, scanRepoForTest(t, newDedupeTestGit(false), repo, &reporter, opts...))
	return reporter.got
}

func scanChangesOnceForTest(t *testing.T) {
	t.Helper()
	feature.GitScanChangesOnce.Store(true)
	t.Cleanup(func() { feature.GitScanChangesOnce.Store(false) })
}

// commitFileAt writes name and commits it with both dates set to date, so the
// order git walks commits in does not depend on how fast the test runs.
func commitFileAt(t *testing.T, repo, name, content, date string) string {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(repo, name), []byte(content), 0o644))
	runGitForTest(t, repo, nil, "add", name)
	cmd := exec.Command("git", "-C", repo, "commit", "--quiet", "-m", "at "+date)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	return runGitForTest(t, repo, nil, "rev-parse", "HEAD")
}

// newRepeatedChangeRepo returns a repo where main and a newer branch, pr, both
// make the same change to the file name on top of base. main is checked out.
func newRepeatedChangeRepo(t *testing.T, name, content string) (repo, base, onMain, onPR string) {
	t.Helper()
	repo = newCatFileTestRepo(t)
	runGitForTest(t, repo, nil, "checkout", "--quiet", "-b", "main")
	base = commitFileAt(t, repo, name, "base\n", "2026-01-01T00:00:00Z")
	onMain = commitFileAt(t, repo, name, content, "2026-01-02T00:00:00Z")
	runGitForTest(t, repo, nil, "checkout", "--quiet", "-b", "pr", base)
	onPR = commitFileAt(t, repo, name, content, "2026-01-03T00:00:00Z")
	runGitForTest(t, repo, nil, "checkout", "--quiet", "main")
	return repo, base, onMain, onPR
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
		scanChangesOnceForTest(t)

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
	repo, base, onMain, onPR := newRepeatedChangeRepo(t, "a.txt", "base\nchanged line\n")
	scanChangesOnceForTest(t)

	t.Run("full history", func(t *testing.T) {
		got := scanFileChanges(t, repo)
		assert.ElementsMatch(t, []string{base, onMain}, got["a.txt"], "the pull request copy at %s is the one skipped", onPR)
	})

	t.Run("since a commit", func(t *testing.T) {
		got := scanFileChanges(t, repo, ScanOptionBaseHash(base))
		assert.Equal(t, []string{onMain}, got["a.txt"], "the pull request copy at %s is the one skipped", onPR)
	})
}

// TestScanChangesOnceTurnedOnLater checks that a scanner that is already running
// when the flag is turned on also keeps the default branch's copy.
func TestScanChangesOnceTurnedOnLater(t *testing.T) {
	repo, base, onMain, _ := newRepeatedChangeRepo(t, "a.txt", "base\nchanged line\n")
	g := newDedupeTestGit(false)
	scanChangesOnceForTest(t)

	var reporter changeReporter
	require.NoError(t, scanRepoForTest(t, g, repo, &reporter))
	assert.ElementsMatch(t, []string{base, onMain}, reporter.got["a.txt"])
}

// TestScanChangesOnceFileNamedHEAD checks that a file git could confuse with the
// HEAD revision does not stop the scan.
func TestScanChangesOnceFileNamedHEAD(t *testing.T) {
	repo, base, onMain, _ := newRepeatedChangeRepo(t, "HEAD", "base\nchanged line\n")
	runGitForTest(t, repo, nil, "checkout", "--quiet", "-b", "other")
	onOther := commitFileAt(t, repo, "b.txt", "only here\n", "2026-01-04T00:00:00Z")
	runGitForTest(t, repo, nil, "checkout", "--quiet", "main")
	scanChangesOnceForTest(t)

	for name, lowMemory := range map[string]bool{"single git log": false, "low memory": true} {
		t.Run(name, func(t *testing.T) {
			feature.UseGitLowMemoryScan.Store(lowMemory)
			t.Cleanup(func() { feature.UseGitLowMemoryScan.Store(false) })

			got := scanFileChanges(t, repo)
			assert.ElementsMatch(t, []string{base, onMain}, got["HEAD"])
			assert.Equal(t, []string{onOther}, got["b.txt"])
		})
	}
}

// TestScanChangesOnceReportsFailedWalk checks that when git cannot walk part of
// the history, the scan covers the rest and then fails, rather than looking complete.
func TestScanChangesOnceReportsFailedWalk(t *testing.T) {
	removeObject := func(t *testing.T, repo, hash string) {
		t.Helper()
		require.NoError(t, os.Remove(filepath.Join(repo, ".git", "objects", hash[:2], hash[2:])))
	}
	for _, tt := range []struct {
		name     string
		breakGit func(t *testing.T, repo, base string)
	}{
		{"ref to a missing commit", func(t *testing.T, repo, _ string) {
			ref := filepath.Join(repo, ".git", "refs", "heads", "broken")
			require.NoError(t, os.WriteFile(ref, []byte(strings.Repeat("12", 20)+"\n"), 0o644))
		}},
		{"missing commit behind HEAD", func(t *testing.T, repo, base string) {
			removeObject(t, repo, base)
		}},
		{"missing file on another branch", func(t *testing.T, repo, _ string) {
			runGitForTest(t, repo, nil, "checkout", "--quiet", "-b", "other")
			commitFileAt(t, repo, "b.txt", "only here\n", "2026-01-04T00:00:00Z")
			blob := runGitForTest(t, repo, nil, "rev-parse", "HEAD:b.txt")
			runGitForTest(t, repo, nil, "checkout", "--quiet", "main")
			removeObject(t, repo, blob)
		}},
	} {
		for mode, lowMemory := range map[string]bool{"single git log": false, "low memory": true} {
			t.Run(tt.name+"/"+mode, func(t *testing.T) {
				repo, base, _, _ := newRepeatedChangeRepo(t, "a.txt", "base\nchanged line\n")
				newest := commitFileAt(t, repo, "c.txt", "newest on main\n", "2026-01-05T00:00:00Z")
				tt.breakGit(t, repo, base)
				scanChangesOnceForTest(t)
				feature.UseGitLowMemoryScan.Store(lowMemory)
				t.Cleanup(func() { feature.UseGitLowMemoryScan.Store(false) })

				var reporter changeReporter
				err := scanRepoForTest(t, newDedupeTestGit(false), repo, &reporter)
				assert.ErrorContains(t, err, "fatal: ")
				assert.Equal(t, []string{newest}, reporter.got["c.txt"], "what git could read is still scanned")
			})
		}
	}
}

// TestScanChangesOnceRetriesFailedChange checks that when the first copy of a
// change could not be scanned, the next copy is.
func TestScanChangesOnceRetriesFailedChange(t *testing.T) {
	for name, content := range map[string]string{
		"binary file": "\x00\x01binary\x00data\n",
		"large diff":  strings.Repeat("a line of text\n", 2000),
	} {
		t.Run(name, func(t *testing.T) {
			repo, base, _, onPR := newRepeatedChangeRepo(t, "a.dat", content)
			scanChangesOnceForTest(t)

			reporter := changeReporter{failOnce: "a.dat"}
			require.NoError(t, scanRepoForTest(t, newDedupeTestGit(false), repo, &reporter, ScanOptionBaseHash(base)))
			assert.Contains(t, reporter.got["a.dat"], onPR)
		})
	}
}

// overTempFileSize is a file change big enough for a file-backed diff to move it
// from memory to a temp file.
func overTempFileSize() string {
	return strings.Repeat(strings.Repeat("x", 99)+"\n", 11*1024*1024/100)
}

// TestScanChangesOnceRetriesTruncatedDiff checks that a change whose content did
// not fit on disk does not stand in for its later copies.
func TestScanChangesOnceRetriesTruncatedDiff(t *testing.T) {
	repo, base, onMain, onPR := newRepeatedChangeRepo(t, "a.txt", overTempFileSize())
	scanChangesOnceForTest(t)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))

	var reporter changeReporter
	require.NoError(t, scanRepoForTest(t, newDedupeTestGit(true), repo, &reporter, ScanOptionBaseHash(base)))
	assert.Contains(t, reporter.got["a.txt"], onMain)
	assert.Contains(t, reporter.got["a.txt"], onPR)
}

// TestUnscannedDiffsLeaveNoTempFiles checks that diffs the scan passes over do
// not leave their temp files behind.
func TestUnscannedDiffsLeaveNoTempFiles(t *testing.T) {
	repo, base, onMain, _ := newRepeatedChangeRepo(t, "a.txt", overTempFileSize())
	excludes := filepath.Join(t.TempDir(), "excludes")
	require.NoError(t, os.WriteFile(excludes, []byte("a.txt\n"), 0o644))
	filter, err := common.FilterFromFiles("", excludes)
	require.NoError(t, err)

	for _, tt := range []struct {
		name string
		once bool
		opts []ScanOption
		want []string
	}{
		{name: "repeated change", once: true, want: []string{onMain}},
		{name: "path filter", opts: []ScanOption{ScanOptionFilter(filter)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.once {
				scanChangesOnceForTest(t)
			}
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)

			var reporter changeReporter
			opts := append([]ScanOption{ScanOptionBaseHash(base)}, tt.opts...)
			require.NoError(t, scanRepoForTest(t, newDedupeTestGit(true), repo, &reporter, opts...))
			assert.Equal(t, tt.want, slices.Compact(reporter.got["a.txt"]))

			left, err := os.ReadDir(tmp)
			require.NoError(t, err)
			assert.Empty(t, left)
		})
	}
}
