package gitparse

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

func TestLoadExcludedCommitsFile(t *testing.T) {
	t.Run("empty path returns nil", func(t *testing.T) {
		got, err := LoadExcludedCommitsFile("")
		require.NoError(t, err)
		require.Nil(t, got)
	})

	t.Run("unreadable file fails", func(t *testing.T) {
		_, err := LoadExcludedCommitsFile(filepath.Join(t.TempDir(), "does-not-exist.txt"))
		require.Error(t, err)
	})

	t.Run("empty and comment-only file returns nil", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "empty.txt")
		require.NoError(t, os.WriteFile(p, []byte("\n   \n# comment line\n\t# indented comment\n"), 0o600))
		got, err := LoadExcludedCommitsFile(p)
		require.NoError(t, err)
		require.Nil(t, got)
	})

	t.Run("valid SHA-1 and SHA-256 with whitespace comments duplicates and case", func(t *testing.T) {
		sha1Upper := strings.Repeat("AB", 20)
		sha1Lower := strings.ToLower(sha1Upper)
		sha256Val := strings.Repeat("01234567", 8)

		content := strings.Join([]string{
			"# completed commits",
			"",
			"  " + sha1Upper + "  ",
			sha1Lower, // duplicate
			"\t" + sha256Val + "\r",
			"# trailing comment",
		}, "\n")

		p := filepath.Join(t.TempDir(), "oids.txt")
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))

		got, err := LoadExcludedCommitsFile(p)
		require.NoError(t, err)
		require.Len(t, got, 2)
		require.Contains(t, got, sha1Lower)
		require.Contains(t, got, sha256Val)
	})

	t.Run("malformed entry reports 1-based line number", func(t *testing.T) {
		validOID := strings.Repeat("a", 40)
		content := strings.Join([]string{
			"# line 1 comment",
			validOID,
			"   ",
			"not-a-valid-oid", // line 4
		}, "\n")
		p := filepath.Join(t.TempDir(), "bad.txt")
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))

		_, err := LoadExcludedCommitsFile(p)
		require.Error(t, err)
		require.Contains(t, err.Error(), "line 4")
	})

	t.Run("non-hex 40-char entry reports line number", func(t *testing.T) {
		badHex := strings.Repeat("g", 40)
		p := filepath.Join(t.TempDir(), "badhex.txt")
		require.NoError(t, os.WriteFile(p, []byte("\n"+badHex+"\n"), 0o600))

		_, err := LoadExcludedCommitsFile(p)
		require.Error(t, err)
		require.Contains(t, err.Error(), "line 2")
	})
}

func TestRepoPathWithExcludedCommits(t *testing.T) {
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

	// Linear history: c1 -> c2 -> c3, plus a side branch cSide merged by cMerge.
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "c1.txt"), []byte("c1-content\n"), 0o600))
	runGit("add", "c1.txt")
	runGit("commit", "-m", "commit c1")
	c1 := runGit("rev-parse", "HEAD")

	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "c2.txt"), []byte("c2-content\n"), 0o600))
	runGit("add", "c2.txt")
	runGit("commit", "-m", "commit c2")
	c2 := runGit("rev-parse", "HEAD")

	// Side branch off c2
	runGit("checkout", "-b", "side")
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "side.txt"), []byte("side-content\n"), 0o600))
	runGit("add", "side.txt")
	runGit("commit", "-m", "commit side")
	cSide := runGit("rev-parse", "HEAD")

	// Back to default branch, add c3, then merge side
	runGit("checkout", "-")
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "c3.txt"), []byte("c3-content\n"), 0o600))
	runGit("add", "c3.txt")
	runGit("commit", "-m", "commit c3")
	c3 := runGit("rev-parse", "HEAD")

	runGit("merge", "--no-ff", "side", "-m", "merge side")
	cMerge := runGit("rev-parse", "HEAD")

	unknownOID := strings.Repeat("f", 40)

	collectCommits := func(t *testing.T, lowMem bool, head, base string, excluded map[string]struct{}) map[string]bool {
		t.Helper()
		var opts []Option
		if lowMem {
			opts = append(opts, UseLowMemoryScan())
		}
		p := NewParser(opts...)
		diffChan, err := p.RepoPathWithExcludedCommits(context.Background(), repoDir, head, base, nil, false, excluded)
		require.NoError(t, err)
		seen := make(map[string]bool)
		for d := range diffChan {
			seen[d.Commit.Hash] = true
		}
		return seen
	}

	for _, lowMem := range []bool{false, true} {
		mode := "standard"
		if lowMem {
			mode = "low-memory"
		}

		t.Run(mode+"/exclude middle commit preserves ancestors and descendants", func(t *testing.T) {
			excluded := map[string]struct{}{
				c2:         {},
				unknownOID: {},
			}
			got := collectCommits(t, lowMem, "HEAD", "", excluded)
			require.True(t, got[c1], "ancestor c1 must still be scanned")
			require.False(t, got[c2], "excluded c2 must be skipped")
			require.True(t, got[c3], "descendant c3 must still be scanned")
			require.True(t, got[cSide], "branch commit cSide must still be scanned")
		})

		t.Run(mode+"/exclude merge commit preserves unskipped parents", func(t *testing.T) {
			excluded := map[string]struct{}{
				cMerge: {},
			}
			got := collectCommits(t, lowMem, "HEAD", c1, excluded)
			require.False(t, got[cMerge], "excluded merge commit must be skipped")
			require.False(t, got[c1], "base commit c1 must be excluded by range")
			require.True(t, got[c2], "parent/ancestor c2 in range must be scanned")
			require.True(t, got[c3], "parent c3 must be scanned")
			require.True(t, got[cSide], "parent cSide must be scanned")
		})

		t.Run(mode+"/exclude all commits in range emits zero diffs", func(t *testing.T) {
			excluded := map[string]struct{}{
				c1: {}, c2: {}, c3: {}, cSide: {}, cMerge: {},
			}
			got := collectCommits(t, lowMem, "HEAD", "", excluded)
			require.Empty(t, got)
		})
	}
}

func TestRepoPathWithExcludedCommitsSHA256(t *testing.T) {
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

	initCmd := exec.Command("git", "init", "--object-format=sha256")
	initCmd.Dir = repoDir
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Skipf("git does not support --object-format=sha256: %s", string(out))
	}
	runGit("config", "user.email", "tester@example.com")
	runGit("config", "user.name", "Tester")

	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("a\n"), 0o600))
	runGit("add", "a.txt")
	runGit("commit", "-m", "sha256 c1")
	c1 := runGit("rev-parse", "HEAD")
	require.Len(t, c1, 64)

	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "b.txt"), []byte("b\n"), 0o600))
	runGit("add", "b.txt")
	runGit("commit", "-m", "sha256 c2")
	c2 := runGit("rev-parse", "HEAD")
	require.Len(t, c2, 64)

	for _, lowMem := range []bool{false, true} {
		mode := "standard"
		if lowMem {
			mode = "low-memory"
		}
		t.Run(mode, func(t *testing.T) {
			var opts []Option
			if lowMem {
				opts = append(opts, UseLowMemoryScan())
			}
			p := NewParser(opts...)
			diffChan, err := p.RepoPathWithExcludedCommits(context.Background(), repoDir, "HEAD", "", nil, false, map[string]struct{}{c1: {}})
			require.NoError(t, err)
			seen := make(map[string]bool)
			for d := range diffChan {
				seen[d.Commit.Hash] = true
			}
			require.False(t, seen[c1], "excluded SHA-256 commit c1 must be skipped")
			require.True(t, seen[c2], "non-excluded SHA-256 commit c2 must be scanned")
		})
	}
}
