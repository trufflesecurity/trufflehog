package gitparse

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	bufferedfilewriter "github.com/trufflesecurity/trufflehog/v3/pkg/writers/buffered_file_writer"
)

// commitAt writes name and commits it with both dates set to date, so the order
// git walks commits in does not depend on how fast the test runs.
func commitAt(t *testing.T, dir, name, content, date string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, dir, "add", name)
	cmd := exec.Command("git", "commit", "--quiet", "-m", name+" at "+date)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}
	return strings.TrimSpace(testGitOutput(t, dir, "rev-parse", "HEAD"))
}

func TestWalkHeadFirst(t *testing.T) {
	dir := t.TempDir()
	runTestGit(t, dir, "init", "--quiet", "--initial-branch=main")
	runTestGit(t, dir, "config", "user.name", "Test User")
	runTestGit(t, dir, "config", "user.email", "test@example.com")
	runTestGit(t, dir, "config", "commit.gpgsign", "false")

	// side's commit is the newest, so a plain --all walk lists it first.
	base := commitAt(t, dir, "a.txt", "one\n", "2026-01-01T00:00:00Z")
	onMain := commitAt(t, dir, "b.txt", "two\n", "2026-01-02T00:00:00Z")
	runTestGit(t, dir, "checkout", "--quiet", "-b", "side", base)
	onSide := commitAt(t, dir, "c.txt", "three\n", "2026-01-03T00:00:00Z")
	runTestGit(t, dir, "checkout", "--quiet", "main")

	ctx := context.Background()
	plainChan, err := NewParser().RepoPath(ctx, dir, "", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	plain := collectDiffs(t, plainChan)
	if commitOf(plain[0]) != onSide {
		t.Fatalf("expected a plain walk to start at the side branch's commit, got %s", commitOf(plain[0]))
	}

	for name, lowMemory := range map[string]bool{"single git log": false, "low memory": true} {
		t.Run(name, func(t *testing.T) {
			parser := NewParser()
			parser.headFirst, parser.lowMemoryScan = true, lowMemory
			gotChan, err := parser.RepoPath(ctx, dir, "", "", nil, false)
			if err != nil {
				t.Fatal(err)
			}
			got := collectDiffs(t, gotChan)

			var commits []string
			for _, d := range got {
				commits = append(commits, commitOf(d))
			}
			if want := []string{onMain, base, onSide}; !slices.Equal(commits, want) {
				t.Fatalf("commits in order %v, want %v", commits, want)
			}

			slices.Sort(got)
			sortedPlain := slices.Clone(plain)
			slices.Sort(sortedPlain)
			if !slices.Equal(got, sortedPlain) {
				t.Fatalf("HEAD first produced different diffs from a plain walk")
			}
		})
	}
}

func TestWalkHeadFirstEmptyRepo(t *testing.T) {
	dir := t.TempDir()
	runTestGit(t, dir, "init", "--quiet")

	// No HEAD commit yet, so the walk falls back to a plain --all.
	parser := NewParser()
	parser.headFirst = true
	diffChan, err := parser.RepoPath(context.Background(), dir, "", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := collectDiffs(t, diffChan); len(got) != 0 {
		t.Fatalf("got %d diffs from an empty repository", len(got))
	}
}

// TestForwardDiffsDiscardsOnCancel checks that diffs dropped because the scan
// stopped do not leave their temp files behind.
func TestForwardDiffsDiscardsOnCancel(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	in := make(chan *Diff, 2)
	for range cap(in) {
		d := newDiff(&Commit{}, withCustomContentWriter(bufferedfilewriter.New(bufferedfilewriter.WithThreshold(1))))
		if err := d.write([]byte("content")); err != nil {
			t.Fatal(err)
		}
		if err := d.finalize(); err != nil {
			t.Fatal(err)
		}
		in <- d
	}
	close(in)
	if files, _ := os.ReadDir(tmp); len(files) != cap(in) {
		t.Fatalf("got %d temp files before the walk, want %d", len(files), cap(in))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if forwardDiffs(ctx, in, make(chan *Diff)) {
		t.Fatal("forwardDiffs reported success after the scan stopped")
	}
	if files, _ := os.ReadDir(tmp); len(files) != 0 {
		t.Fatalf("%d temp files left behind", len(files))
	}
}

// commitOf returns the commit hash from an entry made by collectDiffs.
func commitOf(entry string) string {
	hash, _, _ := strings.Cut(entry, "\x00")
	return hash
}
