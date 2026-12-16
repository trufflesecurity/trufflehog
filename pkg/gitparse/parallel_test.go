package gitparse

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

// TestParallelLogMatchesSingleProcess checks that running several `git log` at
// once hands on the same diffs, in the same order, as one `git log`. Order matters
// because the scan finds commit boundaries by watching the hash change.
func TestParallelLogMatchesSingleProcess(t *testing.T) {
	repo := testRepoRoot(t)
	ctx := context.Background()

	single := NewParser()
	singleChan, err := single.RepoPath(ctx, repo, "", "", nil, false)
	if err != nil {
		t.Fatalf("single-process RepoPath: %v", err)
	}
	want := collectDiffs(t, singleChan)
	if len(want) == 0 {
		t.Fatal("single-process scan produced no diffs")
	}

	for _, workers := range []int{2, 4, 8} {
		for _, groupSize := range []int{1, 7, 500} {
			parallel := NewParser(UseParallelLog(workers, groupSize))
			gotChan, err := parallel.RepoPath(ctx, repo, "", "", nil, false)
			if err != nil {
				t.Fatalf("workers %d, group size %d: RepoPath: %v", workers, groupSize, err)
			}
			got := collectDiffs(t, gotChan)

			if len(got) != len(want) {
				t.Fatalf("workers %d, group size %d: got %d diffs, want %d", workers, groupSize, len(got), len(want))
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("workers %d, group size %d: diff %d differs\n got: %q\nwant: %q",
						workers, groupSize, i, got[i], want[i])
				}
			}
		}
	}
}

// TestParallelLogAbandonedByConsumer stops reading after one diff, the way the
// scan loop does at max depth. Draining must still finish while later groups are
// in flight.
func TestParallelLogAbandonedByConsumer(t *testing.T) {
	repo := testRepoRoot(t)
	ctx, cancel := context.WithCancel(context.Background())

	parser := NewParser(UseParallelLog(4, 2))
	diffChan, err := parser.RepoPath(ctx, repo, "", "", nil, false)
	if err != nil {
		t.Fatalf("RepoPath: %v", err)
	}

	if _, ok := <-diffChan; !ok {
		t.Fatal("expected at least one diff")
	}
	cancel()

	// If this hangs the test times out, which is the failure we are looking for.
	for range diffChan { //nolint:revive // draining
	}
}

// newBudgetTestRepo makes a small history whose diffs range from a few bytes
// to well over a tiny buffer budget.
func newBudgetTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runTestGit(t, dir, "init", "--quiet")
	runTestGit(t, dir, "config", "user.name", "Test User")
	runTestGit(t, dir, "config", "user.email", "test@example.com")
	runTestGit(t, dir, "config", "commit.gpgsign", "false")
	for i := 0; i < 30; i++ {
		name := fmt.Sprintf("file%d.txt", i%4)
		content := strings.Repeat(fmt.Sprintf("commit %d line\n", i), 1+(i*37)%400)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		runTestGit(t, dir, "add", name)
		runTestGit(t, dir, "commit", "--quiet", "-m", fmt.Sprintf("commit %d", i))
	}
	return dir
}

// TestParallelLogSmallBudget checks that a byte budget smaller than the diffs
// still hands on every diff, in order.
func TestParallelLogSmallBudget(t *testing.T) {
	repo := newBudgetTestRepo(t)
	ctx := context.Background()

	singleChan, err := NewParser().RepoPath(ctx, repo, "", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	want := collectDiffs(t, singleChan)

	for _, budget := range []int64{1, 4096} {
		parser := NewParser(UseParallelLog(3, 2))
		parser.bufferBytes = budget
		gotChan, err := parser.RepoPath(ctx, repo, "", "", nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := collectDiffs(t, gotChan); !slices.Equal(got, want) {
			t.Fatalf("budget %d: got %d diffs that differ from the %d of a single git log", budget, len(got), len(want))
		}
	}
}

// TestParallelLogSmallBudgetAbandoned stops reading early while groups wait on
// their budget. Draining must still finish.
func TestParallelLogSmallBudgetAbandoned(t *testing.T) {
	repo := newBudgetTestRepo(t)
	ctx, cancel := context.WithCancel(context.Background())

	parser := NewParser(UseParallelLog(3, 2))
	parser.bufferBytes = 1
	diffChan, err := parser.RepoPath(ctx, repo, "", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := <-diffChan; !ok {
		t.Fatal("expected at least one diff")
	}
	cancel()

	// If this hangs the test times out, which is the failure we are looking for.
	for range diffChan { //nolint:revive // draining
	}
}
