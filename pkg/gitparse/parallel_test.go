package gitparse

import (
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
