package filesystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"

	trContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/handlers"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sourcestest"
)

// TestResumptionInChunksAfterRestart guards against a regression where a
// filesystem scan restarts from the beginning after the scanner process is
// restarted (for example by a version rollout).
//
// This exercises the legacy ENUMERATE_AND_SCAN path (Chunks), and it restores
// the resume point the same way the scanner does after reclaiming an
// in-progress job: by assigning the encoded resume info to the top-level
// Progress.EncodedResumeInfo string, WITHOUT calling SetEncodedResumeInfoFor.
//
// Both of those details matter, and are why the other resumption tests in this
// package do not catch the bug:
//
//   - They call ChunkUnit, which walks straight into scanDir. Chunks first runs
//     s.SetProgressComplete(i, len(s.paths), "...", "") for each path, and
//     SetProgressComplete unconditionally overwrites EncodedResumeInfo with its
//     (empty) fourth argument.
//   - They set the resume point via SetEncodedResumeInfoFor, which hydrates the
//     internal encodedResumeInfoByID map. Once that map is non-nil, the empty
//     SetProgressComplete write no longer matters, because GetEncodedResumeInfoFor
//     reads the map, not the string.
//
// On a freshly started process the map is still nil, so the empty write destroys
// the restored resume point before scanDir ever reads it, and the scan starts
// over from the first (lowest-sorted) entry.
func TestResumptionInChunksAfterRestart(t *testing.T) {
	ctx := trContext.Background()

	// Top-level directories that sort deterministically, mirroring the sorted
	// S3-prefix layout the customer scans.
	rootDir, err := os.MkdirTemp("", "trufflehog-resumption-chunks-test")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(rootDir) })

	dirs := []string{"aaa", "bbb", "ccc", "ddd"}
	filesByDir := make(map[string]string, len(dirs))
	for _, d := range dirs {
		dirPath := filepath.Join(rootDir, d)
		require.NoError(t, os.Mkdir(dirPath, 0755))
		filePath := filepath.Join(dirPath, "file.txt")
		require.NoError(t, os.WriteFile(filePath, []byte("content of "+d), 0644))
		filesByDir[d] = filePath
	}

	conn, err := anypb.New(&sourcespb.Filesystem{Paths: []string{rootDir}})
	require.NoError(t, err)

	s := Source{}
	// concurrency 1 keeps the walk deterministic and isolates this test from the
	// separate out-of-order resume-write behavior of scanDir's worker pool.
	require.NoError(t, s.Init(ctx, "test resumption chunks", 0, 0, true, conn, 1))

	// Simulate a job restored after already scanning through bbb/file.txt.
	// aaa and bbb must be skipped; ccc and ddd must be scanned.
	resumePoint := filesByDir["bbb"]
	encoded, err := json.Marshal(map[string]string{rootDir: resumePoint})
	require.NoError(t, err)
	s.GetProgress().EncodedResumeInfo = string(encoded)

	chunksCh := make(chan *sources.Chunk, len(dirs))
	go func() {
		defer close(chunksCh)
		assert.NoError(t, s.Chunks(ctx, chunksCh))
	}()

	scannedFiles := make(map[string]bool)
	for chunk := range chunksCh {
		scannedFiles[chunk.SourceMetadata.GetFilesystem().GetFile()] = true
	}

	assert.False(t, scannedFiles[filesByDir["aaa"]],
		"aaa/file.txt should have been skipped (before resume point); the scan restarted from the beginning")
	assert.False(t, scannedFiles[filesByDir["bbb"]],
		"bbb/file.txt should have been skipped (the resume point itself)")
	assert.True(t, scannedFiles[filesByDir["ccc"]],
		"ccc/file.txt should have been scanned (after resume point)")
	assert.True(t, scannedFiles[filesByDir["ddd"]],
		"ddd/file.txt should have been scanned (after resume point)")
}

// TestChunkUnitResumesAfterCancel cancels a scan partway and resumes it. Every
// file must be read by one run or the other, and the resume must not start over.
func TestChunkUnitResumesAfterCancel(t *testing.T) {
	testResumesAfterCancel(t, chunkUnitFrom)
}

func TestChunksResumesAfterCancel(t *testing.T) {
	testResumesAfterCancel(t, chunksFrom)
}

func testResumesAfterCancel(
	t *testing.T,
	scan func(t *testing.T, root, resumeInfo string, cancelAt int) (map[string]bool, *Source),
) {
	t.Helper()
	const files = 40
	root := writeNumberedFiles(t, files)

	first, cutOff := scan(t, root, "", 20)
	require.NotEmpty(t, cutOff.GetEncodedResumeInfoFor(root), "the cancelled scan lost its checkpoint")
	second, finished := scan(t, root, cutOff.EncodedResumeInfo, 0)

	assert.Less(t, len(second), files, "the resumed scan started over")
	assertNoneSkipped(t, files, first, second)
	assert.Empty(t, finished.GetEncodedResumeInfoFor(root), "a finished unit clears its checkpoint")
}

// TestChunkUnitRescansDroppedChunk holds one chunk back and then drops it. The
// resumed scan must read that file again.
func TestChunkUnitRescansDroppedChunk(t *testing.T) {
	const files = 40
	errBroken := errors.New("reporter broke")
	for name, tt := range map[string]struct {
		cancels bool
		wantErr error
	}{
		"cancelled":      {cancels: true, wantErr: context.Canceled},
		"reporter error": {wantErr: errBroken},
	} {
		for _, workers := range []int{1, 4} {
			t.Run(fmt.Sprintf("%s, %d workers", name, workers), func(t *testing.T) {
				t.Parallel()
				root := writeNumberedFiles(t, files)
				ctx, cancel := trContext.WithCancel(trContext.Background())
				defer cancel()
				s := newResumedSource(t, root, "", workers)
				reporter := &stoppingReporter{seen: make(map[string]bool), stopAt: 20, stop: func(ctx trContext.Context) error {
					time.Sleep(50 * time.Millisecond) // Time for a worker to wrongly finish the file.
					if tt.cancels {
						cancel()
						return ctx.Err()
					}
					return errBroken
				}}

				require.ErrorIs(t, s.ChunkUnit(ctx, sources.CommonSourceUnit{ID: root}, reporter), tt.wantErr)
				checkpoint := s.GetEncodedResumeInfoFor(root)
				if workers == 1 {
					assert.Equal(t, filepath.Join(root, "f-18.txt"), checkpoint, "f-19.txt is the dropped file")
				}

				second, _ := chunkUnitFrom(t, root, s.EncodedResumeInfo, 0)
				assertNoneSkipped(t, files, reporter.seen, second)
			})
		}
	}
}

// TestChunkUnitFileTimeout checks that one file running out of time does not
// stop the rest of the unit.
func TestChunkUnitFileTimeout(t *testing.T) {
	handlers.SetArchiveMaxTimeout(time.Second)
	t.Cleanup(func() { handlers.SetArchiveMaxTimeout(60 * time.Second) })
	root := writeNumberedFiles(t, 3)
	s := newResumedSource(t, root, "", 1)
	reporter := &stoppingReporter{seen: make(map[string]bool), stopAt: 1, stop: func(ctx trContext.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}}

	require.NoError(t, s.ChunkUnit(trContext.Background(), sources.CommonSourceUnit{ID: root}, reporter))
	assert.Equal(t, map[string]bool{"f-01.txt": true, "f-02.txt": true}, reporter.seen)
}

// TestChunkUnitResumesFromEarlierCheckpoint resumes from a checkpoint written
// out by hand.
func TestChunkUnitResumesFromEarlierCheckpoint(t *testing.T) {
	const files = 20
	root := writeNumberedFiles(t, files)

	scanned, _ := chunkUnitFrom(t, root, fmt.Sprintf(`{%q:%q}`, root, filepath.Join(root, "f-10.txt")), 0)

	for i := range files {
		name := fmt.Sprintf("f-%02d.txt", i)
		assert.Equal(t, i > 10, scanned[name], name)
	}
}

func writeNumberedFiles(t *testing.T, count int) (root string) {
	t.Helper()
	root = t.TempDir()
	for i := range count {
		require.NoError(t, os.WriteFile(filepath.Join(root, fmt.Sprintf("f-%02d.txt", i)), []byte("contents"), 0o600))
	}
	return root
}

func assertNoneSkipped(t *testing.T, files int, first, second map[string]bool) {
	t.Helper()
	for i := range files {
		name := fmt.Sprintf("f-%02d.txt", i)
		assert.True(t, first[name] || second[name], "%s was skipped", name)
	}
}

func newResumedSource(t *testing.T, root, resumeInfo string, workers int) *Source {
	t.Helper()
	conn, err := anypb.New(&sourcespb.Filesystem{Paths: []string{root}})
	require.NoError(t, err)
	s := &Source{}
	require.NoError(t, s.Init(trContext.Background(), "test resume", 0, 0, false, conn, workers))
	s.EncodedResumeInfo = resumeInfo
	return s
}

// chunkUnitFrom scans root on a new source that starts from resumeInfo. It cancels
// the scan after cancelAt files, or never when that is 0, and returns the files read.
func chunkUnitFrom(t *testing.T, root, resumeInfo string, cancelAt int) (map[string]bool, *Source) {
	t.Helper()
	ctx, cancel := trContext.WithCancel(trContext.Background())
	defer cancel()
	// One worker, so the first file is always finished, and saved, before the cancel.
	s := newResumedSource(t, root, resumeInfo, 1)
	reporter := &stoppingReporter{seen: make(map[string]bool), stopAt: cancelAt, stop: func(trContext.Context) error {
		cancel()
		return nil
	}}
	err := s.ChunkUnit(ctx, sources.CommonSourceUnit{ID: root}, reporter)
	if cancelAt == 0 {
		require.NoError(t, err)
	}
	return reporter.seen, s
}

// chunksFrom does the same as chunkUnitFrom through Chunks.
func chunksFrom(t *testing.T, root, resumeInfo string, cancelAt int) (map[string]bool, *Source) {
	t.Helper()
	ctx, cancel := trContext.WithCancel(trContext.Background())
	defer cancel()
	s := newResumedSource(t, root, resumeInfo, 1)
	chunksCh := make(chan *sources.Chunk)
	go func() {
		defer close(chunksCh)
		assert.NoError(t, s.Chunks(ctx, chunksCh))
	}()
	seen := make(map[string]bool)
	for chunk := range chunksCh {
		seen[filepath.Base(chunk.SourceMetadata.GetFilesystem().GetFile())] = true
		if len(seen) == cancelAt {
			cancel()
		}
	}
	return seen, s
}

// stoppingReporter records the files it accepts. It calls stop on chunk number
// stopAt, and drops that chunk if stop returns an error.
type stoppingReporter struct {
	mu     sync.Mutex
	seen   map[string]bool
	calls  int
	stopAt int
	stop   func(trContext.Context) error
}

func (r *stoppingReporter) ChunkOk(ctx trContext.Context, chunk sources.Chunk) error {
	r.mu.Lock()
	r.calls++
	stopNow := r.calls == r.stopAt
	r.mu.Unlock()

	err := ctx.Err()
	if stopNow {
		err = r.stop(ctx)
	}
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen[filepath.Base(chunk.SourceMetadata.GetFilesystem().GetFile())] = true
	return nil
}

func (r *stoppingReporter) ChunkErr(_ trContext.Context, err error) error { return err }

func TestResumePointWaitsForEarlierScans(t *testing.T) {
	ctx := trContext.Background()
	s := Source{}
	root := "/root"
	s.startScan(root, "/root/a.txt")
	s.startScan(root, "/root/b.txt")

	s.finishScan(ctx, root, "/root/b.txt")
	assert.Empty(t, s.GetEncodedResumeInfoFor(root), "a.txt is still running, so the resume point must not move past it")

	s.finishScan(ctx, root, "/root/a.txt")
	assert.Equal(t, "/root/b.txt", s.GetEncodedResumeInfoFor(root))
}

// TestResumePointNotAheadOfRunningFile scans a big file next to a small file
// in a subdirectory. The small file finishes first, but while the big file is
// still being scanned the resume point must not move past it.
func TestResumePointNotAheadOfRunningFile(t *testing.T) {
	ctx := trContext.Background()
	root := t.TempDir()
	bigFile := filepath.Join(root, "a.txt")
	require.NoError(t, os.WriteFile(bigFile, []byte(strings.Repeat("hello world line\n", 1_000_000)), 0644))
	require.NoError(t, os.Mkdir(filepath.Join(root, "b"), 0755))
	smallFile := filepath.Join(root, "b", "x.txt")
	require.NoError(t, os.WriteFile(smallFile, []byte("small"), 0644))

	conn, err := anypb.New(&sourcespb.Filesystem{Paths: []string{root}})
	require.NoError(t, err)
	s := Source{}
	require.NoError(t, s.Init(ctx, "test resume order", 0, 0, false, conn, 2))

	chunksCh := make(chan *sources.Chunk)
	go func() {
		defer close(chunksCh)
		assert.NoError(t, s.Chunks(ctx, chunksCh))
	}()

	// The big file can only finish after its last chunk is read here, so the
	// resume point seen with every other chunk of it was set while it was running.
	var resumeWhileBigFileRuns []string
	for chunk := range chunksCh {
		if chunk.SourceMetadata.GetFilesystem().GetFile() == bigFile {
			resumeWhileBigFileRuns = append(resumeWhileBigFileRuns, s.GetEncodedResumeInfoFor(root))
		}
	}
	require.Greater(t, len(resumeWhileBigFileRuns), 1, "the big file should give more than one chunk")
	resumeWhileBigFileRuns = resumeWhileBigFileRuns[:len(resumeWhileBigFileRuns)-1]
	for _, resumePoint := range resumeWhileBigFileRuns {
		if resumePoint == smallFile {
			t.Fatalf("resume point moved to %s while %s was still being scanned", smallFile, bigFile)
		}
	}
}

// TestResumptionWithSymlinkedDirectory checks that a symlinked directory is
// saved as the symlink path in the root, not as a path in its target, which
// can be outside the root.
func TestResumptionWithSymlinkedDirectory(t *testing.T) {
	ctx := trContext.Background()
	base := t.TempDir()
	root := filepath.Join(base, "root")
	target := filepath.Join(base, "zzz")
	require.NoError(t, os.Mkdir(root, 0755))
	require.NoError(t, os.Mkdir(target, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "a.txt"), []byte("a"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(target, "f.txt"), []byte("f"), 0644))
	require.NoError(t, os.Symlink(target, filepath.Join(root, "link")))

	conn, err := anypb.New(&sourcespb.Filesystem{MaxSymlinkDepth: 2})
	require.NoError(t, err)

	// scanDir is called directly because scanRootPath clears the resume point
	// once the root is done.
	first := Source{}
	require.NoError(t, first.Init(ctx, "test symlink resume", 0, 0, false, conn, 1))
	require.NoError(t, first.scanDir(ctx, &sourcestest.SafeTestReporter{}, root, 0, root))
	resumePoint := first.GetEncodedResumeInfoFor(root)
	assert.Equal(t, filepath.Join(root, "link"), resumePoint)

	// After a restart, only the file added after the symlink is left to scan.
	newFile := filepath.Join(root, "m.txt")
	require.NoError(t, os.WriteFile(newFile, []byte("m"), 0644))
	second := Source{}
	require.NoError(t, second.Init(ctx, "test symlink resume", 0, 0, false, conn, 1))
	second.SetEncodedResumeInfoFor(root, resumePoint)

	reporter := sourcestest.SafeTestReporter{}
	require.NoError(t, second.ChunkUnit(ctx, sources.CommonSourceUnit{ID: root}, &reporter))
	var scanned []string
	for _, chunk := range reporter.Chunks {
		scanned = append(scanned, chunk.SourceMetadata.GetFilesystem().GetFile())
	}
	assert.Equal(t, []string{newFile}, scanned)
}
