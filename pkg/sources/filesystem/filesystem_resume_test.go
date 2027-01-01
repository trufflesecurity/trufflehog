package filesystem

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"

	trContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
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

func TestResumePointWaitsForEarlierScans(t *testing.T) {
	s := Source{}
	root := "/root"
	s.startScan(root, "/root/a.txt")
	s.startScan(root, "/root/b.txt")

	s.finishScan(root, "/root/b.txt")
	assert.Empty(t, s.GetEncodedResumeInfoFor(root), "a.txt is still running, so the resume point must not move past it")

	s.finishScan(root, "/root/a.txt")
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
	require.NoError(t, first.scanDir(ctx, sources.ChanReporter{Ch: make(chan *sources.Chunk, 10)}, root, 0, root))
	resumePoint := first.GetEncodedResumeInfoFor(root)
	assert.Equal(t, filepath.Join(root, "link"), resumePoint)

	// After a restart, only the file added after the symlink is left to scan.
	newFile := filepath.Join(root, "m.txt")
	require.NoError(t, os.WriteFile(newFile, []byte("m"), 0644))
	second := Source{}
	require.NoError(t, second.Init(ctx, "test symlink resume", 0, 0, false, conn, 1))
	second.SetEncodedResumeInfoFor(root, resumePoint)

	reporter := sourcestest.TestReporter{}
	require.NoError(t, second.ChunkUnit(ctx, sources.CommonSourceUnit{ID: root}, &reporter))
	var scanned []string
	for _, chunk := range reporter.Chunks {
		scanned = append(scanned, chunk.SourceMetadata.GetFilesystem().GetFile())
	}
	assert.Equal(t, []string{newFile}, scanned)
}
