package git

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

func newCatFileTestRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	runGitForTest(t, repo, nil, "init", "--quiet")
	runGitForTest(t, repo, nil, "config", "user.name", "Test User")
	runGitForTest(t, repo, nil, "config", "user.email", "test@example.com")
	runGitForTest(t, repo, nil, "config", "commit.gpgsign", "false")
	return repo
}

func runGitForTest(t *testing.T, dir string, stdin []byte, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

func TestBlobReader(t *testing.T) {
	repo := newCatFileTestRepo(t)
	writeBlob := func(content []byte) string {
		return runGitForTest(t, repo, content, "hash-object", "-w", "--stdin")
	}

	// Content that ends in newlines, so a reader that loses its place in the
	// stream would show up as wrong bytes in the next read.
	text := []byte("hello\n")
	binary := []byte("\x00\x01binary\x00data\n\n")
	textHash := writeBlob(text)
	binaryHash := writeBlob(binary)
	emptyHash := writeBlob([]byte{})
	runGitForTest(t, repo, nil, "update-index", "--add", "--cacheinfo", "100644,"+binaryHash+",a.bin")
	treeHash := runGitForTest(t, repo, nil, "write-tree")
	missingHash := strings.Repeat("1", len(textHash))

	b := newBlobReader(context.Background(), filepath.Join(repo, ".git"))
	defer func() { assert.NoError(t, b.close()) }()

	// read takes the first n bytes of a blob, or all of it when n is negative,
	// and then lets the reader skip the rest.
	read := func(hash string, n int64) ([]byte, error) {
		content, err := b.open(hash)
		if err != nil {
			return nil, err
		}
		var r io.Reader = content
		if n >= 0 {
			r = io.LimitReader(content, n)
		}
		got, err := io.ReadAll(r)
		require.NoError(t, err)
		require.NoError(t, b.finish(content))
		return got, nil
	}

	got, err := read(binaryHash, -1)
	require.NoError(t, err)
	assert.Equal(t, binary, got)

	got, err = read(binaryHash, 3)
	require.NoError(t, err)
	assert.Equal(t, binary[:3], got)

	got, err = read(textHash, -1)
	require.NoError(t, err)
	assert.Equal(t, text, got, "a partly read blob must not leak into the next one")

	got, err = read(emptyHash, -1)
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = read(missingHash, -1)
	assert.ErrorIs(t, err, errBlobUnavailable)

	_, err = read(treeHash, -1)
	assert.ErrorIs(t, err, errBlobUnavailable)

	got, err = read(textHash, -1)
	require.NoError(t, err, "a missing blob or a tree must not break the reader")
	assert.Equal(t, text, got)
}

func TestBlobReaderNotARepo(t *testing.T) {
	b := newBlobReader(context.Background(), t.TempDir())

	_, err := b.open(strings.Repeat("1", 40))
	assert.ErrorIs(t, err, errBlobUnavailable)

	// git broke before handing over a single blob, so the reader gives up
	// instead of starting a new git for every request.
	_, err = b.open(strings.Repeat("2", 40))
	assert.ErrorIs(t, err, errBlobUnavailable)
	assert.True(t, b.failed)
	assert.NoError(t, b.close())
}

func TestBlobReaderCloseWithoutStart(t *testing.T) {
	assert.NoError(t, newBlobReader(context.Background(), t.TempDir()).close())
}

// TestScanCommitsBinaryFiles checks that binary files reach the scan whole, in
// every commit that changes them.
func TestScanCommitsBinaryFiles(t *testing.T) {
	repo := newCatFileTestRepo(t)
	versions := [][]byte{
		[]byte("\x00\x01first version of the file\x00\n"),
		[]byte("\x00\x02second version, a bit longer\x00\n"),
	}
	commits := make([]string, len(versions))
	for i, content := range versions {
		require.NoError(t, os.WriteFile(filepath.Join(repo, "data.bin"), content, 0o644))
		runGitForTest(t, repo, nil, "add", "data.bin")
		runGitForTest(t, repo, nil, "commit", "--quiet", "-m", "change data.bin")
		commits[i] = runGitForTest(t, repo, nil, "rev-parse", "HEAD")
	}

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

	ctx := context.Background()
	chunks := make(chan *sources.Chunk, 64)
	go func() {
		defer close(chunks)
		assert.NoError(t, g.ScanRepo(ctx, gitRepo, repo, NewScanOptions(), sources.ChanReporter{Ch: chunks}))
	}()

	got := map[string][]byte{}
	for chunk := range chunks {
		meta := chunk.SourceMetadata.GetGit()
		if meta.GetFile() == "data.bin" {
			got[meta.GetCommit()] = append(got[meta.GetCommit()], chunk.Data...)
		}
	}

	for i, commit := range commits {
		assert.Equal(t, versions[i], got[commit], "data.bin in commit %d", i)
	}
}

// writeBigBlob stores a blob larger than the pipe and read buffers, so git is
// still writing it when nobody reads.
func writeBigBlob(t *testing.T, repo string) string {
	t.Helper()
	content := bytes.Repeat([]byte("0123456789abcdef"), 1<<17) // 2 MiB
	return runGitForTest(t, repo, content, "hash-object", "-w", "--stdin")
}

func TestBlobReaderCloseMidBlob(t *testing.T) {
	for _, broken := range []bool{true, false} {
		t.Run(fmt.Sprintf("broken=%v", broken), func(t *testing.T) {
			repo := newCatFileTestRepo(t)
			big := writeBigBlob(t, repo)

			b := newBlobReader(context.Background(), filepath.Join(repo, ".git"))
			_, err := b.open(big)
			require.NoError(t, err)
			// Leave the content unread, as when the pipe falls out of step.
			b.broken = broken

			done := make(chan struct{})
			go func() {
				_ = b.close()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("close hung with a reply left unread")
			}
		})
	}
}

func TestBlobReaderLateRead(t *testing.T) {
	repo := newCatFileTestRepo(t)
	big := writeBigBlob(t, repo)
	text := []byte("next blob\n")
	textHash := runGitForTest(t, repo, text, "hash-object", "-w", "--stdin")

	b := newBlobReader(context.Background(), filepath.Join(repo, ".git"))
	defer func() { assert.NoError(t, b.close()) }()

	content, err := b.open(big)
	require.NoError(t, err)

	// A handler that keeps reading after HandleFile has returned.
	started := make(chan struct{})
	stopped := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		close(started)
		for {
			if _, err := content.Read(buf); err != nil {
				stopped <- err
				return
			}
		}
	}()
	<-started

	require.NoError(t, b.finish(content))
	assert.ErrorIs(t, <-stopped, io.ErrClosedPipe, "reads after finish must fail")

	next, err := b.open(textHash)
	require.NoError(t, err)
	got, err := io.ReadAll(next)
	require.NoError(t, err)
	require.NoError(t, b.finish(next))
	assert.Equal(t, text, got)
}

func TestBlobReaderRestartsAfterBreak(t *testing.T) {
	repo := newCatFileTestRepo(t)
	text := []byte("hello\n")
	textHash := runGitForTest(t, repo, text, "hash-object", "-w", "--stdin")

	b := newBlobReader(context.Background(), filepath.Join(repo, ".git"))
	defer func() { assert.NoError(t, b.close()) }()

	read := func() []byte {
		content, err := b.open(textHash)
		require.NoError(t, err)
		got, err := io.ReadAll(content)
		require.NoError(t, err)
		require.NoError(t, b.finish(content))
		return got
	}
	assert.Equal(t, text, read())

	// As when a read failed partway through a blob.
	first := b.cmd
	b.broken = true
	assert.Equal(t, text, read())
	assert.NotSame(t, first, b.cmd, "a new git serves the request")
}

type failingReporter struct{}

func (failingReporter) ChunkOk(context.Context, sources.Chunk) error { return errors.New("stop") }
func (failingReporter) ChunkErr(context.Context, error) error        { return nil }

type collectingReporter struct{ data []byte }

func (c *collectingReporter) ChunkOk(_ context.Context, chunk sources.Chunk) error {
	c.data = append(c.data, chunk.Data...)
	return nil
}
func (*collectingReporter) ChunkErr(context.Context, error) error { return nil }

// TestHandleBinaryBlobEarlyReturn makes HandleFile return while its handler is
// still reading a large blob, then reads a small one. The small one must come
// back whole, through the same git.
func TestHandleBinaryBlobEarlyReturn(t *testing.T) {
	repo := newCatFileTestRepo(t)
	var big bytes.Buffer
	for i := 0; big.Len() < 8<<20; i++ {
		fmt.Fprintf(&big, "line %d of the big file\n", i)
	}
	bigHash := runGitForTest(t, repo, big.Bytes(), "hash-object", "-w", "--stdin")
	small := []byte("small file content\nsecond line\n")
	smallHash := runGitForTest(t, repo, small, "hash-object", "-w", "--stdin")

	ctx := context.Background()
	b := newBlobReader(ctx, filepath.Join(repo, ".git"))
	defer func() { assert.NoError(t, b.close()) }()

	for i := 0; i < 10; i++ {
		err := handleBinaryBlob(ctx, b, failingReporter{}, &sources.Chunk{}, plumbing.ZeroHash, bigHash, "big.dat", false)
		require.Error(t, err)
		require.NotErrorIs(t, err, errBlobUnavailable)

		got := &collectingReporter{}
		err = handleBinaryBlob(ctx, b, got, &sources.Chunk{}, plumbing.ZeroHash, smallHash, "small.dat", false)
		require.NoError(t, err, "round %d", i)
		require.Equal(t, small, got.data, "round %d", i)
	}
}

// TestHandleBinaryBlobStalledGit uses a git that never answers. The file must
// give up at the deadline instead of waiting forever.
func TestHandleBinaryBlobStalledGit(t *testing.T) {
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nexec sleep 600\n"), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	defer func(old time.Duration) { binaryFileTimeout = old }(binaryFileTimeout)
	binaryFileTimeout = time.Second

	ctx := context.Background()
	b := newBlobReader(ctx, t.TempDir())
	done := make(chan error, 1)
	go func() {
		done <- handleBinaryBlob(ctx, b, &collectingReporter{}, &sources.Chunk{}, plumbing.ZeroHash, strings.Repeat("1", 40), "x.bin", false)
	}()
	select {
	case err := <-done:
		assert.ErrorIs(t, err, errBlobUnavailable)
	case <-time.After(20 * time.Second):
		t.Fatal("still waiting on git long after the deadline")
	}
	// git was killed at the deadline, so close reports that.
	assert.Error(t, b.close())
}

type slowReporter struct{ delay time.Duration }

func (r slowReporter) ChunkOk(context.Context, sources.Chunk) error {
	time.Sleep(r.delay)
	return nil
}
func (slowReporter) ChunkErr(context.Context, error) error { return nil }

// TestHandleBinaryBlobTimeoutRestarts times out the first blob a git serves.
// The next file must get a new git rather than turn the reader off.
func TestHandleBinaryBlobTimeoutRestarts(t *testing.T) {
	repo := newCatFileTestRepo(t)
	big := writeBigBlob(t, repo)
	small := []byte("small file\n")
	smallHash := runGitForTest(t, repo, small, "hash-object", "-w", "--stdin")

	ctx := context.Background()
	b := newBlobReader(ctx, filepath.Join(repo, ".git"))
	defer func() { _ = b.close() }()

	defer func(old time.Duration) { binaryFileTimeout = old }(binaryFileTimeout)
	binaryFileTimeout = 300 * time.Millisecond
	err := handleBinaryBlob(ctx, b, slowReporter{delay: 1500 * time.Millisecond}, &sources.Chunk{}, plumbing.ZeroHash, big, "big.dat", false)
	require.Error(t, err, "the big file runs past its deadline")
	stopped := b.cmd

	binaryFileTimeout = time.Minute
	got := &collectingReporter{}
	require.NoError(t, handleBinaryBlob(ctx, b, got, &sources.Chunk{}, plumbing.ZeroHash, smallHash, "small.dat", false))
	assert.Equal(t, small, got.data)
	assert.False(t, b.failed)
	assert.NotSame(t, stopped, b.cmd, "a new git serves the next file")
}

// TestBlobReaderNoNewGitAfterStop checks that once a file's deadline has
// stopped its git, the rest of that file does not start another one, which
// nothing would then stop. The next file does.
func TestBlobReaderNoNewGitAfterStop(t *testing.T) {
	repo := newCatFileTestRepo(t)
	text := []byte("hello\n")
	textHash := runGitForTest(t, repo, text, "hash-object", "-w", "--stdin")

	b := newBlobReader(context.Background(), filepath.Join(repo, ".git"))
	defer func() { _ = b.close() }()

	read := func() []byte {
		t.Helper()
		content, err := b.open(textHash)
		require.NoError(t, err)
		got, err := io.ReadAll(content)
		require.NoError(t, err)
		require.NoError(t, b.finish(content))
		return got
	}
	// A git that has already served a file.
	assert.Equal(t, text, read())
	stopGit, err := b.ready()
	require.NoError(t, err)
	first := b.cmd

	// What the deadline does.
	b.stopped.Store(true)
	stopGit()

	_, err = b.request(textHash)
	assert.ErrorIs(t, err, errBlobUnavailable)
	assert.Same(t, first, b.cmd, "no new git within the stopped file")

	assert.Equal(t, text, read(), "the next file starts a new git")
	assert.NotSame(t, first, b.cmd)
}
