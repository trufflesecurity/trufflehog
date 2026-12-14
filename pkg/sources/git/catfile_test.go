package git

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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

	// Once git has failed, later requests fail at once instead of retrying.
	_, err = b.open(strings.Repeat("2", 40))
	assert.ErrorIs(t, err, errBlobUnavailable)
	assert.True(t, b.broken)

	assert.Error(t, b.close(), "git exits with an error outside a repository")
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
