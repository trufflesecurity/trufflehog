package git

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-git/go-git/v5/plumbing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/handlers"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// errBlobUnavailable means the blob reader could not hand over a blob. Nothing
// has been reported for the file yet, so the caller can read it another way.
var errBlobUnavailable = errors.New("blob not available from git cat-file --batch")

// blobReader reads blobs by name through one long-running `git cat-file --batch`.
// Starting a git process for every binary file is slow, mostly because of git's
// own startup, so this pays that once per repo. It is not safe for concurrent
// use: requests and replies share one pipe and must stay in order.
type blobReader struct {
	ctx    context.Context
	gitDir string

	cmd    *exec.Cmd
	cancel context.CancelFunc
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr lockedBuffer

	// broken is set once the pipe may be out of step with our requests, or git
	// would not start. After that every request fails and callers fall back.
	broken bool
}

// lockedBuffer collects git's stderr. exec writes to it from its own goroutine
// while open may read it, so both take a lock.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// newBlobReader returns a reader for the repository at gitDir. git starts on the
// first request, since most repos have no binary files to read.
func newBlobReader(ctx context.Context, gitDir string) *blobReader {
	return &blobReader{ctx: ctx, gitDir: gitDir}
}

func (b *blobReader) start() error {
	// git gets its own context so close can stop it without ending the scan.
	ctx, cancel := context.WithCancel(b.ctx)
	cmd := exec.CommandContext(ctx, "git", "-C", b.gitDir, "cat-file", "--batch")
	cmd.Stderr = &b.stderr
	cmd.WaitDelay = 5 * time.Second

	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return err
	}
	b.cmd = cmd
	b.cancel = cancel
	b.stdin = stdin
	b.stdout = bufio.NewReaderSize(stdout, 64*1024)
	return nil
}

// blobContent reads one blob's content from the shared pipe. The file handlers
// can keep reading after HandleFile returns early, so reads take a lock and fail
// once finish has closed the reader. Otherwise a late read could take bytes that
// belong to the next blob.
type blobContent struct {
	mu     sync.Mutex
	r      *io.LimitedReader
	closed bool
}

func (c *blobContent) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	return c.r.Read(p)
}

// open asks for one blob and returns a reader over exactly its content. The
// caller must pass that reader to finish before the next open.
func (b *blobReader) open(hash string) (*blobContent, error) {
	if b.broken {
		return nil, errBlobUnavailable
	}
	if b.cmd == nil {
		if err := b.start(); err != nil {
			b.broken = true
			return nil, fmt.Errorf("%w: starting git: %w", errBlobUnavailable, err)
		}
	}
	if _, err := io.WriteString(b.stdin, hash+"\n"); err != nil {
		b.broken = true
		return nil, fmt.Errorf("%w: %w", errBlobUnavailable, err)
	}

	// The reply is "<name> <type> <size>\n" and then the content, or
	// "<name> missing\n" with no content.
	header, err := b.stdout.ReadString('\n')
	if err != nil {
		b.broken = true
		return nil, fmt.Errorf("%w: %w: %s", errBlobUnavailable, err, strings.TrimSpace(b.stderr.String()))
	}
	fields := strings.Fields(header)
	switch {
	case len(fields) == 2 && fields[1] == "missing":
		return nil, fmt.Errorf("%w: %s is missing", errBlobUnavailable, hash)
	case len(fields) != 3:
		b.broken = true
		return nil, fmt.Errorf("%w: unexpected reply %q", errBlobUnavailable, header)
	}
	size, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil {
		b.broken = true
		return nil, fmt.Errorf("%w: unexpected reply %q", errBlobUnavailable, header)
	}

	content := &blobContent{r: &io.LimitedReader{R: b.stdout, N: size}}
	if fields[1] != "blob" {
		_ = b.finish(content)
		return nil, fmt.Errorf("%w: %s is a %s", errBlobUnavailable, hash, fields[1])
	}
	return content, nil
}

// finish closes content, waiting for any read still in progress, then reads
// whatever is left of it and the newline after it, so the next reply starts
// where open expects it.
func (b *blobReader) finish(content *blobContent) error {
	content.mu.Lock()
	content.closed = true
	content.mu.Unlock()

	if _, err := io.Copy(io.Discard, content.r); err != nil {
		b.broken = true
		return err
	}
	if c, err := b.stdout.ReadByte(); err != nil || c != '\n' {
		b.broken = true
		return fmt.Errorf("git cat-file --batch: no newline after content: %w", err)
	}
	return nil
}

// close stops git, if it was started. git exits when it sees stdin close,
// unless it is stuck writing a reply nobody will read, so it is stopped at once
// when the pipe is out of step, and after a short wait otherwise.
func (b *blobReader) close() error {
	if b.cmd == nil {
		return nil
	}
	defer b.cancel()
	_ = b.stdin.Close()
	if b.broken {
		b.cancel()
	}
	stop := time.AfterFunc(5*time.Second, b.cancel)
	defer stop.Stop()
	return b.cmd.Wait()
}

// handleBinaryBlob does what HandleBinary does, but reads the file by blob name
// through blobs instead of starting `git cat-file` for it. When the blob can't be
// read that way it returns an error wrapping errBlobUnavailable, before anything
// is reported.
func handleBinaryBlob(
	ctx context.Context,
	blobs *blobReader,
	reporter sources.ChunkReporter,
	chunkSkel *sources.Chunk,
	commitHash plumbing.Hash,
	blobHash string,
	path string,
	skipArchives bool,
) (err error) {
	fileCtx := context.WithValues(ctx, "commit", commitHash.String()[:7], "path", path)
	fileCtx.Logger().V(3).Info("handling binary file")

	if common.SkipFile(path) {
		fileCtx.Logger().V(4).Info("skipping file", "reason", "ignored file extension")
		return nil
	}

	// Same limit HandleBinary puts on each file.
	const fileTimeout = 60 * time.Second
	handlers.SetArchiveMaxTimeout(fileTimeout)

	content, err := blobs.open(blobHash)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, blobs.finish(content))
	}()

	handleCtx, cancel := context.WithTimeoutCause(fileCtx, fileTimeout, errors.New("binary file timeout"))
	defer cancel()

	return handlers.HandleFile(handleCtx, content, chunkSkel, reporter, handlers.WithSkipArchives(skipArchives))
}
