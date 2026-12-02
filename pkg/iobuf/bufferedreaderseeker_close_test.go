package iobuf

import (
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// blockingReader is a non-seekable reader whose first Read blocks until
// release is closed, so a test can call Close while that Read is in progress.
type blockingReader struct {
	data    *strings.Reader
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newBlockingReader(data string) *blockingReader {
	return &blockingReader{
		data:    strings.NewReader(data),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (r *blockingReader) Read(p []byte) (int, error) {
	r.once.Do(func() {
		close(r.entered)
		<-r.release
	})
	return r.data.Read(p)
}

type readResult struct {
	n   int
	err error
}

func TestBufferedReadSeekerCloseDuringRead(t *testing.T) {
	r := newBlockingReader("test data")
	br := NewBufferedReaderSeeker(r)

	done := make(chan readResult, 1)
	go func() {
		n, err := br.Read(make([]byte, 4))
		done <- readResult{n, err}
	}()
	<-r.entered

	// Close must not wait for the read, and must not hand the buffer back to
	// the pool while the read can still write to it.
	require.NoError(t, br.Close())
	br.mu.Lock()
	assert.NotNil(t, br.buf, "the buffer was freed while a read was still using it")
	br.mu.Unlock()

	close(r.release)
	res := <-done
	assert.NoError(t, res.err)
	assert.Equal(t, 4, res.n)
	assert.Nil(t, br.buf, "the buffer was not freed when the read ended")

	_, err := br.Read(make([]byte, 4))
	assert.ErrorIs(t, err, ErrClosed)
	_, err = br.Seek(0, io.SeekStart)
	assert.ErrorIs(t, err, ErrClosed)
}

func TestBufferedReadSeekerCloseDuringReadRemovesTempFileAfter(t *testing.T) {
	r := newBlockingReader(strings.Repeat("x", 64))
	br := NewBufferedReaderSeeker(r)
	// A tiny threshold makes the first write spill to a temp file.
	br.threshold = 8

	// Fill the buffer past the threshold before the blocking read, so the
	// temp file exists when Close runs.
	close(r.release)
	_, err := br.Read(make([]byte, 16))
	require.NoError(t, err)
	require.NotNil(t, br.tempFile)
	name := br.tempFileName

	r2 := newBlockingReader(strings.Repeat("y", 64))
	br.reader = r2
	done := make(chan readResult, 1)
	go func() {
		n, err := br.Read(make([]byte, 16))
		done <- readResult{n, err}
	}()
	<-r2.entered

	require.NoError(t, br.Close())
	_, statErr := os.Stat(name)
	assert.NoError(t, statErr, "the temp file was removed while a read was still using it")

	close(r2.release)
	res := <-done
	assert.NoError(t, res.err)
	_, statErr = os.Stat(name)
	assert.True(t, errors.Is(statErr, os.ErrNotExist), "the temp file was not removed when the read ended")
}

func TestBufferedReadSeekerCloseTwice(t *testing.T) {
	br := NewBufferedReaderSeeker(newBlockingReader("test data"))
	require.NoError(t, br.Close())
	assert.Nil(t, br.buf)
	assert.NoError(t, br.Close())
}
