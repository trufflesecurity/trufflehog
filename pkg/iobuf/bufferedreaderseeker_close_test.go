package iobuf

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBufferedReadSeekerCloseTwice(t *testing.T) {
	// Not seekable, with a tiny threshold, so the reader holds both a pooled
	// buffer and a temp file.
	br := NewBufferedReaderSeeker(struct{ io.Reader }{strings.NewReader(strings.Repeat("x", 64))})
	br.threshold = 8
	_, err := br.Read(make([]byte, 16))
	require.NoError(t, err)
	require.NotNil(t, br.tempFile)

	require.NoError(t, br.Close())
	assert.Nil(t, br.buf, "the buffer is still held, so a second Close would return it to the pool again")
	assert.NoError(t, br.Close(), "a second Close must not fail removing the temp file again")
}

func TestBufferedReadSeekerReadAfterClose(t *testing.T) {
	br := NewBufferedReaderSeeker(struct{ io.Reader }{strings.NewReader("test data")})
	require.NoError(t, br.Close())

	_, err := br.Read(make([]byte, 4))
	assert.ErrorIs(t, err, ErrClosed)
	_, err = br.Seek(0, io.SeekStart)
	assert.ErrorIs(t, err, ErrClosed)
}
