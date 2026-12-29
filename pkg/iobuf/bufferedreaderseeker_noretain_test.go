package iobuf

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBufferedReadSeekerDisableBuffering(t *testing.T) {
	data := "head" + strings.Repeat("x", 64)
	// Not seekable, with a tiny threshold, so keeping the data would spill it to a temp file.
	br := NewBufferedReaderSeeker(struct{ io.Reader }{strings.NewReader(data)})
	br.threshold = 8
	t.Cleanup(func() { _ = br.Close() })

	head := make([]byte, 4)
	_, err := io.ReadFull(br, head)
	require.NoError(t, err)
	_, err = br.Seek(0, io.SeekStart)
	require.NoError(t, err)

	br.DisableBuffering()
	got, err := io.ReadAll(br)
	require.NoError(t, err)
	assert.Equal(t, data, string(got), "data buffered before DisableBuffering is replayed, the rest is read through")
	assert.Nil(t, br.tempFile, "data read after DisableBuffering must not spill to a temp file")
	assert.Equal(t, 4, br.buf.Len(), "data read after DisableBuffering must not be kept in memory")

	_, err = br.Seek(0, io.SeekStart)
	require.NoError(t, err, "data buffered before DisableBuffering can still be seeked to")
	_, err = br.Seek(10, io.SeekStart)
	assert.ErrorIs(t, err, ErrNotRetained)
}

func TestBufferedReadSeekerDisableBufferingReadPastRetained(t *testing.T) {
	br := NewBufferedReaderSeeker(struct{ io.Reader }{strings.NewReader("headtail")})
	t.Cleanup(func() { _ = br.Close() })

	_, err := io.ReadFull(br, make([]byte, 4))
	require.NoError(t, err)
	br.DisableBuffering()
	_, err = io.ReadFull(br, make([]byte, 4))
	require.NoError(t, err)

	_, err = br.Seek(0, io.SeekStart)
	require.NoError(t, err)
	got := make([]byte, 8)
	n, err := br.Read(got)
	require.NoError(t, err)
	assert.Equal(t, "head", string(got[:n]), "a read stops at the end of the retained data")
	_, err = br.Read(got)
	assert.ErrorIs(t, err, ErrNotRetained, "reading on into data that was not kept must fail, not skip it")
}
