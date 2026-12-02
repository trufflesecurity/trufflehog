package handlers

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
	"github.com/trufflesecurity/trufflehog/v3/pkg/iobuf"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// unseekableFileReader returns a fileReader over data that is not seekable,
// so it holds a pooled buffer until it is closed.
func unseekableFileReader(t *testing.T, data []byte) fileReader {
	t.Helper()
	rdr, err := newFileReader(context.Background(), struct{ io.Reader }{bytes.NewReader(data)})
	require.NoError(t, err)
	return rdr
}

// isClosed reports whether rdr was closed. Call it only once nothing else
// reads rdr.
func isClosed(rdr fileReader) bool {
	_, err := rdr.Seek(0, io.SeekStart)
	return errors.Is(err, iobuf.ErrClosed)
}

func drain(ch <-chan DataOrErr) {
	for range ch {
	}
}

func TestHandlersCloseTheirReader(t *testing.T) {
	deb, err := os.ReadFile("testdata/test.deb")
	require.NoError(t, err)
	rpm, err := os.ReadFile("testdata/test.rpm")
	require.NoError(t, err)

	tests := []struct {
		name    string
		handler FileHandler
		data    []byte
	}{
		{name: "default", handler: newDefaultHandler(defaultHandlerType), data: []byte("some text\n")},
		{name: "archive", handler: newArchiveHandler(), data: makeNonAPKZip(t)},
		{name: "ar", handler: newARHandler(), data: deb},
		{name: "rpm", handler: newRPMHandler(), data: rpm},
		{name: "apk", handler: newAPKHandler(), data: makeAPKZip(t, nil)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rdr := unseekableFileReader(t, tt.data)
			drain(tt.handler.HandleFile(context.Background(), rdr))
			assert.True(t, isClosed(rdr), "the handler did not close its reader")
		})
	}
}

func TestSkippedArchiveHandlersCloseTheirReader(t *testing.T) {
	feature.ForceSkipArchives.Store(true)
	defer feature.ForceSkipArchives.Store(false)

	handlers := map[string]FileHandler{
		"archive": newArchiveHandler(),
		"ar":      newARHandler(),
		"rpm":     newRPMHandler(),
	}
	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			rdr := unseekableFileReader(t, makeNonAPKZip(t))
			drain(handler.HandleFile(context.Background(), rdr))
			assert.True(t, isClosed(rdr), "the handler did not close its reader")
		})
	}
}

// TestHandlerWaitsForChunkReaderBeforeClosing stops a file while its chunk
// reader is still running. The handler must not close its reader, or its
// channel, until the chunk reader has stopped.
func TestHandlerWaitsForChunkReaderBeforeClosing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	running := make(chan struct{})
	release := make(chan struct{})
	// Hands over a chunk only after the cancel, so the handler fails to pass
	// it on and returns early, then keeps running until released, like
	// readInChunks blocked in a read.
	chunkReader := func(ctx context.Context, _ io.Reader) <-chan sources.ChunkResult {
		ch := make(chan sources.ChunkResult, 1)
		go func() {
			defer close(ch)
			<-ctx.Done()
			ch <- sources.NewChunkResult([]byte("data"), 4)
			close(running)
			<-release
		}()
		return ch
	}
	handler := newDefaultHandler(defaultHandlerType, withChunkReader(chunkReader))
	rdr := unseekableFileReader(t, []byte("some text\n"))

	done := make(chan struct{})
	go func() {
		drain(handler.HandleFile(ctx, rdr))
		close(done)
	}()
	cancel()
	<-running

	select {
	case <-done:
		t.Fatal("the handler finished while its chunk reader was still running")
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	<-done
	assert.True(t, isClosed(rdr), "the handler did not close its reader")
}
