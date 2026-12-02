package handlers

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// stallingReader serves head, then blocks its next Read until release is
// closed, and then serves tail. It is not seekable, so HandleFile buffers it.
type stallingReader struct {
	head, tail *strings.Reader
	stalled    chan struct{}
	release    chan struct{}
	resumed    chan struct{}
	once       sync.Once
}

func (r *stallingReader) Read(p []byte) (int, error) {
	if r.head.Len() > 0 {
		return r.head.Read(p)
	}
	r.once.Do(func() {
		close(r.stalled)
		<-r.release
		close(r.resumed)
	})
	return r.tail.Read(p)
}

// TestHandleFileReturnsWhileReadIsStalled cancels HandleFile while its
// handler is blocked reading the file. HandleFile must return without waiting
// for that read, and the read that ends afterward must not touch a buffer
// already back in the pool, which the race detector checks.
func TestHandleFileReturnsWhileReadIsStalled(t *testing.T) {
	r := &stallingReader{
		// More than the MIME sniff reads, so the stall happens in the handler.
		head:    strings.NewReader(strings.Repeat("some text line\n", 1000)),
		tail:    strings.NewReader("the rest of the file\n"),
		stalled: make(chan struct{}),
		release: make(chan struct{}),
		resumed: make(chan struct{}),
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reporter := sources.ChanReporter{Ch: make(chan *sources.Chunk, 100)}

	errCh := make(chan error, 1)
	go func() { errCh <- HandleFile(ctx, r, &sources.Chunk{}, reporter) }()

	<-r.stalled
	cancel()
	select {
	case err := <-errCh:
		assert.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("HandleFile waited for a stalled read")
	}

	close(r.release)
	<-r.resumed
}
