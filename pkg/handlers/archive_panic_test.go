package handlers

import (
	"errors"
	"io"
	"io/fs"
	"testing"
	"time"

	"github.com/mholt/archives"

	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

type panicReadCloser struct {
	err error
}

func (p panicReadCloser) Read(_ []byte) (int, error) {
	panic(p.err)
}

func (p panicReadCloser) Close() error { return nil }

type stubFileInfo struct {
	name string
}

func (s stubFileInfo) Name() string       { return s.name }
func (s stubFileInfo) Size() int64        { return 16 }
func (s stubFileInfo) Mode() fs.FileMode  { return 0o600 }
func (s stubFileInfo) ModTime() time.Time { return time.Time{} }
func (s stubFileInfo) IsDir() bool        { return false }
func (s stubFileInfo) Sys() any           { return nil }

type stubFile struct {
	rc   io.ReadCloser
	info fs.FileInfo
}

func (s stubFile) Stat() (fs.FileInfo, error) { return s.info, nil }
func (s stubFile) Read(p []byte) (int, error) { return s.rc.Read(p) }
func (s stubFile) Close() error               { return s.rc.Close() }

func TestExtractorHandlerReturnsRecoveredPanicError(t *testing.T) {
	want := errors.New("boom reading archive member")
	h := newArchiveHandler()
	ch := make(chan DataOrErr, 1)
	fn := h.extractorHandler(ch)

	fi := archives.FileInfo{
		FileInfo: stubFileInfo{name: "sample.txt"},
		Open: func() (fs.File, error) {
			return stubFile{rc: panicReadCloser{err: want}, info: stubFileInfo{name: "sample.txt"}}, nil
		},
	}

	got := fn(logContext.Background(), fi)
	if !errors.Is(got, want) {
		t.Fatalf("expected recovered panic error %v, got %v", want, got)
	}
}
