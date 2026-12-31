package gitparse

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"
)

// stubWriter is a minimal contentWriter (see the interface's own doc comment:
// "different content storage strategies ... providing a unified way to
// interact with different content types") whose ReadCloser deliberately
// returns a reader that performs short reads. That is completely legal under
// the io.Reader contract (https://pkg.go.dev/io#Reader) and is what a raw
// *os.File-backed reader - exactly what bufferedfilewriter.BufferedFileWriter
// hands back once a diff spills to disk - is free to do.
type stubWriter struct{ data []byte }

func (w *stubWriter) Write(p []byte) (int, error) { w.data = append(w.data, p...); return len(p), nil }
func (w *stubWriter) CloseForWriting() error      { return nil }
func (w *stubWriter) Len() int                    { return len(w.data) }
func (w *stubWriter) String() (string, error)     { return string(w.data), nil }
func (w *stubWriter) ReadCloser() (io.ReadCloser, error) {
	return io.NopCloser(iotest.OneByteReader(bytes.NewReader(w.data))), nil
}

// TestDiffReadCloser_ReadFullReadsEntireContent is a regression test for a bug
// in (*git.Git).ScanStaged's chunkData closure (pkg/sources/git/git.go:1360).
// That code used to do a single "reader.Read(data)" call, unlike its sibling
// in ScanCommits (git.go:1082), which reads the identical shape of content
// with io.ReadFull. A single Read call is never guaranteed by the io.Reader
// contract to fill the caller's buffer, so the old ScanStaged code could
// silently hand detectors a truncated chunk - losing a secret in the dropped
// tail - any time the diff's contentWriter handed back a reader that didn't
// fill the buffer in one call (e.g. the *os.File-backed reader
// bufferedfilewriter.BufferedFileWriter uses once a diff spills to disk).
//
// This test reproduces that failure mode against a real, unmodified
// *Diff/contentWriter fitted with a reader that legitimately short-reads, and
// pins the fix: io.ReadFull must be used to read the full diff regardless of
// how many Read calls the underlying reader needs.
func TestDiffReadCloser_ReadFullReadsEntireContent(t *testing.T) {
	want := []byte("leaked secret: AKIAABCDEFGHIJKLMNOP and some trailing diff content")

	w := &stubWriter{}
	if _, err := w.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}
	diff := newDiff(&Commit{}, withCustomContentWriter(w))

	reader, err := diff.ReadCloser()
	if err != nil {
		t.Fatalf("ReadCloser: %v", err)
	}
	defer reader.Close()

	got := make([]byte, diff.Len())
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("diff content was truncated: got %q, want %q", got, want)
	}
}
