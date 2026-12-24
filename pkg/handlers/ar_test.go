package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"pault.ag/go/debian/deb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

func TestHandleARFile(t *testing.T) {
	file, err := os.Open("testdata/test.deb")
	assert.Nil(t, err)
	defer func() { _ = file.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	rdr, err := newFileReader(ctx, file)
	assert.NoError(t, err)

	handler := newARHandler()
	dataOrErrChan := handler.HandleFile(context.AddLogger(ctx), rdr)
	assert.NoError(t, err)

	wantChunkCount := 181
	count := 0
	for range dataOrErrChan {
		count++
	}

	assert.Equal(t, wantChunkCount, count)
}

// arHeaderSize is the size of the header in front of every ar member.
const arHeaderSize = 60

func appendARMember(t *testing.T, ar *bytes.Buffer, name string, data []byte) {
	t.Helper()

	_, err := fmt.Fprintf(ar, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, 0, 0, 0, "100644", len(data))
	require.NoError(t, err)
	ar.Write(data)
	if len(data)%2 != 0 {
		ar.WriteByte('\n')
	}
}

// tarGzWithFile returns a .tar.gz that holds one file with the given content.
func tarGzWithFile(t *testing.T, content string) []byte {
	t.Helper()

	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "etc/app.conf", Mode: 0o600, Size: int64(len(content))}))
	_, err := tw.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return tgz.Bytes()
}

// handleAR returns everything the AR handler emits for the file.
func handleAR(t *testing.T, ar *bytes.Buffer) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	rdr, err := newFileReader(ctx, ar)
	require.NoError(t, err)

	var got bytes.Buffer
	for dataOrErr := range newARHandler().HandleFile(context.AddLogger(ctx), rdr) {
		require.NoError(t, dataOrErr.Err)
		got.Write(dataOrErr.Data)
	}
	return got.String()
}

func TestHandleARFile_NestedArchive(t *testing.T) {
	const marker = "marker-inside-nested-archive"

	var ar bytes.Buffer
	ar.WriteString("!<arch>\n")
	appendARMember(t, &ar, "data.tar.gz", tarGzWithFile(t, "value = "+marker+"\n"))

	assert.Contains(t, handleAR(t, &ar), marker)
}

func TestHandleARFile_SkipsMemberOverMaxSize(t *testing.T) {
	const (
		tooLarge = "marker-in-the-large-member"
		inLimit  = "marker-in-the-small-member"
	)
	large := tarGzWithFile(t, tooLarge)

	originalMaxSize := maxSize
	SetArchiveMaxSize(len(large) - 1)
	t.Cleanup(func() { SetArchiveMaxSize(originalMaxSize) })

	var ar bytes.Buffer
	ar.WriteString("!<arch>\n")
	appendARMember(t, &ar, "data.tar.gz", large)
	appendARMember(t, &ar, "app.conf", []byte(inLimit))

	got := handleAR(t, &ar)
	assert.NotContains(t, got, tooLarge)
	assert.Contains(t, got, inLimit)
}

// panicReaderAt panics when the byte at offset is read. It stands in for an
// archive library that panics on a malformed member.
type panicReaderAt struct {
	*bytes.Reader
	offset int64
}

func (r panicReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off <= r.offset && r.offset < off+int64(len(p)) {
		panic("malformed member")
	}
	return r.Reader.ReadAt(p, off)
}

func TestProcessARFiles_PanicSkipsOnlyThatMember(t *testing.T) {
	const marker = "marker-after-the-panic"

	var ar bytes.Buffer
	ar.WriteString("!<arch>\n")
	panicOffset := int64(ar.Len() + arHeaderSize)
	appendARMember(t, &ar, "malformed", []byte("malformed member"))
	appendARMember(t, &ar, "app.conf", []byte("value = "+marker+"\n"))

	arReader, err := deb.LoadAr(panicReaderAt{Reader: bytes.NewReader(ar.Bytes()), offset: panicOffset})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	dataOrErrChan := make(chan DataOrErr, defaultBufferSize)
	require.NoError(t, newARHandler().processARFiles(context.AddLogger(ctx), arReader, dataOrErrChan))
	close(dataOrErrChan)

	var got bytes.Buffer
	var errs []error
	for dataOrErr := range dataOrErrChan {
		if dataOrErr.Err != nil {
			errs = append(errs, dataOrErr.Err)
		}
		got.Write(dataOrErr.Data)
	}

	require.Len(t, errs, 1)
	assert.ErrorIs(t, errs[0], ErrProcessingWarning)
	assert.Contains(t, got.String(), marker)
}
