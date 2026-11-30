package handlers

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

func TestHandleRPMFile(t *testing.T) {
	file, err := os.Open("testdata/test.rpm")
	assert.Nil(t, err)
	defer func() { _ = file.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	rdr, err := newFileReader(ctx, file)
	assert.NoError(t, err)
	defer func() { _ = rdr.Close() }()

	handler := newRPMHandler()
	dataOrErrChan := handler.HandleFile(context.AddLogger(ctx), rdr)
	assert.NoError(t, err)

	wantChunkCount := 179
	count := 0
	for range dataOrErrChan {
		count++
	}

	assert.Equal(t, wantChunkCount, count)
}

func TestHandleRPMFileDrainSkippedMemory(t *testing.T) {
	const size = 64 << 20
	// A zero-filled body keeps the gzip payload small, so allocations in this
	// test come from handling the RPM rather than from reading the input.
	image := make([]byte, size)
	copy(image, pngHeader)
	text := []byte("aws_access_key_id = AKIAEXAMPLEEXAMPLE00\n")
	data := rpmContent(t, map[string][]byte{"/image": image, "/notes.txt": text})

	for _, drain := range []bool{true, false} {
		t.Run(fmt.Sprintf("drain=%v", drain), func(t *testing.T) {
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			read, chunks := handleCounting(t, data, WithDrainSkipped(drain))
			runtime.ReadMemStats(&after)

			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(size/4),
				"skipping an RPM member must not allocate memory proportional to its size")
			assert.Equal(t, int64(len(data)), read)
			require.Len(t, chunks, 1)
			assert.Equal(t, text, chunks[0])
		})
	}
}

// rpmContent builds a minimal binary RPM with a gzip-compressed cpio payload
// holding files, which must have absolute names.
func rpmContent(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	n := uint32(len(names))
	sizes, zeros, modes, empty := make([]uint32, n), make([]uint32, n), make([]uint16, n), make([]string, n)
	for i, name := range names {
		sizes[i] = uint32(len(files[name]))
		modes[i] = 0o100644
	}
	type tag struct {
		id, typ uint32
		value   any
	}
	const int16Type, int32Type, stringType, stringArrayType = 3, 4, 6, 8
	header := func(tags []tag) []byte {
		var index, store bytes.Buffer
		for _, tg := range tags {
			count := uint32(1)
			offset := uint32(store.Len())
			switch v := tg.value.(type) {
			case []string:
				count = uint32(len(v))
				for _, s := range v {
					store.WriteString(s + "\x00")
				}
			case string:
				store.WriteString(v + "\x00")
			default:
				count = n
				require.NoError(t, binary.Write(&store, binary.BigEndian, v))
			}
			require.NoError(t, binary.Write(&index, binary.BigEndian, []uint32{tg.id, tg.typ, offset, count}))
		}
		var out bytes.Buffer
		require.NoError(t, binary.Write(&out, binary.BigEndian, []uint32{0x8eade801, 0, uint32(len(tags)), uint32(store.Len())}))
		out.Write(index.Bytes())
		out.Write(store.Bytes())
		return out.Bytes()
	}

	var out bytes.Buffer
	lead := make([]byte, 96)
	binary.BigEndian.PutUint32(lead, 0xedabeedb)
	lead[4] = 3
	out.Write(lead)
	out.Write(header(nil)) // empty signature header
	out.Write(header([]tag{
		{1027, stringArrayType, names}, // OLDFILENAMES
		{1028, int32Type, sizes},       // FILESIZES
		{1030, int16Type, modes},       // FILEMODES
		{1034, int32Type, zeros},       // FILEMTIMES
		{1035, stringArrayType, empty}, // FILEDIGESTS
		{1036, stringArrayType, empty}, // FILELINKTOS
		{1037, int32Type, zeros},       // FILEFLAGS
		{1039, stringArrayType, empty}, // FILEUSERNAME
		{1040, stringArrayType, empty}, // FILEGROUPNAME
		{1125, stringType, "gzip"},     // PAYLOADCOMPRESSOR
	}))

	var payload bytes.Buffer
	writeEntry := func(name string, mode uint32, body []byte) {
		fmt.Fprintf(&payload, "070701%08x%08x%s%08x%s%08x%s", 1, mode, strings.Repeat("0", 32),
			len(body), strings.Repeat("0", 32), len(name)+1, strings.Repeat("0", 8))
		payload.WriteString(name + "\x00")
		payload.Write(make([]byte, -payload.Len()&3))
		payload.Write(body)
		payload.Write(make([]byte, -payload.Len()&3))
	}
	for _, name := range names {
		writeEntry("."+name, 0o100644, files[name])
	}
	writeEntry("TRAILER!!!", 0, nil)

	gz := gzip.NewWriter(&out)
	_, err := gz.Write(payload.Bytes())
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	return out.Bytes()
}
