package s3

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sourcestest"
)

// cancelOnKey cancels the scan when it receives the first chunk of an object.
type cancelOnKey struct {
	sourcestest.TestReporter
	key    string
	cancel func()
	// linger holds the chunk back after the cancel, so the file handler has stopped by the time it returns.
	linger time.Duration
}

func (r *cancelOnKey) ChunkOk(ctx context.Context, chunk sources.Chunk) error {
	_ = r.TestReporter.ChunkOk(ctx, chunk)
	if chunk.SourceMetadata.GetS3().GetFile() == r.key {
		r.cancel()
		time.Sleep(r.linger)
	}
	return nil
}

func numberedObjects(n int) map[string]string {
	objects := make(map[string]string, n)
	for i := range n {
		objects[fmt.Sprintf("obj-%02d", i)] = "contents"
	}
	return objects
}

func TestSource_ChunkUnit_ResumesAfterCancel(t *testing.T) {
	fake := &fakeS3{buckets: map[string]fakeBucket{"bucket": {objects: numberedObjects(10)}}}
	unit := S3SourceUnit{Bucket: "bucket"}
	unitID, _ := unit.SourceUnitID()

	first := newFakeS3Source(t, fake)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, first.ChunkUnit(ctx, unit, &cancelOnKey{key: "obj-06", cancel: cancel}))
	assert.Equal(t, "obj-05", first.GetEncodedResumeInfoFor(unitID))

	second := newFakeS3Source(t, fake)
	second.EncodedResumeInfo = first.GetProgress().EncodedResumeInfo
	var resumed sourcestest.TestReporter
	require.NoError(t, second.ChunkUnit(context.Background(), unit, &resumed))

	want := map[string]int{"obj-06": 1, "obj-07": 1, "obj-08": 1, "obj-09": 1}
	assert.Equal(t, want, scannedKeys(resumed.Chunks))
	assert.Empty(t, second.GetEncodedResumeInfoFor(unitID), "a finished bucket leaves no checkpoint")
}

// The file handler can report success for an object the cancel cut off, but only on some runs, so this
// repeats the scan.
func TestSource_ChunkUnit_RescansObjectCutOffByCancel(t *testing.T) {
	const firstLine, lastLine = "the first line\n", "the last line"
	objects := map[string]string{"a.txt": "contents", "b.txt": firstLine + strings.Repeat("line\n", 40_000) + lastLine}
	unit := S3SourceUnit{Bucket: "bucket"}

	for i := range 25 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			fake := &fakeS3{buckets: map[string]fakeBucket{"bucket": {objects: objects}}, stallKey: "b.txt"}
			first := newFakeS3Source(t, fake)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			interrupted := &cancelOnKey{key: "b.txt", cancel: cancel, linger: 5 * time.Millisecond}
			require.NoError(t, first.ChunkUnit(ctx, unit, interrupted))

			second := newFakeS3Source(t, &fakeS3{buckets: fake.buckets})
			second.EncodedResumeInfo = first.GetProgress().EncodedResumeInfo
			var resumed sourcestest.TestReporter
			require.NoError(t, second.ChunkUnit(context.Background(), unit, &resumed))

			require.NotEmpty(t, resumed.Chunks, "the object cut off by the cancel was skipped")
			require.NotContains(t, scannedKeys(resumed.Chunks), "a.txt")
			require.True(t, strings.HasPrefix(string(resumed.Chunks[0].Data), firstLine), "the object is read from its start")
			require.Contains(t, string(resumed.Chunks[len(resumed.Chunks)-1].Data), lastLine)
		})
	}
}

// scanChunks runs Chunks to the end, calling onChunk for each chunk, and returns the objects scanned as
// bucket/key.
func scanChunks(ctx context.Context, t *testing.T, s *Source, onChunk func(object string)) []string {
	t.Helper()
	chunks := make(chan *sources.Chunk)
	done := make(chan error, 1)
	go func() {
		defer close(chunks)
		done <- s.Chunks(ctx, chunks)
	}()

	var scanned []string
	for chunk := range chunks {
		meta := chunk.SourceMetadata.GetS3()
		object := meta.GetBucket() + "/" + meta.GetFile()
		scanned = append(scanned, object)
		onChunk(object)
	}
	require.NoError(t, <-done)
	return scanned
}

func TestSource_Chunks_ResumesAfterCancel(t *testing.T) {
	fake := &fakeS3{buckets: map[string]fakeBucket{
		"bucket-1": {objects: numberedObjects(4)},
		"bucket-2": {objects: numberedObjects(10)},
		"bucket-3": {objects: numberedObjects(1)},
	}}
	allBuckets := func(conn *sourcespb.S3) { conn.Buckets = []string{"bucket-1", "bucket-2", "bucket-3"} }

	first := newFakeS3Source(t, fake, allBuckets)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interrupted := scanChunks(ctx, t, first, func(object string) {
		if object == "bucket-2/obj-06" {
			cancel()
		}
	})
	require.NotContains(t, interrupted, "bucket-3/obj-00")
	assert.EqualValues(t, 1, first.GetProgress().SectionsCompleted, "only bucket-1 was finished")

	// A source with several roles still starts the next role's pass after a cancel.
	checkpoint := first.GetProgress().EncodedResumeInfo
	var objectCount uint64
	first.scanBuckets(ctx, nil, "next-role", []string{"bucket-1", "bucket-2", "bucket-3"}, nil, &objectCount)
	assert.Equal(t, checkpoint, first.GetProgress().EncodedResumeInfo)
	assert.EqualValues(t, 1, first.GetProgress().SectionsCompleted)

	second := newFakeS3Source(t, fake, allBuckets)
	second.EncodedResumeInfo = first.GetProgress().EncodedResumeInfo
	resumed := scanChunks(context.Background(), t, second, func(string) {})

	// The cancel can land just after obj-06 finished, so it may or may not be scanned again.
	if len(resumed) > 0 && resumed[0] == "bucket-2/obj-06" {
		resumed = resumed[1:]
	}
	assert.Equal(t, []string{"bucket-2/obj-07", "bucket-2/obj-08", "bucket-2/obj-09", "bucket-3/obj-00"}, resumed)
	assert.Empty(t, second.GetProgress().EncodedResumeInfo, "a finished scan leaves no checkpoint")
}
