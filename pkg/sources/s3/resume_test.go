package s3

import (
	"encoding/json"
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
// bucket/key, with the error Chunks returned.
func scanChunks(ctx context.Context, s *Source, onChunk func(object string)) ([]string, error) {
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
	return scanned, <-done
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
	interrupted, err := scanChunks(ctx, first, func(object string) {
		if object == "bucket-2/obj-06" {
			cancel()
		}
	})
	require.NoError(t, err)
	require.NotContains(t, interrupted, "bucket-3/obj-00")
	assert.EqualValues(t, 1, first.GetProgress().SectionsCompleted, "only bucket-1 was finished")

	second := newFakeS3Source(t, fake, allBuckets)
	second.EncodedResumeInfo = first.GetProgress().EncodedResumeInfo
	resumed, err := scanChunks(context.Background(), second, func(string) {})
	require.NoError(t, err)

	// The cancel can land just after obj-06 finished, so it may or may not be scanned again.
	if len(resumed) > 0 && resumed[0] == "bucket-2/obj-06" {
		resumed = resumed[1:]
	}
	assert.Equal(t, []string{"bucket-2/obj-07", "bucket-2/obj-08", "bucket-2/obj-09", "bucket-3/obj-00"}, resumed)
	assert.Empty(t, second.GetProgress().EncodedResumeInfo, "a finished scan leaves no checkpoint")
}

const roleA, roleB = "arn:aws:iam::123456789012:role/a", "arn:aws:iam::123456789012:role/b"

// newTwoRoleSource returns a source with two roles that both see the same two buckets, and no configured
// buckets, so each role lists them.
func newTwoRoleSource(t *testing.T) *Source {
	t.Helper()
	fake := &fakeS3{buckets: map[string]fakeBucket{
		"bucket-1": {objects: numberedObjects(2)},
		"bucket-2": {objects: numberedObjects(3)},
	}}
	s := newFakeS3Source(t, fake, func(conn *sourcespb.S3) { conn.Roles = []string{roleA, roleB} })
	t.Setenv("AWS_ENDPOINT_URL_STS", s.endpoint.String())
	return s
}

func TestSource_Chunks_ResumesWithSeveralRoles(t *testing.T) {
	everything := []string{"bucket-1/obj-00", "bucket-1/obj-01", "bucket-2/obj-00", "bucket-2/obj-01", "bucket-2/obj-02"}
	tests := []struct {
		name       string
		checkpoint ResumeInfo
		want       []string
	}{
		{
			name:       "interrupted in the first role",
			checkpoint: ResumeInfo{CurrentBucket: "bucket-2", StartAfter: "obj-01", Role: roleA},
			want:       append([]string{"bucket-2/obj-02"}, everything...),
		},
		{
			name:       "interrupted before the second role finished an object",
			checkpoint: ResumeInfo{CurrentBucket: "bucket-2", StartAfter: "obj-02", Role: roleA},
			want:       everything,
		},
		{
			name:       "interrupted in the second role",
			checkpoint: ResumeInfo{CurrentBucket: "bucket-2", StartAfter: "obj-01", Role: roleB},
			want:       []string{"bucket-2/obj-02"},
		},
		{
			name:       "the interrupted role is no longer configured",
			checkpoint: ResumeInfo{CurrentBucket: "bucket-2", StartAfter: "obj-01", Role: "removed"},
			want:       append(everything[:len(everything):len(everything)], everything...),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTwoRoleSource(t)
			encoded, err := json.Marshal(tt.checkpoint)
			require.NoError(t, err)
			s.EncodedResumeInfo = string(encoded)

			scanned, err := scanChunks(context.Background(), s, func(string) {})
			require.NoError(t, err)
			// Objects on the same page can finish in any order.
			assert.ElementsMatch(t, tt.want, scanned)
			assert.Empty(t, s.GetProgress().EncodedResumeInfo, "a finished scan leaves no checkpoint")
			assert.EqualValues(t, 100, s.GetProgress().PercentComplete)
		})
	}
}

func TestSource_ScanBuckets_KeepsCheckpointForNextRole(t *testing.T) {
	s := newTwoRoleSource(t)
	client, err := s.newClient(context.Background(), s.defaultRegion(), roleA)
	require.NoError(t, err)

	var objectCount uint64
	s.scanBuckets(context.Background(), client, roleA, []string{"bucket-1"}, make(chan *sources.Chunk, 2), &objectCount)

	assert.EqualValues(t, 2, objectCount)
	assert.JSONEq(t, `{"current_bucket":"bucket-1","start_after":"obj-01","role":"`+roleA+`"}`, s.EncodedResumeInfo)
}

func TestSource_Chunks_CancelStopsBeforeNextRole(t *testing.T) {
	s := newTwoRoleSource(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scanned, err := scanChunks(ctx, s, func(object string) {
		if object == "bucket-2/obj-00" {
			cancel()
		}
	})

	assert.Equal(t, ctx.Err(), err, "not a failure to list the next role's buckets")
	assert.Contains(t, scanned, "bucket-2/obj-00")
	assert.Contains(t, s.GetProgress().EncodedResumeInfo, roleA)
}

func TestSource_CancelledValidateAndEnumerateVisitNoRole(t *testing.T) {
	s := newTwoRoleSource(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assert.Equal(t, []error{ctx.Err()}, s.Validate(ctx))

	var reporter sourcestest.TestReporter
	assert.Equal(t, ctx.Err(), s.Enumerate(ctx, &reporter), "a cancelled listing must not look complete")
	assert.Empty(t, reporter.Units)
}
