package gcs

import (
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// savedCheckpoints records every checkpoint a bucketResume saves.
type savedCheckpoints struct {
	mu    sync.Mutex
	saves []string
}

func (s *savedCheckpoints) save(encoded string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves = append(s.saves, encoded)
}

func (s *savedCheckpoints) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.saves) == 0 {
		return ""
	}
	return s.saves[len(s.saves)-1]
}

func TestNewBucketResume(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		encoded         string
		wantStartOffset string
		wantDone        bool
	}{
		{name: "nothing saved"},
		{name: "watermark", encoded: `{"watermark":"logs/2026/01.txt"}`, wantStartOffset: "logs/2026/01.txt"},
		{name: "done", encoded: `{"done":true}`, wantDone: true},
		{name: "unreadable starts over", encoded: `not json`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := newBucketResume(tt.encoded, func(string) {})
			assert.Equal(t, tt.wantStartOffset, r.startOffset())
			assert.Equal(t, tt.wantDone, r.done())
		})
	}
}

func TestBucketResumeWatermarkWaitsForInFlightObjects(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	r := newBucketResume("", func(string) {})
	for _, name := range []string{"a", "b", "c"} {
		r.start(ctx, name)
	}

	// c finishing first can't move the watermark past a and b.
	r.finish("c")
	assert.Equal(t, "a", r.startOffset())

	r.finish("a")
	assert.Equal(t, "b", r.startOffset())

	// With nothing in flight, the watermark is the last object scanned.
	r.finish("b")
	assert.Equal(t, "c", r.startOffset())
}

func TestBucketResumeCancelledObjectHoldsWatermark(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	saved := new(savedCheckpoints)
	r := newBucketResume("", saved.save)
	for _, name := range []string{"a", "b", "c"} {
		r.start(ctx, name)
	}

	// a was cut short by cancellation, so finish is never called for it.
	r.finish("b")
	r.finish("c")
	r.flush()

	assert.Equal(t, `{"watermark":"a"}`, saved.last())
}

func TestBucketResumeUnorderedListingClearsWatermark(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	saved := new(savedCheckpoints)
	r := newBucketResume("", saved.save)
	r.start(ctx, "a")
	r.finish("a")
	r.start(ctx, "c")
	r.finish("c")
	require.Equal(t, "c", r.startOffset())

	// b sorts before c, so a watermark could skip an object not listed yet.
	r.start(ctx, "b")
	assert.Empty(t, r.startOffset())
	assert.Equal(t, `{}`, saved.last(), "the cleared watermark must be saved right away")

	r.start(ctx, "d")
	r.finish("b")
	r.finish("d")
	r.flush()
	assert.Empty(t, r.startOffset(), "the watermark must stay unset for the rest of the listing")
}

func TestBucketResumeSavesAtMostOnceASecond(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	saved := new(savedCheckpoints)
	r := newBucketResume("", saved.save)
	for i := range 100 {
		name := fmt.Sprintf("obj-%03d", i)
		r.start(ctx, name)
		r.finish(name)
	}
	assert.Len(t, saved.saves, 1)

	r.flush()
	assert.Len(t, saved.saves, 2)
	assert.Equal(t, `{"watermark":"obj-099"}`, saved.last())

	// Nothing changed, so nothing is saved.
	r.flush()
	assert.Len(t, saved.saves, 2)
}

func TestBucketResumeMarkDone(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	saved := new(savedCheckpoints)
	r := newBucketResume("", saved.save)
	r.start(ctx, "a")
	r.finish("a")
	r.markDone()

	assert.Equal(t, `{"done":true}`, saved.last())
	assert.True(t, r.done())
	assert.Empty(t, r.startOffset())
}

// cancelAfterReporter records chunks and cancels the scan once it has n. Like
// the source manager's reporter, it drops a chunk reported after the cancel,
// so an object cut off partway counts as not scanned.
type cancelAfterReporter struct {
	testChunkReporter
	n      int
	cancel func()
}

func (r *cancelAfterReporter) ChunkOk(ctx context.Context, chunk sources.Chunk) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	r.chunks = append(r.chunks, chunk)
	if len(r.chunks) == r.n {
		r.cancel()
	}
	return nil
}

func resumeTestBucket(n int) map[string]map[string]string {
	objects := make(map[string]string, n)
	for i := range n {
		objects[fmt.Sprintf("obj-%02d.txt", i)] = fmt.Sprintf("object %d", i)
	}
	return map[string]map[string]string{"resume-bkt": objects}
}

// TestChunkUnitResumesAfterInterrupt stops a bucket scan partway, restarts it
// from the saved progress the way a restarted job does, and checks that every
// object is scanned by one run or the other. With one worker the resume point
// is exact. With several, objects finish out of order, which is where a
// watermark could skip one.
func TestChunkUnitResumesAfterInterrupt(t *testing.T) {
	const numObjects = 30
	buckets := resumeTestBucket(numObjects)
	conn := &sourcespb.GCS{ProjectId: testProjectID, Credential: &sourcespb.GCS_Adc{}}
	unit := GCSSourceUnit{Bucket: "resume-bkt"}

	for _, workers := range []int{1, 4} {
		for _, cutAfter := range []int{1, 8, 15, 29} {
			t.Run(fmt.Sprintf("%d workers, cut after %d chunks", workers, cutAfter), func(t *testing.T) {
				first := newFakeProjectSource(t, buckets, conn)
				first.objectPool = newObjectPool(workers)

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				interrupted := &cancelAfterReporter{n: cutAfter, cancel: cancel}
				require.NoError(t, first.ChunkUnit(ctx, unit, interrupted))
				require.NotContains(t, first.GetEncodedResumeInfoFor("resume-bkt"), "done",
					"an interrupted bucket must not be marked done")

				second := newFakeProjectSource(t, buckets, conn)
				second.EncodedResumeInfo = first.EncodedResumeInfo
				resumed := new(testChunkReporter)
				require.NoError(t, second.ChunkUnit(context.Background(), unit, resumed))

				scanned := append(interrupted.filenames(), resumed.filenames()...)
				for name := range buckets["resume-bkt"] {
					assert.Contains(t, scanned, name, "object missed across the restart")
				}
				if workers == 1 {
					// The object being scanned at the cut is not finished, so the
					// restart begins with it. If the listing had not started it
					// when the one before it finished, the restart begins one
					// object earlier.
					want := numObjects - (cutAfter - 1)
					assert.Contains(t, []int{want, want + 1}, len(resumed.chunks))
				}
				assert.Equal(t, `{"done":true}`, second.GetEncodedResumeInfoFor("resume-bkt"))
			})
		}
	}
}

// cutReporter holds the chunk of one object until another object's chunk
// arrives and cancels the scan. The held chunk is then dropped, so that object
// was cut off partway.
type cutReporter struct {
	testChunkReporter
	hold, cancelOn string
	cancel         func()
}

func (r *cutReporter) ChunkOk(ctx context.Context, chunk sources.Chunk) error {
	switch chunk.SourceMetadata.GetGcs().GetFilename() {
	case r.hold:
		<-ctx.Done()
		return ctx.Err()
	case r.cancelOn:
		_ = r.testChunkReporter.ChunkOk(ctx, chunk)
		r.cancel()
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.testChunkReporter.ChunkOk(ctx, chunk)
}

// TestChunkUnitCancelledObjectsAreRescanned cuts a scan off while an object is
// still being scanned. That object must not move the watermark, even though
// another object after it finished reporting before the cut.
func TestChunkUnitCancelledObjectsAreRescanned(t *testing.T) {
	t.Parallel()

	names := make([]string, 10)
	for i := range names {
		names[i] = fmt.Sprintf("obj-%02d", i)
	}
	newSource := func() *Source {
		return &Source{
			gcsManager: &mockObjectManager{numObjects: len(names), names: names},
			objectPool: newObjectPool(2),
		}
	}
	unit := GCSSourceUnit{Bucket: testBucket}

	first := newSource()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interrupted := &cutReporter{hold: "obj-00", cancelOn: "obj-01", cancel: cancel}
	require.NoError(t, first.ChunkUnit(ctx, unit, interrupted))
	require.NotContains(t, interrupted.filenames(), "obj-00")

	second := newSource()
	second.EncodedResumeInfo = first.EncodedResumeInfo
	resumed := new(testChunkReporter)
	require.NoError(t, second.ChunkUnit(context.Background(), unit, resumed))

	scanned := append(interrupted.filenames(), resumed.filenames()...)
	for _, name := range names {
		assert.Contains(t, scanned, name, "object missed across the restart")
	}
}

func TestChunkUnitSkipsFinishedBucket(t *testing.T) {
	buckets := resumeTestBucket(5)
	conn := &sourcespb.GCS{ProjectId: testProjectID, Credential: &sourcespb.GCS_Adc{}}
	unit := GCSSourceUnit{Bucket: "resume-bkt"}

	first := newFakeProjectSource(t, buckets, conn)
	full := new(testChunkReporter)
	require.NoError(t, first.ChunkUnit(context.Background(), unit, full))
	require.Len(t, full.chunks, 5)

	second := newFakeProjectSource(t, buckets, conn)
	second.EncodedResumeInfo = first.EncodedResumeInfo
	again := new(testChunkReporter)
	require.NoError(t, second.ChunkUnit(context.Background(), unit, again))
	assert.Empty(t, again.chunks)
}

func TestChunkUnitFailedListingIsNotDone(t *testing.T) {
	buckets := map[string]map[string]string{"denied-bkt": {"a.txt": "hello"}}
	conn := &sourcespb.GCS{ProjectId: testProjectID, Credential: &sourcespb.GCS_Adc{}}
	s := newFakeProjectSource(t, buckets, conn, "denied-bkt")

	reporter := new(testChunkReporter)
	require.NoError(t, s.ChunkUnit(context.Background(), GCSSourceUnit{Bucket: "denied-bkt"}, reporter))

	require.Len(t, reporter.errs, 1)
	assert.Empty(t, s.GetEncodedResumeInfoFor("denied-bkt"), "a bucket that failed to list must be retried on restart")
}

func TestChunkUnitResumeKeepsOtherUnits(t *testing.T) {
	t.Parallel()

	s := &Source{
		gcsManager: &mockObjectManager{numObjects: 2},
		objectPool: newObjectPool(2),
	}
	s.SetEncodedResumeInfoFor("other-bkt", `{"watermark":"x"}`)

	require.NoError(t, s.ChunkUnit(context.Background(), GCSSourceUnit{Bucket: testBucket}, new(testChunkReporter)))

	assert.Equal(t, `{"watermark":"x"}`, s.GetEncodedResumeInfoFor("other-bkt"))
	assert.Equal(t, `{"done":true}`, s.GetEncodedResumeInfoFor(testBucket))
}

func TestChunkUnitResumesFromWatermark(t *testing.T) {
	t.Parallel()

	s := &Source{
		gcsManager: &mockObjectManager{numObjects: 5},
		objectPool: newObjectPool(2),
	}
	s.SetEncodedResumeInfoFor(testBucket, `{"watermark":"object3"}`)

	reporter := new(testChunkReporter)
	require.NoError(t, s.ChunkUnit(context.Background(), GCSSourceUnit{Bucket: testBucket}, reporter))

	assert.Equal(t, []string{"object3", "object4"}, reporter.filenames())
}
