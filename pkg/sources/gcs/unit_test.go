package gcs

import (
	stdctx "context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources/s3"
)

// testUnitReporter records everything Enumerate reports.
type testUnitReporter struct {
	mu    sync.Mutex
	units []sources.SourceUnit
	errs  []error
	// okErr, when set, is returned from every UnitOk call.
	okErr error
}

func (r *testUnitReporter) UnitOk(_ context.Context, unit sources.SourceUnit) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.units = append(r.units, unit)
	return r.okErr
}

func (r *testUnitReporter) UnitErr(_ context.Context, err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs = append(r.errs, err)
	return nil
}

func (r *testUnitReporter) unitIDs(t *testing.T) []string {
	t.Helper()
	ids := make([]string, 0, len(r.units))
	for _, unit := range r.units {
		id, kind := unit.SourceUnitID()
		assert.Equal(t, SourceUnitKindBucket, kind, "every GCS unit must use the bucket kind")
		ids = append(ids, id)
	}
	return ids
}

// testChunkReporter records everything ChunkUnit reports.
type testChunkReporter struct {
	mu     sync.Mutex
	chunks []sources.Chunk
	errs   []error
}

func (r *testChunkReporter) ChunkOk(_ context.Context, chunk sources.Chunk) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.chunks = append(r.chunks, chunk)
	return nil
}

func (r *testChunkReporter) ChunkErr(_ context.Context, err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs = append(r.errs, err)
	return nil
}

func (r *testChunkReporter) filenames() []string {
	names := make([]string, 0, len(r.chunks))
	for _, chunk := range r.chunks {
		names = append(names, chunk.SourceMetadata.GetGcs().GetFilename())
	}
	slices.Sort(names)
	return names
}

// fakeGCSProject serves the GCS JSON and XML API calls the source makes, for a
// project holding the given buckets and their objects. Listing the objects of
// a denied bucket fails with a 403.
func fakeGCSProject(t *testing.T, buckets map[string]map[string]string, denied ...string) *httptest.Server {
	t.Helper()

	const api = "/storage/v1/b"
	attrs := func(bkt, name string) map[string]any {
		// Chunks skips an object whose MD5 it has seen, so it must be unique
		// across buckets.
		sum := md5.Sum([]byte(bkt + "/" + name))
		return map[string]any{
			"name":        name,
			"bucket":      bkt,
			"size":        strconv.Itoa(len(buckets[bkt][name])),
			"md5Hash":     base64.StdEncoding.EncodeToString(sum[:]),
			"contentType": "text/plain",
		}
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == api {
			items := make([]map[string]any, 0, len(buckets))
			for name := range buckets {
				items = append(items, map[string]any{"name": name})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
			return
		}

		// Object listing and attributes: /storage/v1/b/<bucket>/o[/<object>]
		if rest, ok := strings.CutPrefix(r.URL.Path, api+"/"); ok {
			bkt, rest, _ := strings.Cut(rest, "/")
			objects, ok := buckets[bkt]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if slices.Contains(denied, bkt) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":{"code":403,"message":"access denied"}}`)
				return
			}
			name := strings.TrimPrefix(strings.TrimPrefix(rest, "o"), "/")
			if name != "" {
				_ = json.NewEncoder(w).Encode(attrs(bkt, name))
				return
			}
			// Like GCS, list in name order, from startOffset when it is set.
			startOffset := r.URL.Query().Get("startOffset")
			items := make([]map[string]any, 0, len(objects))
			for _, name := range slices.Sorted(maps.Keys(objects)) {
				if name >= startOffset {
					items = append(items, attrs(bkt, name))
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
			return
		}

		// Object read: /<bucket>/<object>
		bkt, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		body, ok := buckets[bkt][name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = io.WriteString(w, body)
	}))
}

// newFakeProjectSource starts a fake GCS project and returns a source
// initialized against it.
func newFakeProjectSource(t *testing.T, buckets map[string]map[string]string, conn *sourcespb.GCS, denied ...string) *Source {
	t.Helper()

	srv := fakeGCSProject(t, buckets, denied...)
	t.Cleanup(srv.Close)
	t.Setenv("STORAGE_EMULATOR_HOST", srv.Listener.Addr().String())

	s, anyConn := createTestSource(conn)
	require.NoError(t, s.Init(context.Background(), "test enumerate", 1, 1, false, anyConn, 1))
	return s
}

func TestGCSSourceUnit(t *testing.T) {
	t.Parallel()

	unit := GCSSourceUnit{Bucket: "my-bucket"}
	id, kind := unit.SourceUnitID()
	assert.Equal(t, "my-bucket", id)
	assert.Equal(t, s3.SourceUnitKindBucket, kind, "GCS and S3 buckets must share a kind")
	assert.Equal(t, "my-bucket", unit.Display())
}

func TestEnumerate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := &Source{gcsManager: &mockObjectManager{buckets: []string{"bkt-a", "bkt-b", "bkt-c"}}}

	reporter := new(testUnitReporter)
	require.NoError(t, s.Enumerate(ctx, reporter))

	assert.Equal(t, []string{"bkt-a", "bkt-b", "bkt-c"}, reporter.unitIDs(t))
	assert.Empty(t, reporter.errs)
}

func TestEnumerateReportsListError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := &Source{gcsManager: &mockObjectManager{wantErr: true}}

	reporter := new(testUnitReporter)
	require.NoError(t, s.Enumerate(ctx, reporter))

	assert.Empty(t, reporter.units)
	require.Len(t, reporter.errs, 1)
	assert.ErrorContains(t, reporter.errs[0], "some error")
}

func TestEnumerateReturnsReporterError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := &Source{gcsManager: &mockObjectManager{buckets: []string{"bkt-a", "bkt-b"}}}

	wantErr := errors.New("reporter is closed")
	reporter := &testUnitReporter{okErr: wantErr}
	assert.ErrorIs(t, s.Enumerate(ctx, reporter), wantErr)
	assert.Len(t, reporter.units, 1, "enumeration must stop at the first reporter error")
}

func TestEnumerateStopsOnCancel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Source{gcsManager: &mockObjectManager{buckets: []string{"bkt-a"}}}

	reporter := new(testUnitReporter)
	assert.ErrorIs(t, s.Enumerate(ctx, reporter), stdctx.Canceled)
	assert.Empty(t, reporter.units)
}

func TestEnumerateBucketFilters(t *testing.T) {
	buckets := map[string]map[string]string{
		"team-b": {},
		"team-a": {},
		"other":  {},
	}

	tests := []struct {
		name string
		conn *sourcespb.GCS
		want []string
	}{
		{
			name: "no filters",
			conn: &sourcespb.GCS{ProjectId: testProjectID, Credential: &sourcespb.GCS_Adc{}},
			want: []string{"other", "team-a", "team-b"},
		},
		{
			name: "include glob",
			conn: &sourcespb.GCS{
				ProjectId:      testProjectID,
				IncludeBuckets: []string{"team-*"},
				Credential:     &sourcespb.GCS_Adc{},
			},
			want: []string{"team-a", "team-b"},
		},
		{
			name: "exclude",
			conn: &sourcespb.GCS{
				ProjectId:      testProjectID,
				ExcludeBuckets: []string{"other"},
				Credential:     &sourcespb.GCS_Adc{},
			},
			want: []string{"team-a", "team-b"},
		},
		{
			// Listing buckets needs auth, so the configured names are used as is.
			name: "unauthenticated uses configured buckets",
			conn: &sourcespb.GCS{
				IncludeBuckets: []string{"team-a", "other"},
				Credential:     &sourcespb.GCS_Unauthenticated{},
			},
			want: []string{"other", "team-a"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newFakeProjectSource(t, buckets, tt.conn)

			reporter := new(testUnitReporter)
			require.NoError(t, s.Enumerate(context.Background(), reporter))

			assert.Equal(t, tt.want, reporter.unitIDs(t))
			assert.Empty(t, reporter.errs)
		})
	}
}

// TestEnumerateMatchesChunks guards against Enumerate and Chunks visiting
// different sets of buckets, and checks that a scan in between does not change
// what Enumerate reports.
func TestEnumerateMatchesChunks(t *testing.T) {
	buckets := map[string]map[string]string{
		"team-a": {"a.txt": "hello a"},
		"team-b": {"b.txt": "hello b"},
		"other":  {"o.txt": "hello o"},
	}
	s := newFakeProjectSource(t, buckets, &sourcespb.GCS{
		ProjectId:      testProjectID,
		ExcludeBuckets: []string{"other"},
		Credential:     &sourcespb.GCS_Adc{},
	})
	ctx := context.Background()

	before := new(testUnitReporter)
	require.NoError(t, s.Enumerate(ctx, before))

	chunksCh := make(chan *sources.Chunk, 10)
	require.NoError(t, s.Chunks(ctx, chunksCh))
	close(chunksCh)
	var scanned []string
	for chunk := range chunksCh {
		scanned = append(scanned, chunk.SourceMetadata.GetGcs().GetBucket())
	}
	slices.Sort(scanned)

	after := new(testUnitReporter)
	require.NoError(t, s.Enumerate(ctx, after))

	assert.Equal(t, []string{"team-a", "team-b"}, before.unitIDs(t))
	assert.Equal(t, before.unitIDs(t), slices.Compact(scanned))
	assert.Equal(t, before.unitIDs(t), after.unitIDs(t), "unit IDs must be stable across runs")
}

func TestChunkUnit(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := &Source{
		gcsManager: &mockObjectManager{numObjects: 3},
		objectPool: newObjectPool(2),
	}

	reporter := new(testChunkReporter)
	require.NoError(t, s.ChunkUnit(ctx, GCSSourceUnit{Bucket: testBucket}, reporter))

	assert.Equal(t, []string{"object0", "object1", "object2"}, reporter.filenames())
	assert.Empty(t, reporter.errs)
}

func TestChunkUnitReportsListError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := &Source{
		gcsManager: &mockObjectManager{wantErr: true},
		objectPool: newObjectPool(2),
	}

	reporter := new(testChunkReporter)
	require.NoError(t, s.ChunkUnit(ctx, GCSSourceUnit{Bucket: testBucket}, reporter))

	assert.Empty(t, reporter.chunks)
	require.Len(t, reporter.errs, 1)
	assert.ErrorContains(t, reporter.errs[0], testBucket)
	assert.ErrorContains(t, reporter.errs[0], "some error")
}

func TestChunkUnitListErrorHidesAPIKey(t *testing.T) {
	t.Parallel()

	const apiKey = "gcsunittestapikey"
	listErr := fmt.Errorf("failed to retrieve object iterator: %w", &url.Error{
		Op:  "Get",
		URL: "https://storage.googleapis.com/storage/v1/b/" + testBucket + "/o?key=" + apiKey,
		Err: errors.New("connection reset by peer"),
	})

	ctx := context.Background()
	s := &Source{
		gcsManager: &mockObjectManager{numObjects: 1, listErr: listErr},
		objectPool: newObjectPool(2),
	}

	reporter := new(testChunkReporter)
	require.NoError(t, s.ChunkUnit(ctx, GCSSourceUnit{Bucket: testBucket}, reporter))

	// Objects listed before the failure are still scanned.
	assert.Equal(t, []string{"object0"}, reporter.filenames())
	require.Len(t, reporter.errs, 1)
	assert.ErrorContains(t, reporter.errs[0], "connection reset by peer")
	assert.NotContains(t, reporter.errs[0].Error(), apiKey)
}

func TestChunkUnitIgnoresListErrorAfterCancel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Source{
		gcsManager: &mockObjectManager{wantErr: true},
		objectPool: newObjectPool(2),
	}

	reporter := new(testChunkReporter)
	require.NoError(t, s.ChunkUnit(ctx, GCSSourceUnit{Bucket: testBucket}, reporter))
	assert.Empty(t, reporter.errs)
}

func TestChunkUnitRejectsOtherUnits(t *testing.T) {
	t.Parallel()

	s := &Source{
		gcsManager: &mockObjectManager{numObjects: 1},
		objectPool: newObjectPool(2),
	}
	unit := sources.CommonSourceUnit{ID: testBucket, Kind: SourceUnitKindBucket}
	assert.Error(t, s.ChunkUnit(context.Background(), unit, new(testChunkReporter)))
}

// TestChunkUnitFailedBucket runs the source through SourceManager the way the
// CLI does, and checks that a bucket that can't be listed shows up as an
// errored unit while the other buckets are still scanned.
func TestChunkUnitFailedBucket(t *testing.T) {
	buckets := map[string]map[string]string{
		"team-a": {"a.txt": "hello a"},
		"team-b": {"b.txt": "hello b"},
		"other":  {"o.txt": "hello o"},
	}
	s := newFakeProjectSource(t, buckets, &sourcespb.GCS{
		ProjectId:  testProjectID,
		Credential: &sourcespb.GCS_Adc{},
	}, "team-b")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mgr := sources.NewManager(
		sources.WithSourceUnits(),
		sources.WithConcurrentUnits(2),
		sources.WithBufferedOutput(10),
	)
	ref, err := mgr.EnumerateAndScan(ctx, "test gcs units", s)
	require.NoError(t, err)

	var scanned []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for chunk := range mgr.Chunks() {
			scanned = append(scanned, chunk.SourceMetadata.GetGcs().GetBucket())
		}
	}()
	require.NoError(t, mgr.Wait())
	<-done

	slices.Sort(scanned)
	assert.Equal(t, []string{"other", "team-a"}, scanned)

	metrics := ref.Snapshot()
	assert.Equal(t, uint64(3), metrics.TotalUnits)
	assert.Equal(t, uint64(3), metrics.FinishedUnits)
	require.Len(t, metrics.Errors, 1)
	var chunkErr sources.ChunkError
	require.ErrorAs(t, metrics.Errors[0], &chunkErr)
	id, kind := chunkErr.Unit.SourceUnitID()
	assert.Equal(t, "team-b", id)
	assert.Equal(t, SourceUnitKindBucket, kind)
}

func TestUnmarshalSourceUnit(t *testing.T) {
	t.Parallel()

	const bucket = "my-bucket"

	unitData, err := json.Marshal(GCSSourceUnit{Bucket: bucket})
	require.NoError(t, err)

	envelopeWithData, err := json.Marshal(unitEnvelope{
		ID:       bucket,
		Kind:     string(SourceUnitKindBucket),
		Display:  bucket,
		UnitData: base64.StdEncoding.EncodeToString(unitData),
	})
	require.NoError(t, err)

	envelopeIDOnly, err := json.Marshal(unitEnvelope{
		ID:      bucket,
		Kind:    string(SourceUnitKindBucket),
		Display: bucket,
	})
	require.NoError(t, err)

	tests := []struct {
		name    string
		data    []byte
		want    string
		wantErr bool
	}{
		{name: "envelope with unit data", data: envelopeWithData, want: bucket},
		{name: "envelope without unit data", data: envelopeIDOnly, want: bucket},
		{name: "bare unit", data: unitData, want: bucket},
		{
			name:    "envelope with wrong kind",
			data:    fmt.Appendf(nil, `{"id":%q,"kind":"job"}`, bucket),
			wantErr: true,
		},
		{name: "empty bucket", data: []byte(`{"bucket":""}`), wantErr: true},
		{name: "not json", data: []byte(`not json`), wantErr: true},
	}

	s := new(Source)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			unit, err := s.UnmarshalSourceUnit(tt.data)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)

			id, kind := unit.SourceUnitID()
			assert.Equal(t, tt.want, id)
			assert.Equal(t, SourceUnitKindBucket, kind)
		})
	}
}
