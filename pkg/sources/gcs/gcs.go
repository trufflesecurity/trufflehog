package gcs

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"

	"cloud.google.com/go/storage"
	"github.com/go-errors/errors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/log"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/endpoints"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/cache"
	"github.com/trufflesecurity/trufflehog/v3/pkg/cache/simple"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/handlers"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/credentialspb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

const (
	SourceType = sourcespb.SourceType_SOURCE_TYPE_GCS

	defaultCachePersistIncrement = 2500
)

// Ensure the Source satisfies the interfaces at compile time.
var (
	_ sources.Source                 = (*Source)(nil)
	_ sources.SourceUnitEnumChunker  = (*Source)(nil)
	_ sources.SourceUnitUnmarshaller = (*Source)(nil)
)

// Type returns the type of source.
// It is used for matching source types in configuration and job input.
func (s *Source) Type() sourcespb.SourceType {
	return SourceType
}

// SourceID number for GCS Source.
func (s *Source) SourceID() sources.SourceID {
	return s.sourceId
}

// JobID number for GCS Source.
func (s *Source) JobID() sources.JobID {
	return s.jobId
}

type objectManager interface {
	ListBuckets(context.Context) ([]string, error)
	ListObjects(context.Context) (chan io.Reader, error)
	BucketObjects(ctx context.Context, bucket, startOffset string, emit func(object)) error
	Attributes(ctx context.Context) (*attributes, error)
}

// Source represents a GCS source.
type Source struct {
	name        string
	jobId       sources.JobID
	sourceId    sources.SourceID
	concurrency int
	verify      bool

	gcsManager objectManager
	stats      *attributes
	chunksCh   chan *sources.Chunk
	// objectPool caps how many objects ChunkUnit scans at once, across all
	// units, since SourceManager chunks several units in parallel.
	objectPool *errgroup.Group

	mu               sync.Mutex
	sources.Progress // progress is not thread safe
}

// persistableCache is a wrapper around cache.Cache that allows
// for the persistence of the cache contents in the Progress of the source
// at given increments.
type persistableCache struct {
	persistIncrement int
	cache.Cache[string]
	*sources.Progress
}

func newPersistableCache(increment int, cache cache.Cache[string], p *sources.Progress) *persistableCache {
	return &persistableCache{
		persistIncrement: increment,
		Cache:            cache,
		Progress:         p,
	}
}

// Set overrides the cache Set method of the cache to enable the persistence
// of the cache contents the Progress of the source at given increments.
func (c *persistableCache) Set(key string, val string) {
	c.Cache.Set(key, val)
	if ok, contents := c.shouldPersist(); ok {
		c.EncodedResumeInfo = contents
	}
}

func (c *persistableCache) shouldPersist() (bool, string) {
	if c.Count()%c.persistIncrement != 0 {
		return false, ""
	}
	return true, c.Contents()
}

// Init returns an initialized GCS source.
func (s *Source) Init(aCtx context.Context, name string, id sources.JobID, sourceID sources.SourceID, verify bool, connection *anypb.Any, concurrency int) error {
	s.name = name
	s.verify = verify
	s.sourceId = sourceID
	s.jobId = id
	s.concurrency = concurrency

	var conn sourcespb.GCS
	err := anypb.UnmarshalTo(connection, &conn, proto.UnmarshalOptions{})
	if err != nil {
		return errors.WrapPrefix(err, "error unmarshalling connection", 0)
	}

	gcsManager, err := configureGCSManager(aCtx, &conn, concurrency)
	if err != nil {
		return err
	}
	s.gcsManager = gcsManager
	s.objectPool = newObjectPool(gcsManager.concurrency)

	aCtx.Logger().V(1).Info("GCS source initialized",
		"auth_method", authMethod(&conn),
		"project_id", conn.ProjectId,
		"include_buckets", len(conn.GetIncludeBuckets()),
		"exclude_buckets", len(conn.GetExcludeBuckets()),
		"include_objects", len(conn.GetIncludeObjects()),
		"exclude_objects", len(conn.GetExcludeObjects()),
		"max_object_size", gcsManager.maxObjectSize,
		"concurrency", gcsManager.concurrency,
	)

	if err := s.enumerate(aCtx); err != nil {
		return fmt.Errorf("error enumerating buckets and objects: %w", err)
	}

	return nil
}

// authMethod names the credential type for logs. It never returns the credential.
func authMethod(conn *sourcespb.GCS) string {
	switch conn.Credential.(type) {
	case *sourcespb.GCS_ApiKey:
		return "api_key"
	case *sourcespb.GCS_ServiceAccountFile:
		return "service_account_file"
	case *sourcespb.GCS_JsonServiceAccount:
		return "json_service_account"
	case *sourcespb.GCS_Adc:
		return "adc"
	case *sourcespb.GCS_Unauthenticated:
		return "unauthenticated"
	case *sourcespb.GCS_Oauth:
		return "oauth"
	default:
		return "unknown"
	}
}

func configureGCSManager(aCtx context.Context, conn *sourcespb.GCS, concurrency int) (*gcsManager, error) {
	if conn == nil {
		return nil, fmt.Errorf("GCS connection is nil, cannot configure GCS manager")
	}

	var gcsManagerAuthOption gcsManagerOption

	switch conn.Credential.(type) {
	case *sourcespb.GCS_ApiKey:
		gcsManagerAuthOption = withAPIKey(aCtx, conn.GetApiKey())
		log.RedactGlobally(conn.GetApiKey())
	case *sourcespb.GCS_ServiceAccountFile:
		b, err := os.ReadFile(conn.GetServiceAccountFile())
		if err != nil {
			return nil, fmt.Errorf("error reading GCS JSON Service Account file: %w", err)
		}
		gcsManagerAuthOption = withJSONServiceAccount(aCtx, b)
	case *sourcespb.GCS_JsonServiceAccount:
		gcsManagerAuthOption = withJSONServiceAccount(aCtx, []byte(conn.GetJsonServiceAccount()))
	case *sourcespb.GCS_Adc:
		gcsManagerAuthOption = withDefaultADC(aCtx)
	case *sourcespb.GCS_Unauthenticated:
		gcsManagerAuthOption = withoutAuthentication(aCtx)
	case *sourcespb.GCS_Oauth:
		client, err := oauth2Client(aCtx, conn.GetOauth())
		if err != nil {
			return nil, fmt.Errorf("error creating oauth2 client: %w", err)
		}
		gcsManagerAuthOption = withHTTPClient(aCtx, client)
	default:
		return nil, fmt.Errorf("unknown GCS authentication type: %T", conn.Credential)

	}

	gcsManagerOpts := []gcsManagerOption{
		withConcurrency(concurrency),
		withMaxObjectSize(conn.MaxObjectSize),
		gcsManagerAuthOption,
	}
	if setGCSManagerBucketOptions(conn) != nil {
		gcsManagerOpts = append(gcsManagerOpts, setGCSManagerBucketOptions(conn))
	}
	if setGCSManagerObjectOptions(conn) != nil {
		gcsManagerOpts = append(gcsManagerOpts, setGCSManagerObjectOptions(conn))
	}

	gcsManager, err := newGCSManager(aCtx, conn.ProjectId, gcsManagerOpts...)
	if err != nil {
		return nil, fmt.Errorf("error creating GCS manager: %w", err)
	}

	return gcsManager, nil
}

func oauth2Client(ctx context.Context, creds *credentialspb.Oauth2) (*http.Client, error) {
	if creds == nil {
		return nil, fmt.Errorf("oauth2 credentials are required")
	}
	if creds.GetClientId() == "" || creds.GetRefreshToken() == "" || creds.GetAccessToken() == "" {
		return nil, fmt.Errorf("oauth2 credentials are incomplete, client_id, refresh_token, and access_token are required")
	}

	conf := &oauth2.Config{
		ClientID: creds.GetClientId(),
		Scopes:   []string{storage.ScopeReadOnly},
		Endpoint: oauth2.Endpoint{
			AuthURL:  endpoints.Google.AuthURL,
			TokenURL: endpoints.Google.TokenURL,
		},
	}

	tok := &oauth2.Token{
		AccessToken:  creds.GetAccessToken(),
		RefreshToken: creds.GetRefreshToken(),
	}

	return conf.Client(ctx, tok), nil
}

func setGCSManagerBucketOptions(conn *sourcespb.GCS) gcsManagerOption {
	return setGCSManagerOptions(conn.GetIncludeBuckets(), conn.GetExcludeBuckets(), withIncludeBuckets, withExcludeBuckets)
}

func setGCSManagerObjectOptions(conn *sourcespb.GCS) gcsManagerOption {
	return setGCSManagerOptions(conn.GetIncludeObjects(), conn.GetExcludeObjects(), withIncludeObjects, withExcludeObjects)
}

func setGCSManagerOptions(include, exclude []string, includeFn, excludeFn func([]string) gcsManagerOption) gcsManagerOption {
	// Only allow one of include/exclude to be set.
	// If both are set, include takes precedence.
	if len(include) > 0 {
		return includeFn(include)
	}
	if len(exclude) > 0 {
		return excludeFn(exclude)
	}

	return nil
}

// enumerate all the objects and buckets in the source.
// This will be used to calculate progress.
func (s *Source) enumerate(ctx context.Context) error {
	stats, err := s.gcsManager.Attributes(ctx)
	if err != nil {
		return fmt.Errorf("error getting attributes during enumeration: %w", err)
	}
	s.stats = stats

	return nil
}

// Enumerate implements the SourceUnitEnumerator interface. It reports one unit
// per bucket, using the same bucket filters as Chunks. A failed bucket listing
// is reported to the UnitReporter rather than returned.
func (s *Source) Enumerate(ctx context.Context, reporter sources.UnitReporter) error {
	buckets, err := s.gcsManager.ListBuckets(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return reporter.UnitErr(ctx, err)
	}

	for _, bkt := range buckets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := reporter.UnitOk(ctx, GCSSourceUnit{Bucket: bkt}); err != nil {
			return err
		}
	}
	return nil
}

// UnmarshalSourceUnit implements the SourceUnitUnmarshaller interface. It
// accepts three shapes: the persisted envelope carrying unit_data (round-trips
// the unit exactly), the envelope without unit_data (rebuilt from id), and a
// bare GCSSourceUnit.
func (s *Source) UnmarshalSourceUnit(data []byte) (sources.SourceUnit, error) {
	var envelope unitEnvelope
	if err := json.Unmarshal(data, &envelope); err == nil && envelope.Kind == string(SourceUnitKindBucket) {
		if envelope.UnitData != "" {
			if decoded, err := base64.StdEncoding.DecodeString(envelope.UnitData); err == nil {
				var unit GCSSourceUnit
				if json.Unmarshal(decoded, &unit) == nil && unit.Bucket != "" {
					return unit, nil
				}
			}
		}
		if envelope.ID != "" {
			return GCSSourceUnit{Bucket: envelope.ID}, nil
		}
	}

	var unit GCSSourceUnit
	if err := json.Unmarshal(data, &unit); err != nil {
		return nil, err
	}
	if unit.Bucket == "" {
		return nil, fmt.Errorf("not a GCS bucket unit")
	}
	return unit, nil
}

// ChunkUnit implements the SourceUnitChunker interface. It scans every object
// in the unit's bucket. A failed object listing is reported against the unit,
// as S3 does. An object that can't be read or scanned is only logged, as in
// Chunks.
//
// Progress is saved per bucket under its unit ID. A restarted job restores it,
// so a bucket scanned to the end is skipped, and any other bucket lists from
// its saved watermark instead of from the top.
func (s *Source) ChunkUnit(ctx context.Context, unit sources.SourceUnit, reporter sources.ChunkReporter) error {
	gcsUnit, ok := unit.(GCSSourceUnit)
	if !ok {
		return fmt.Errorf("expected GCSSourceUnit, got %T", unit)
	}
	ctx = context.WithValue(ctx, "bucket", gcsUnit.Bucket)

	unitID, _ := gcsUnit.SourceUnitID()
	resume := newBucketResume(s.GetEncodedResumeInfoFor(unitID), func(encoded string) {
		s.SetEncodedResumeInfoFor(unitID, encoded)
	})
	if resume.done() {
		ctx.Logger().V(2).Info("Skipping bucket", "reason", "already scanned by this job")
		return nil
	}

	var wg sync.WaitGroup
	listErr := s.gcsManager.BucketObjects(ctx, gcsUnit.Bucket, resume.startOffset(), func(o object) {
		resume.start(ctx, o.name)
		wg.Add(1)
		s.objectPool.Go(func() error {
			defer wg.Done()
			// After a pause or stop, objects still waiting for a worker are
			// left unfinished for the restart instead of being started.
			if ctx.Err() != nil {
				return nil
			}
			objCtx := context.WithValue(ctx, "object", o.name)
			objCtx.Logger().V(3).Info("Scanning object", "size", o.size)
			if err := s.processObject(objCtx, o, reporter); err != nil && objCtx.Err() == nil {
				objCtx.Logger().Error(err, "Error scanning object")
			}
			// A scan cut short by a pause or stop is not finished, so a
			// restart scans the object again.
			if objCtx.Err() == nil {
				resume.finish(o.name)
			}
			return nil
		})
	})
	wg.Wait()

	if listErr == nil && ctx.Err() == nil {
		resume.markDone()
	} else {
		resume.flush()
	}

	// A pause or stop cuts the listing off. That is not a failure of the bucket.
	if listErr == nil || ctx.Err() != nil {
		return nil
	}
	// Reports are stored outside the logs, so log redaction doesn't cover
	// them. Drop the request URL, which carries an API key.
	return reporter.ChunkErr(ctx, fmt.Errorf("failed to list objects in bucket %q: %s", gcsUnit.Bucket, errWithoutURL(listErr)))
}

func newObjectPool(limit int) *errgroup.Group {
	pool := new(errgroup.Group)
	pool.SetLimit(limit)
	return pool
}

// Chunks emits chunks of bytes over a channel.
func (s *Source) Chunks(ctx context.Context, chunksChan chan *sources.Chunk, _ ...sources.ChunkingTarget) error {
	persistableCache := s.setupCache(ctx)

	objectCh, err := s.gcsManager.ListObjects(ctx)
	if err != nil {
		return fmt.Errorf("error listing objects: %w", err)
	}
	s.chunksCh = chunksChan
	s.Message = "starting to process objects..."

	var wg sync.WaitGroup
	for obj := range objectCh {
		o, ok := obj.(object)
		if !ok {
			ctx.Logger().Error(fmt.Errorf("unexpected object type: %T", obj), "GCS source unexpected object type")
			continue
		}

		if persistableCache.Exists(o.md5) {
			ctx.Logger().V(4).Info("Skipping object", "bucket", o.bucket, "object", o.name, "reason", "already scanned")
			continue
		}

		wg.Add(1)
		go func(obj object) {
			defer wg.Done()

			objCtx := context.WithValues(ctx, "bucket", o.bucket, "object", o.name)
			objCtx.Logger().V(3).Info("Scanning object", "size", o.size)
			if err := s.processObject(objCtx, o, sources.ChanReporter{Ch: s.chunksCh}); err != nil {
				if objCtx.Err() == nil {
					objCtx.Logger().Error(err, "Error scanning object")
				}
				return
			}
			s.setProgress(o.md5, persistableCache)
		}(o)
	}
	wg.Wait()

	s.completeProgress(ctx)
	return nil
}

func (s *Source) setupCache(ctx context.Context) *persistableCache {
	var c cache.Cache[string]
	if s.EncodedResumeInfo != "" {
		keys := strings.Split(s.EncodedResumeInfo, ",")
		entries := make([]simple.CacheEntry[string], len(keys))
		for i, val := range keys {
			entries[i] = simple.CacheEntry[string]{Key: val, Value: val}
		}

		c = simple.NewCacheWithData[string](entries)
		ctx.Logger().V(1).Info("Resuming from saved progress", "num_entries", len(entries))
	} else {
		c = simple.NewCache[string]()
	}

	// TODO (ahrav): Make this configurable via conn.
	persistCache := newPersistableCache(defaultCachePersistIncrement, c, &s.Progress)
	return persistCache
}

func (s *Source) setProgress(md5 string, cache cache.Cache[string]) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.SectionsCompleted++

	cache.Set(md5, md5)
	s.SectionsRemaining = int32(s.stats.numObjects)
	s.PercentComplete = int64(float64(s.SectionsCompleted) / float64(s.stats.numObjects) * 100)
}

func (s *Source) completeProgress(ctx context.Context) {
	ctx.Logger().Info("GCS source finished processing objects", "objects", s.stats.numObjects)
	s.Message = fmt.Sprintf("GCS source finished processing %d objects", s.stats.numObjects)
}

func (s *Source) processObject(ctx context.Context, o object, reporter sources.ChunkReporter) error {
	chunkSkel := &sources.Chunk{
		SourceName:   s.name,
		SourceType:   s.Type(),
		JobID:        s.JobID(),
		SourceID:     s.sourceId,
		SourceVerify: s.verify,
		SourceMetadata: &source_metadatapb.MetaData{
			Data: &source_metadatapb.MetaData_Gcs{
				Gcs: &source_metadatapb.GCS{
					Bucket:      o.bucket,
					Filename:    o.name,
					Link:        o.link,
					Email:       o.owner,
					ContentType: o.contentType,
					Acls:        o.acl,
					CreatedAt:   strconv.FormatInt(o.createdAt.Unix(), 10), // Unix time as string
					UpdatedAt:   o.updatedAt.String(),
				},
			},
		},
	}

	return handlers.HandleFile(ctx, io.NopCloser(o), chunkSkel, reporter)
}
