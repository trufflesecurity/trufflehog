// Check the [process flow](docs/process_flow.md) and [concurrency](docs/concurrency.md) docs for
// something of a structural overview

package engine

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adrg/strutil"
	"github.com/adrg/strutil/metrics"
	lru "github.com/hashicorp/golang-lru/v2"
	"google.golang.org/protobuf/proto"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/config"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/decoders"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/verifierauth"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/defaults"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
	"github.com/trufflesecurity/trufflehog/v3/pkg/giturl"
	"github.com/trufflesecurity/trufflehog/v3/pkg/output"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detectorspb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
	"github.com/trufflesecurity/trufflehog/v3/pkg/verificationcache"
)

var detectionTimeout = detectors.DefaultResponseTimeout

var errOverlap = errors.New(
	"more than one detector has found this result; for your safety, verification has been disabled. " +
		"You can override this behavior by using the --allow-verification-overlap flag",
)

var errDetectorPanic = errors.New("detector panicked")

// Metrics for the scan engine for external consumption.
type Metrics struct {
	BytesScanned           uint64
	ChunksScanned          uint64
	VerifiedSecretsFound   uint64
	UnverifiedSecretsFound uint64
	AvgDetectorTime        map[string]time.Duration

	scanStartTime time.Time
	ScanDuration  time.Duration
}

// runtimeMetrics for the scan engine for internal use by the engine.
type runtimeMetrics struct {
	mu sync.RWMutex
	Metrics
	detectorAvgTime sync.Map
}

// getScanDuration returns the duration of the scan.
// If the scan is still running, it returns the time since the scan started.
func (m *Metrics) getScanDuration() time.Duration {
	if m.ScanDuration == 0 {
		return time.Since(m.scanStartTime)
	}

	return m.ScanDuration
}

// ResultsDispatcher is an interface for dispatching findings of detected results.
// Implementations can vary from printing results to the console to sending results to an external system.
type ResultsDispatcher interface {
	Dispatch(ctx context.Context, result detectors.ResultWithMetadata) error
}

// Printer is used to format found results and output them to the user. Ex JSON, plain text, etc.
// Please note printer implementations SHOULD BE thread safe.
type Printer interface {
	Print(ctx context.Context, r *detectors.ResultWithMetadata) error
}

// PrinterDispatcher wraps an existing Printer implementation and adapts it to the ResultsDispatcher interface.
type PrinterDispatcher struct{ printer Printer }

// NewPrinterDispatcher creates a new PrinterDispatcher instance with the provided Printer.
func NewPrinterDispatcher(printer Printer) *PrinterDispatcher { return &PrinterDispatcher{printer} }

// Dispatch sends the result to the printer.
func (p *PrinterDispatcher) Dispatch(ctx context.Context, result detectors.ResultWithMetadata) error {
	return p.printer.Print(ctx, &result)
}

// Config used to configure the engine.
type Config struct {
	// Number of concurrent scanner workers,
	// also serves as a multiplier for other worker types (e.g., detector workers, notifier workers)
	Concurrency int

	ConfiguredSources             []sources.ConfiguredSource
	Decoders                      []decoders.Decoder
	Detectors                     []detectors.Detector
	DetectorVerificationOverrides map[config.DetectorID]bool
	IncludeDetectors              string
	ExcludeDetectors              string
	CustomVerifiersOnly           bool
	VerifierEndpoints             map[string]string

	// VerifierAuth authenticates verification requests to custom verifier
	// endpoints that sit behind an auth proxy. It is keyed like the parsed
	// VerifierEndpoints, and every entry must have a matching
	// VerifierEndpoints entry: auth only ever applies to configured
	// endpoints. Detectors receive it through VerifierAuthCustomizer and
	// attach the token inside their own HTTP client, so verification still
	// runs through each detector's FromData.
	VerifierAuth map[config.DetectorID]*verifierauth.Config

	// Verify determines whether the scanner will verify candidate secrets.
	Verify bool

	// Defines which results will be notified by the engine
	// (e.g., verified, unverified, unknown)
	Results               map[string]struct{}
	LogFilteredUnverified bool

	// FilterEntropy filters out unverified results using Shannon entropy.
	FilterEntropy float64
	// FilterUnverified sets the filterUnverified flag on the engine. If set to
	// true, the engine will only return the first unverified result for a chunk for a detector.
	FilterUnverified      bool
	ShouldScanEntireChunk bool

	// NoIgnoreTag disables the "trufflehog:ignore" tag. If set to true, results are
	// reported even when the line they were found on carries the tag.
	NoIgnoreTag bool

	Dispatcher ResultsDispatcher

	// SourceManager orchestrates source enumeration and concurrent chunk production.
	// The engine consumes chunks from its output channel via ChunksChan, and during
	// Finish it calls SourceManager.Wait() to drain in-flight work before closing the
	// downstream channels. Callers construct and own the SourceManager; the engine
	// neither creates nor closes it.
	SourceManager *sources.SourceManager

	// PrintAvgDetectorTime sets the printAvgDetectorTime flag on the engine. If set to
	// true, the engine will print the average time taken by each detector.
	// This option allows us to measure the time taken for each detector ONLY if
	// the engine is configured to print the results.
	// Calculating the average time taken by each detector is an expensive operation
	// and should be avoided unless specified by the user.
	PrintAvgDetectorTime bool

	// VerificationOverlap determines whether the scanner will attempt to verify candidate secrets
	// that have been detected by multiple detectors.
	// By default, it is set to true.
	VerificationOverlap bool

	// DetectorWorkerMultiplier is used to determine the number of detector workers to spawn.
	DetectorWorkerMultiplier int

	// NotificationWorkerMultiplier is used to determine the number of notification workers to spawn.
	NotificationWorkerMultiplier int

	// VerificationOverlapWorkerMultiplier is used to determine the number of verification overlap workers to spawn.
	VerificationOverlapWorkerMultiplier int

	VerificationResultCache  verificationcache.ResultCache
	VerificationCacheMetrics verificationcache.MetricsReporter

	// MaxDecodeDepth is the maximum number of iterative decoding passes per chunk.
	// When a decoder transforms data, all decoders are re-run on the output up to this limit.
	// 1 = single pass (no chaining), 2+ = chained (e.g., base64 inside UTF-16).
	// Default: 5.
	MaxDecodeDepth int

	// Max size of the deduplication LRU cache
	DedupeCacheSize int
}

// Engine represents the core scanning engine responsible for detecting secrets in input data.
// It manages the lifecycle of the scanning process, including initialization, worker management,
// and result notification. The engine is designed to be flexible and configurable, allowing for
// customization through various options and configurations.
type Engine struct {
	// CLI flags.
	concurrency       int
	decoders          []decoders.Decoder
	detectors         []detectors.Detector
	verificationCache *verificationcache.VerificationCache
	// Any detectors configured to override sources' verification flags
	detectorVerificationOverrides map[config.DetectorID]bool

	// filterUnverified is used to reduce the number of unverified results.
	// If there are multiple unverified results for the same chunk for the same detector,
	// only the first one will be kept.
	filterUnverified bool
	// entropyFilter is used to filter out unverified results using Shannon entropy.
	filterEntropy           float64
	notifyVerifiedResults   bool
	notifyUnverifiedResults bool
	notifyUnknownResults    bool
	retainFalsePositives    bool
	verificationOverlap     bool
	printAvgDetectorTime    bool
	// By default, the engine will only scan a subset of the chunk if a detector matches the chunk.
	// If this flag is set to true, the engine will scan the entire chunk.
	scanEntireChunk bool
	// noIgnoreTag disables the "trufflehog:ignore" tag, so tagged lines are still reported.
	noIgnoreTag bool

	// ahoCorasickHandler manages the Aho-Corasick trie and related keyword lookups.
	AhoCorasickCore *ahocorasick.Core

	// Engine synchronization primitives.
	sourceManager                 *sources.SourceManager
	results                       chan detectors.ResultWithMetadata
	detectableChunksChan          chan detectableChunk
	verificationOverlapChunksChan chan verificationOverlapChunk
	workersWg                     sync.WaitGroup
	verificationOverlapWg         sync.WaitGroup
	wgDetectorWorkers             sync.WaitGroup
	WgNotifier                    sync.WaitGroup

	// Runtime information.
	metrics runtimeMetrics
	// numFoundResults is used to keep track of the number of results found.
	numFoundResults uint32

	// ResultsDispatcher is used to send results.
	dispatcher ResultsDispatcher

	// dedupeCache is used to deduplicate results by comparing the
	// detector type, raw result, and source metadata
	dedupeCache *lru.Cache[string, struct{}]

	// verify determines whether the scanner will attempt to verify candidate secrets.
	verify bool

	// Note: bad hack only used for testing.
	verificationOverlapTracker *atomic.Int32

	// detectorWorkerMultiplier is used to calculate the number of detector workers.
	detectorWorkerMultiplier int
	// notificationWorkerMultiplier is used to calculate the number of notification workers.
	notificationWorkerMultiplier int
	// verificationOverlapWorkerMultiplier is used to calculate the number of verification overlap workers.
	verificationOverlapWorkerMultiplier int

	maxDecodeDepth int

	dedupeCacheSize int

	// runtimeCollector exposes live channel/worker/scan counters to Prometheus
	// while the engine is running. Set in Start, cleared in Finish.
	runtimeCollector *runtimeCollector
}

// NewEngine creates a new Engine instance with the provided configuration.
func NewEngine(ctx context.Context, cfg *Config) (*Engine, error) {
	verificationCache := verificationcache.New(cfg.VerificationResultCache, cfg.VerificationCacheMetrics)

	engine := &Engine{
		concurrency:                         cfg.Concurrency,
		decoders:                            cfg.Decoders,
		detectors:                           cfg.Detectors,
		verificationCache:                   verificationCache,
		dispatcher:                          cfg.Dispatcher,
		verify:                              cfg.Verify,
		filterUnverified:                    cfg.FilterUnverified,
		filterEntropy:                       cfg.FilterEntropy,
		printAvgDetectorTime:                cfg.PrintAvgDetectorTime,
		retainFalsePositives:                cfg.LogFilteredUnverified,
		verificationOverlap:                 cfg.VerificationOverlap,
		sourceManager:                       cfg.SourceManager,
		scanEntireChunk:                     cfg.ShouldScanEntireChunk,
		noIgnoreTag:                         cfg.NoIgnoreTag,
		detectorVerificationOverrides:       cfg.DetectorVerificationOverrides,
		detectorWorkerMultiplier:            cfg.DetectorWorkerMultiplier,
		notificationWorkerMultiplier:        cfg.NotificationWorkerMultiplier,
		verificationOverlapWorkerMultiplier: cfg.VerificationOverlapWorkerMultiplier,
		maxDecodeDepth:                      cfg.MaxDecodeDepth,
		dedupeCacheSize:                     cfg.DedupeCacheSize,
	}
	if engine.sourceManager == nil {
		return nil, fmt.Errorf("source manager is required")
	}

	engine.setDefaults(ctx)

	// Build include and exclude detector sets for filtering on engine initialization.
	includeDetectorSet, excludeDetectorSet, err := buildDetectorSets(cfg)
	if err != nil {
		return nil, err
	}

	// Apply include/exclude filters.
	var filters []func(detectors.Detector) bool

	if len(includeDetectorSet) > 0 {
		filters = append(filters, func(d detectors.Detector) bool {
			_, ok := getWithDetectorID(d, includeDetectorSet)
			return ok
		})
	}

	if len(excludeDetectorSet) > 0 {
		filters = append(filters, func(d detectors.Detector) bool {
			_, ok := getWithDetectorID(d, excludeDetectorSet)
			return !ok
		})
	}

	// Apply custom verifier endpoints to detectors that support it.
	detectorsWithCustomVerifierEndpoints, err := parseCustomVerifierEndpoints(cfg.VerifierEndpoints)
	if err != nil {
		return nil, err
	}
	// Auth misconfiguration is checked before any filter runs, because a
	// filter can only keep or drop a detector. Dropping a detector whose auth
	// can't be applied would silently remove it from the scan.
	if err := validateVerifierAuth(cfg.VerifierAuth, detectorsWithCustomVerifierEndpoints); err != nil {
		return nil, err
	}
	if len(detectorsWithCustomVerifierEndpoints) > 0 {
		filters = append(filters, func(d detectors.Detector) bool {
			urls, ok := getWithDetectorID(d, detectorsWithCustomVerifierEndpoints)
			if !ok {
				return true
			}
			customizer, ok := d.(detectors.EndpointCustomizer)
			if !ok {
				return false
			}

			if cfg.CustomVerifiersOnly && len(urls) > 0 {
				customizer.UseCloudEndpoint(false)
				customizer.UseFoundEndpoints(false)
			}

			if err := customizer.SetConfiguredEndpoints(urls...); err != nil {
				return false
			}

			// validateVerifierAuth has already confirmed this detector type
			// supports auth, so the type assertion only fails for a detector
			// instance that diverges from its registered default.
			if authCfg, ok := getWithDetectorID(d, cfg.VerifierAuth); ok && authCfg != nil {
				authCustomizer, ok := d.(detectors.VerifierAuthCustomizer)
				if !ok {
					return false
				}
				authCustomizer.SetVerifierAuth(authCfg)
			}

			return true
		})
	}
	engine.applyFilters(filters...)

	if results := cfg.Results; len(results) > 0 {
		_, ok := results["verified"]
		engine.notifyVerifiedResults = ok

		_, ok = results["unknown"]
		engine.notifyUnknownResults = ok

		_, ok = results["unverified"]
		engine.notifyUnverifiedResults = ok

		if _, ok = results["filtered_unverified"]; ok {
			engine.retainFalsePositives = ok
			engine.notifyUnverifiedResults = ok
		}
	}

	if err := engine.initialize(ctx); err != nil {
		return nil, err
	}

	return engine, nil
}

// SetDetectorTimeout sets the maximum timeout for each detector to scan a chunk.
func SetDetectorTimeout(timeout time.Duration) { detectionTimeout = timeout }

// setDefaults ensures that if specific engine properties aren't provided,
// they're set to reasonable default values. It makes the engine robust to
// incomplete configuration.
func (e *Engine) setDefaults(ctx context.Context) {
	if e.concurrency == 0 {
		numCPU := runtime.NumCPU()
		ctx.Logger().Info("No concurrency specified, defaulting to max", "cpu", numCPU)
		e.concurrency = numCPU
	}

	if e.detectorWorkerMultiplier < 1 {
		// bound by net i/o so it's higher than other workers
		e.detectorWorkerMultiplier = 8
	}

	if e.notificationWorkerMultiplier < 1 {
		e.notificationWorkerMultiplier = 1
	}

	if e.verificationOverlapWorkerMultiplier < 1 {
		e.verificationOverlapWorkerMultiplier = 1
	}

	if e.maxDecodeDepth < 1 {
		e.maxDecodeDepth = 1
	}

	// Default decoders handle common encoding formats.
	if len(e.decoders) == 0 {
		e.decoders = decoders.DefaultDecoders()
	}

	// Only use the default detectors if none are provided.
	if len(e.detectors) == 0 {
		e.detectors = defaults.DefaultDetectors()
	}

	if e.dispatcher == nil {
		e.dispatcher = NewPrinterDispatcher(new(output.PlainPrinter))
	}
	e.notifyVerifiedResults = true
	e.notifyUnverifiedResults = true
	e.notifyUnknownResults = true

	ctx.Logger().V(4).Info("default engine options set")
}

func buildDetectorSets(cfg *Config) (map[config.DetectorID]struct{}, map[config.DetectorID]struct{}, error) {
	includeList, err := config.ParseDetectors(cfg.IncludeDetectors)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid include list detector configuration: %w", err)
	}
	excludeList, err := config.ParseDetectors(cfg.ExcludeDetectors)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid exclude list detector configuration: %w", err)
	}

	includeDetectorSet := detectorTypeToSet(includeList)
	excludeDetectorSet := detectorTypeToSet(excludeList)

	// Verify that all the user-provided detectors support the optional
	// detector features.
	if id, err := verifyDetectorsAreVersioner(includeDetectorSet); err != nil {
		return nil, nil, fmt.Errorf("invalid include list detector configuration id %v: %w", id, err)
	}

	if id, err := verifyDetectorsAreVersioner(excludeDetectorSet); err != nil {
		return nil, nil, fmt.Errorf("invalid exclude list detector configuration id %v: %w", id, err)
	}

	return includeDetectorSet, excludeDetectorSet, nil
}

func parseCustomVerifierEndpoints(endpoints map[string]string) (map[config.DetectorID][]string, error) {
	if len(endpoints) == 0 {
		return nil, nil
	}

	customVerifierEndpoints, err := config.ParseVerifierEndpoints(endpoints)
	if err != nil {
		return nil, fmt.Errorf("invalid verifier detector configuration: %w", err)
	}

	if id, err := verifyDetectorsAreVersioner(customVerifierEndpoints); err != nil {
		return nil, fmt.Errorf("invalid verifier detector configuration id %v: %w", id, err)
	}
	// Extra check for endpoint customization.
	isEndpointCustomizer := defaults.DefaultDetectorTypesImplementing[detectors.EndpointCustomizer]()
	for id := range customVerifierEndpoints {
		if _, ok := isEndpointCustomizer[id.ID]; !ok {
			return nil, fmt.Errorf("endpoint provided but detector does not support endpoint customization: %w", err)
		}
	}
	return customVerifierEndpoints, nil
}

// validateVerifierAuth rejects verifier auth that could not take effect:
// auth for a detector with no custom verifier endpoints (auth only ever
// applies to configured endpoints) and auth for a detector type that cannot
// accept it. Either would otherwise send requests to the auth proxy without
// the token, which typically reads as every secret being unverified.
func validateVerifierAuth(auth map[config.DetectorID]*verifierauth.Config, endpoints map[config.DetectorID][]string) error {
	if len(auth) == 0 {
		return nil
	}
	supportsAuth := defaults.DefaultDetectorTypesImplementing[detectors.VerifierAuthCustomizer]()
	for id, authCfg := range auth {
		if authCfg == nil {
			continue
		}
		if _, ok := endpoints[id]; !ok {
			return fmt.Errorf("verifier auth configured for detector %q without custom verifier endpoints", id.String())
		}
		if _, ok := supportsAuth[id.ID]; !ok {
			return fmt.Errorf("verifier auth configured for detector %q, which does not support verifier auth", id.String())
		}
	}
	return nil
}

// detectorTypeToSet is a helper function to convert a slice of detector IDs into a set.
func detectorTypeToSet(detectors []config.DetectorID) map[config.DetectorID]struct{} {
	out := make(map[config.DetectorID]struct{}, len(detectors))
	for _, d := range detectors {
		out[d] = struct{}{}
	}
	return out
}

// getWithDetectorID is a helper function to get a value from a map using a
// detector's ID. This function behaves like a normal map lookup, with an extra
// step of checking for the non-specific version of a detector.
func getWithDetectorID[T any](d detectors.Detector, data map[config.DetectorID]T) (T, bool) {
	key := config.GetDetectorID(d)
	// Check if the specific ID is provided.
	if t, ok := data[key]; ok || key.Version == 0 {
		return t, ok
	}
	// Check if the generic type is provided without a version.
	// This means "all" versions of a type.
	key.Version = 0
	t, ok := data[key]
	return t, ok
}

// verifyDetectorsAreVersioner checks all keys in a provided map to verify the
// provided type is actually a Versioner.
func verifyDetectorsAreVersioner[T any](data map[config.DetectorID]T) (config.DetectorID, error) {
	isVersioner := defaults.DefaultDetectorTypesImplementing[detectors.Versioner]()
	for id := range data {
		if id.Version == 0 {
			// Version not provided.
			continue
		}
		if _, ok := isVersioner[id.ID]; ok {
			// Version provided for a Versioner detector.
			continue
		}
		// Version provided on a non-Versioner detector.
		return id, fmt.Errorf("version provided but detector does not have a version")
	}
	return config.DetectorID{}, nil
}

// applyFilters applies a variable number of filters to the detectors.
func (e *Engine) applyFilters(filters ...func(detectors.Detector) bool) {
	for _, filter := range filters {
		e.detectors = filterDetectors(filter, e.detectors)
	}
}

func filterDetectors(filterFunc func(detectors.Detector) bool, input []detectors.Detector) []detectors.Detector {
	var out []detectors.Detector
	for _, detector := range input {
		if filterFunc(detector) {
			out = append(out, detector)
		}
	}
	return out
}

// initialize prepares the engine's internal structures. The LRU cache optimizes
// deduplication efforts, allowing the engine to quickly check if a chunk has
// been processed before, thereby saving computational overhead.
func (e *Engine) initialize(ctx context.Context) error {
	if e.dedupeCacheEnabled() {
		cache, err := lru.New[string, struct{}](e.dedupeCacheSize)
		if err != nil {
			return fmt.Errorf("failed to initialize LRU cache: %w", err)
		}

		e.dedupeCache = cache
	}

	const (
		// detectableChunksChanMultiplier is set to accommodate a high number of concurrent worker goroutines.
		// This multiplier ensures that the detectableChunksChan channel has sufficient buffer capacity
		// to hold messages from multiple worker groups (detector workers/ verificationOverlap workers) without blocking.
		// A large buffer helps accommodate for the fact workers are producing data at a faster rate
		// than it can be consumed.
		detectableChunksChanMultiplier = 50
		// verificationOverlapChunksChanMultiplier uses a smaller buffer compared to detectableChunksChanMultiplier.
		// This reflects the anticipated lower volume of data that needs re-verification.
		// The buffer size is a trade-off between memory usage and the need to prevent blocking.
		verificationOverlapChunksChanMultiplier = 25
		resultsChanMultiplier                   = detectableChunksChanMultiplier
	)

	// Channels are used for communication between different parts of the engine,
	// ensuring that data flows smoothly without race conditions.
	// The buffer sizes for these channels are set to multiples of defaultChannelBuffer,
	// considering the expected concurrency and workload in the system.
	e.detectableChunksChan = make(chan detectableChunk, defaultChannelBuffer*detectableChunksChanMultiplier)
	e.verificationOverlapChunksChan = make(
		chan verificationOverlapChunk, defaultChannelBuffer*verificationOverlapChunksChanMultiplier,
	)
	e.results = make(chan detectors.ResultWithMetadata, defaultChannelBuffer*resultsChanMultiplier)
	ctx.Logger().V(4).Info("engine initialized")

	// Configure the EntireChunkSpanCalculator if the engine is set to scan the entire chunk.
	var ahoCOptions []ahocorasick.CoreOption
	if e.scanEntireChunk {
		ahoCOptions = append(ahoCOptions, ahocorasick.WithSpanCalculator(new(ahocorasick.EntireChunkSpanCalculator)))
	}

	ctx.Logger().V(4).Info("setting up aho-corasick core")
	e.AhoCorasickCore = ahocorasick.NewAhoCorasickCore(e.detectors, ahoCOptions...)
	ctx.Logger().V(4).Info("set up aho-corasick core")

	return nil
}

func (e *Engine) dedupeCacheEnabled() bool {
	return e.dedupeCacheSize > 0
}

const ignoreTag = "trufflehog:ignore"

// AhoCorasickCoreKeywords returns a set of keywords that the engine's
// AhoCorasickCore is using.
func (e *Engine) AhoCorasickCoreKeywords() map[string]struct{} {
	// Turn AhoCorasick keywordsToDetectors into a map of keywords
	keywords := make(map[string]struct{})
	for key := range e.AhoCorasickCore.KeywordsToDetectors() {
		keywords[key] = struct{}{}
	}
	return keywords
}

// HasFoundResults returns true if any results are found.
func (e *Engine) HasFoundResults() bool {
	return atomic.LoadUint32(&e.numFoundResults) > 0
}

// GetMetrics returns a copy of Metrics.
// It's safe for concurrent use, and the caller can't modify the original data.
func (e *Engine) GetMetrics() Metrics {
	e.metrics.mu.RLock()
	defer e.metrics.mu.RUnlock()

	result := e.metrics.Metrics
	result.AvgDetectorTime = make(map[string]time.Duration, len(e.metrics.AvgDetectorTime))

	for detectorName, durations := range e.DetectorAvgTime() {
		var total time.Duration
		for _, d := range durations {
			total += d
		}
		avgDuration := total / time.Duration(len(durations))
		result.AvgDetectorTime[detectorName] = avgDuration
	}

	result.ScanDuration = e.metrics.getScanDuration()

	return result
}

// GetDetectorsMetrics returns a copy of the average time taken by each detector.
func (e *Engine) GetDetectorsMetrics() map[string]time.Duration {
	e.metrics.mu.RLock()
	defer e.metrics.mu.RUnlock()

	result := make(map[string]time.Duration, len(defaults.DefaultDetectors()))
	for detectorName, durations := range e.DetectorAvgTime() {
		var total time.Duration
		for _, d := range durations {
			total += d
		}
		avgDuration := total / time.Duration(len(durations))
		result[detectorName] = avgDuration
	}

	return result
}

// DetectorAvgTime returns the average time taken by each detector.
func (e *Engine) DetectorAvgTime() map[string][]time.Duration {
	logger := context.Background().Logger()
	avgTime := map[string][]time.Duration{}
	e.metrics.detectorAvgTime.Range(func(k, v any) bool {
		key, ok := k.(string)
		if !ok {
			logger.Info("expected detectorAvgTime key to be a string")
			return true
		}

		value, ok := v.([]time.Duration)
		if !ok {
			logger.Info("expected detectorAvgTime value to be []time.Duration")
			return true
		}
		avgTime[key] = value
		return true
	})
	return avgTime
}

// Start initializes and activates the engine's processing pipeline.
// It sets up various default configurations, prepares lookup structures for
// detectors, and kickstarts all necessary workers. Once started, the engine
// begins processing input data to identify secrets.
func (e *Engine) Start(ctx context.Context) {
	e.metrics = runtimeMetrics{Metrics: Metrics{scanStartTime: time.Now()}}
	e.sanityChecks(ctx)
	e.registerRuntimeMetrics(ctx)
	e.startWorkers(ctx)
}

var defaultChannelBuffer = runtime.NumCPU()

// Sanity check detectors for duplicate configuration. Only log in case
// a detector has been configured in a way that isn't represented by
// the DetectorID (type and version).
func (e *Engine) sanityChecks(ctx context.Context) {
	seenDetectors := make(map[config.DetectorID]struct{}, len(e.detectors))
	for _, det := range e.detectors {
		id := config.GetDetectorID(det)
		if _, ok := seenDetectors[id]; ok && id.ID != detector_typepb.DetectorType_CustomRegex {
			ctx.Logger().Info("possible duplicate detector configured", "detector", id)
		}
		seenDetectors[id] = struct{}{}
	}
}

// startWorkers initiates all necessary workers. Workers handle processing of
// chunks concurrently. Separating the initialization of different types of
// workers helps in scalability and makes it easier to diagnose issues.
func (e *Engine) startWorkers(ctx context.Context) {
	// Scanner workers process input data and extract chunks for detectors.
	e.startScannerWorkers(ctx)

	// Detector workers apply keyword matching, regexes and API calls to detect secrets in chunks.
	e.startDetectorWorkers(ctx)

	// verificationOverlap workers handle verification of chunks that have been detected by multiple detectors.
	// They ensure that verification is disabled for any secrets that have been detected by multiple detectors.
	e.startVerificationOverlapWorkers(ctx)

	// ResultsDispatcher workers communicate detected issues to the user or any downstream systems.
	// We want 1/4th of the notifier workers as the number of scanner workers.
	e.startNotifierWorkers(ctx)
}

func (e *Engine) startScannerWorkers(ctx context.Context) {
	ctx.Logger().V(2).Info("starting scanner workers", "count", e.concurrency)
	for worker := uint64(0); worker < uint64(e.concurrency); worker++ {
		e.workersWg.Add(1)
		go func() {
			ctx := context.WithValue(ctx, "scanner_worker_id", common.RandomID(5))
			defer common.Recover(ctx)
			defer e.workersWg.Done()
			e.scannerWorker(ctx)
		}()
	}
}

func (e *Engine) startDetectorWorkers(ctx context.Context) {
	numWorkers := e.concurrency * e.detectorWorkerMultiplier

	ctx.Logger().V(2).Info("starting detector workers", "count", numWorkers)
	for worker := 0; worker < numWorkers; worker++ {
		e.wgDetectorWorkers.Add(1)
		go func() {
			ctx := context.WithValue(ctx, "detector_worker_id", common.RandomID(5))
			defer common.Recover(ctx)
			defer e.wgDetectorWorkers.Done()
			e.detectorWorker(ctx)
		}()
	}
}

func (e *Engine) startVerificationOverlapWorkers(ctx context.Context) {
	numWorkers := e.concurrency * e.verificationOverlapWorkerMultiplier

	ctx.Logger().V(2).Info("starting verificationOverlap workers", "count", numWorkers)
	for worker := 0; worker < numWorkers; worker++ {
		e.verificationOverlapWg.Add(1)
		go func() {
			ctx := context.WithValue(ctx, "verification_overlap_worker_id", common.RandomID(5))
			defer common.Recover(ctx)
			defer e.verificationOverlapWg.Done()
			e.verificationOverlapWorker(ctx)
		}()
	}
}

func (e *Engine) startNotifierWorkers(ctx context.Context) {
	numWorkers := e.notificationWorkerMultiplier * e.concurrency

	ctx.Logger().V(2).Info("starting notifier workers", "count", numWorkers)
	for worker := 0; worker < numWorkers; worker++ {
		e.WgNotifier.Add(1)
		go func() {
			ctx := context.WithValue(ctx, "notifier_worker_id", common.RandomID(5))
			defer common.Recover(ctx)
			defer e.WgNotifier.Done()
			e.notifierWorker(ctx)
		}()
	}
}

// Finish waits for running sources to complete and workers to finish scanning
// chunks before closing their respective channels. Once Finish is called, no
// more sources may be scanned by the engine.
func (e *Engine) Finish(ctx context.Context) error {
	defer common.RecoverWithExit(ctx)
	// Wait for the sources to finish putting chunks onto the chunks channel.
	err := e.sourceManager.Wait()

	e.workersWg.Wait() // Wait for the workers to finish scanning chunks.

	close(e.verificationOverlapChunksChan)
	e.verificationOverlapWg.Wait()

	close(e.detectableChunksChan)
	e.wgDetectorWorkers.Wait() // Wait for the detector workers to finish detecting chunks.

	close(e.results)    // Detector workers are done, close the results channel and call it a day.
	e.WgNotifier.Wait() // Wait for the notifier workers to finish notifying results.

	e.metrics.ScanDuration = time.Since(e.metrics.scanStartTime)

	e.unregisterRuntimeMetrics()

	return err
}

func (e *Engine) ChunksChan() <-chan *sources.Chunk {
	return e.sourceManager.Chunks()
}

func (e *Engine) ResultsChan() chan detectors.ResultWithMetadata {
	return e.results
}

// ScanChunk injects a chunk into the output stream of chunks to be scanned.
// This method should rarely be used. TODO(THOG-1577): Remove when dependencies
// no longer rely on this functionality.
func (e *Engine) ScanChunk(chunk *sources.Chunk) {
	e.sourceManager.ScanChunk(chunk)
}

// detectableChunk is a decoded chunk that is ready to be scanned by its detector.
type detectableChunk struct {
	detector *ahocorasick.DetectorMatch
	chunk    sources.Chunk
	decoder  detectorspb.DecoderType
	wgDoneFn func()
	verify   bool
}

// verificationOverlapChunk is a decoded chunk that has multiple detectors that match it.
// It will be initially processed with verification disabled, and then reprocessed with verification
// enabled if the same secret was not found by multiple detectors.
type verificationOverlapChunk struct {
	chunk                       sources.Chunk
	decoder                     detectorspb.DecoderType
	detectors                   []*ahocorasick.DetectorMatch
	verificationOverlapWgDoneFn func()
}

// iterativeDecode applies all decoders to data, then re-applies them to any
// new output, up to maxDepth passes. Each pass skips the PLAIN (UTF-8) decoder
// because all other decoders already produce valid UTF-8/ASCII output, so
// re-running PLAIN would only duplicate work without changing the data.
//
// The returned chunks include results from every depth level -- intermediate
// decoded forms are scanned, not just the final one, because a secret may only
// be recognizable at a particular decoding stage.
func iterativeDecode(chunk *sources.Chunk, allDecoders []decoders.Decoder, maxDepth int) []*decoders.DecodableChunk {
	var results []*decoders.DecodableChunk

	currentInputs := [][]byte{chunk.Data}
	var seen [][]byte

	for depth := 0; depth < maxDepth; depth++ {
		var nextInputs [][]byte

		for _, data := range currentInputs {
			for _, decoder := range allDecoders {
				// The PLAIN (UTF-8) decoder always returns non-nil and only transforms
				// invalid UTF-8 via extractSubstrings. All other decoders already produce
				// valid UTF-8/ASCII output, so re-running PLAIN at depth > 0 would just
				// duplicate detector work without ever changing the data.
				if depth > 0 && decoder.Type() == detectorspb.DecoderType_PLAIN {
					continue
				}

				chunkCopy := *chunk
				chunkCopy.Data = data
				decoded := decoder.FromChunk(&chunkCopy)
				if decoded == nil {
					continue
				}

				results = append(results, decoded)

				if depth+1 < maxDepth &&
					decoder.Type() != detectorspb.DecoderType_PLAIN &&
					!bytes.Equal(decoded.Data, data) &&
					!slices.ContainsFunc(seen, func(s []byte) bool { return bytes.Equal(s, decoded.Data) }) {

					seen = append(seen, decoded.Data)
					nextInputs = append(nextInputs, decoded.Data)
				}
			}
		}

		if len(nextInputs) == 0 {
			break
		}
		currentInputs = nextInputs
	}

	return results
}

func (e *Engine) scannerWorker(ctx context.Context) {
	var wgDetect sync.WaitGroup
	var wgVerificationOverlap sync.WaitGroup

	for chunk := range e.ChunksChan() {
		startTime := time.Now()
		sourceVerify := chunk.SourceVerify
		sourceTypeStr := chunk.SourceType.String()
		chunksEnteredStage.WithLabelValues("scanner", sourceTypeStr).Inc()

		chunk.OriginalData = chunk.Data
		decoded := iterativeDecode(chunk, e.decoders, e.maxDecodeDepth)

		for _, d := range decoded {
			matchingDetectors := e.AhoCorasickCore.FindDetectorMatches(d.Data)
			if len(matchingDetectors) == 0 {
				chunksDropped.WithLabelValues("scanner", "no_matching_detectors", sourceTypeStr).Inc()
				continue
			}
			if len(matchingDetectors) > 1 && !e.verificationOverlap {
				wgVerificationOverlap.Add(1)
				e.verificationOverlapChunksChan <- verificationOverlapChunk{
					chunk:                       *d.Chunk,
					detectors:                   matchingDetectors,
					decoder:                     d.DecoderType,
					verificationOverlapWgDoneFn: wgVerificationOverlap.Done,
				}
				continue
			}

			for _, detector := range matchingDetectors {
				wgDetect.Add(1)
				e.detectableChunksChan <- detectableChunk{
					chunk:    *d.Chunk,
					detector: detector,
					decoder:  d.DecoderType,
					verify:   e.shouldVerifyChunk(sourceVerify, detector, e.detectorVerificationOverrides),
					wgDoneFn: wgDetect.Done,
				}
			}
		}

		dataSize := float64(len(chunk.Data))

		scanBytesPerChunk.WithLabelValues(chunk.SourceType.String()).Observe(dataSize)
		jobBytesScanned.WithLabelValues(
			chunk.SourceType.String(),
			chunk.SourceName,
		).Add(dataSize)
		chunksScannedLatency.Observe(float64(time.Since(startTime).Microseconds()))
		jobChunksScanned.WithLabelValues(
			chunk.SourceType.String(),
			chunk.SourceName,
		).Inc()

		atomic.AddUint64(&e.metrics.ChunksScanned, 1)
		atomic.AddUint64(&e.metrics.BytesScanned, uint64(dataSize))
	}

	wgVerificationOverlap.Wait()
	wgDetect.Wait()
	ctx.Logger().V(4).Info("finished scanning chunks")
}

func (e *Engine) shouldVerifyChunk(
	sourceVerify bool,
	detector detectors.Detector,
	detectorVerificationOverrides map[config.DetectorID]bool,
) bool {
	// The verify flag takes precedence over the detector's verification flag.
	if !e.verify {
		return false
	}

	detectorId := config.DetectorID{ID: detector.Type(), Version: 0}

	if v, ok := detector.(detectors.Versioner); ok {
		detectorId.Version = v.Version()
	}

	if detectorVerify, ok := detectorVerificationOverrides[detectorId]; ok {
		return detectorVerify
	}

	// If the user is running with a detector verification override that does not specify a particular detector version,
	// then its override map entry will have version 0. We should check for that too, but if the detector being checked
	// doesn't have any version information then its version is 0, so we've already done the check, and we don't need to
	// do it a second time.
	if detectorId.Version != 0 {
		detectorId.Version = 0

		if detectorVerify, ok := detectorVerificationOverrides[detectorId]; ok {
			return detectorVerify
		}
	}

	return sourceVerify
}

// chunkSecretKey ties secrets to the specific detector that found them. This allows identifying identical
// credentials extracted by multiple different detectors processing the same chunk. Or duplicates found
// by the same detector in the chunk. Exact matches on lookup indicate a duplicate secret for a detector
// in that chunk - which is expected and not malicious. Those intra-detector dupes are still verified.
type chunkSecretKey struct {
	secret      string
	detectorKey ahocorasick.DetectorKey
}

// dropUnverifiedJWTResults removes JWT results that were checked and found invalid, when the
// "drop-unverified-jwt-results" feature flag is on. Results with a verification error are kept, since their status is
// unknown. Other detectors' results, and results that weren't verified, pass through.
func dropUnverifiedJWTResults(
	detectorType detector_typepb.DetectorType,
	verify bool,
	results []detectors.Result,
) []detectors.Result {
	if detectorType != detector_typepb.DetectorType_JWT || !verify || !feature.DropUnverifiedJWTResults.Load() {
		return results
	}
	kept := results[:0]
	for _, r := range results {
		if !r.Verified && r.VerificationError() == nil {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

func likelyDuplicate(ctx context.Context, val chunkSecretKey, dupes map[chunkSecretKey]struct{}) bool {
	const similarityThreshold = 0.9

	valStr := val.secret
	for dupeKey := range dupes {
		dupe := dupeKey.secret
		// Avoid comparing strings of vastly different lengths.
		if len(dupe)*10 < len(valStr)*9 || len(dupe)*10 > len(valStr)*11 {
			continue
		}

		// If the detector type is the same, we don't need to compare the strings.
		// These are not duplicates, and should be verified.
		if val.detectorKey.Type() == dupeKey.detectorKey.Type() {
			continue
		}

		if valStr == dupe {
			ctx.Logger().V(2).Info(
				"found exact duplicate",
			)
			return true
		}

		similarity := strutil.Similarity(valStr, dupe, metrics.NewLevenshtein())

		// close enough
		if similarity > similarityThreshold {
			ctx.Logger().V(2).Info(
				"found similar duplicate",
			)
			return true
		}
	}
	return false
}

func (e *Engine) verificationOverlapWorker(ctx context.Context) {
	var wgDetect sync.WaitGroup

	for chunk := range e.verificationOverlapChunksChan {
		e.processVerificationOverlapChunk(ctx, chunk, &wgDetect)
	}

	wgDetect.Wait()
}

func (e *Engine) processVerificationOverlapChunk(
	ctx context.Context,
	chunk verificationOverlapChunk,
	wgDetect *sync.WaitGroup,
) {
	sourceTypeStr := chunk.chunk.SourceType.String()

	defer chunk.verificationOverlapWgDoneFn()
	defer common.RecoverWithHandler(ctx, func(error) {
		chunksDropped.WithLabelValues("verification_overlap", "panic", sourceTypeStr).Inc()
	})

	const avgSecretsPerDetector = 8
	detectorKeysWithResults := make(map[ahocorasick.DetectorKey]*ahocorasick.DetectorMatch, avgSecretsPerDetector)
	chunkSecrets := make(map[chunkSecretKey]struct{}, avgSecretsPerDetector)

	chunksEnteredStage.WithLabelValues("verification_overlap", sourceTypeStr).Inc()
	for _, detector := range chunk.detectors {
		isFalsePositive := detectors.GetFalsePositiveCheck(detector.Detector)
		detectorNameStr := detector.Key.Type().String()

		// DO NOT VERIFY at this stage of the pipeline.
		matchedBytes := detector.Matches()
		for _, match := range matchedBytes {
			ctx, cancel := context.WithTimeout(context.WithValue(ctx, "detector", detectorNameStr), time.Second*2)
			results, err := fromDataWithoutVerifyRecoveringPanic(ctx, detector.Detector, match)
			cancel()
			if err != nil {
				if !errors.Is(err, errDetectorPanic) {
					ctx.Logger().Error(err, "error finding results in chunk during verification overlap")
				}
				chunksDropped.WithLabelValues("verification_overlap", "detector_error", sourceTypeStr).Inc()
			}

			if len(results) == 0 {
				continue
			}
			if _, ok := detectorKeysWithResults[detector.Key]; !ok {
				detectorKeysWithResults[detector.Key] = detector
			}

			// If results filtration eliminates a rotated secret, then that rotation will never be reported. This
			// problem can theoretically occur for any scan, but we've only actually seen it in practice during
			// targeted scans. (The reason for this discrepancy is unclear.) The simplest fix is therefore to
			// disable filtration for targeted scans, but if you're here because this problem surfaced for a
			// non-targeted scan then we'll have to solve it correctly.
			if chunk.chunk.SecretID == 0 {
				results = e.filterResults(ctx, "verification_overlap", detector, results)
			}

			for _, res := range results {
				var val []byte
				if res.RawV2 != nil {
					val = res.RawV2
				} else {
					val = res.Raw
				}

				// Use levenstein distance to determine if the secret is likely the same.
				// Ex:
				// - postman api key: PMAK-qnwfsLyRSyfCwfpHaQP1UzDhrgpWvHjbYzjpRCMshjt417zWcrzyHUArs7r
				// - malicious detector "api key": qnwfsLyRSyfCwfpHaQP1UzDhrgpWvHjbYzjpRCMshjt417zWcrzyHUArs7r
				key := chunkSecretKey{secret: string(val), detectorKey: detector.Key}
				if _, ok := chunkSecrets[key]; ok {
					resultsDropped.WithLabelValues("verification_overlap", "intra_chunk_duplicate", detectorNameStr).Inc()
					continue
				}

				if likelyDuplicate(ctx, key, chunkSecrets) {
					// This indicates that the same secret was found by multiple detectors.
					// We should NOT VERIFY this chunk's data.
					if e.verificationOverlapTracker != nil {
						e.verificationOverlapTracker.Add(1)
					}
					// The overlap error stays the verdict; VerificationSkipped additionally records that no
					// verifier ran, so consumers counting verifier outcomes don't read errOverlap as a provider
					// failure.
					res.VerificationSkipped = true
					res.SetVerificationError(errOverlap)
					e.processResult(
						ctx,
						res,
						chunk.chunk,
						chunk.decoder,
						detector.Description(),
						isFalsePositive,
					)

					// Remove the detector key from the list of detector keys with results.
					// This is to ensure that the chunk is not reprocessed with verification enabled
					// for this detector.
					delete(detectorKeysWithResults, detector.Key)
				}
				chunkSecrets[key] = struct{}{}
			}
		}
	}

	for _, detector := range detectorKeysWithResults {
		verify := e.shouldVerifyChunk(chunk.chunk.SourceVerify, detector, e.detectorVerificationOverrides)
		wgDetect.Add(1)
		e.detectableChunksChan <- detectableChunk{
			chunk:    chunk.chunk,
			detector: detector,
			decoder:  chunk.decoder,
			verify:   verify,
			wgDoneFn: wgDetect.Done,
		}
	}
}

func fromDataWithoutVerifyRecoveringPanic(
	ctx context.Context,
	d detectors.Detector,
	data []byte,
) (results []detectors.Result, err error) {
	defer common.RecoverWithHandler(ctx, func(panicErr error) {
		err = fmt.Errorf("%w: %w", errDetectorPanic, panicErr)
	})
	return d.FromData(ctx, false, data)
}

func (e *Engine) detectorWorker(ctx context.Context) {
	for data := range e.detectableChunksChan {
		start := time.Now()
		e.detectChunk(ctx, data)
		chunksDetectedLatency.Observe(float64(time.Since(start).Milliseconds()))
	}
}

func (e *Engine) detectChunk(ctx context.Context, data detectableChunk) {
	// start feeds only the printAvgDetectorTime report, so it is left at its zero value when that option is off and
	// must not be read outside that report's code. It is taken once per chunk, so each duration the report records
	// spans every match processed so far. detectorExecutionDuration times each match on its own instead; see
	// matchStart below.
	var start time.Time
	if e.printAvgDetectorTime {
		start = time.Now()
	}
	defer common.Recover(ctx)

	ctx = context.WithValues(ctx,
		"detector", data.detector.Key.Loggable(),
		"decoder_type", data.decoder.String(),
		"chunk_source_name", data.chunk.SourceName,
		"chunk_source_id", data.chunk.SourceID,
		"chunk_source_metadata", data.chunk.SourceMetadata.String())

	ctx.Logger().V(5).Info("Starting to detect chunk")

	sourceTypeStr := data.chunk.SourceType.String()
	detectorNameStr := data.detector.Type().String()
	chunksEnteredStage.WithLabelValues("detect", sourceTypeStr).Inc()

	isFalsePositive := detectors.GetFalsePositiveCheck(data.detector.Detector)

	var matchCount int
	// To reduce the overhead of regex calls in the detector,
	// we limit the amount of data passed to each detector.
	// The matches field of the DetectorMatch struct contains the
	// relevant portions of the chunk data that were matched.
	// This avoids the need for additional regex processing on the entire chunk data.
	matches := data.detector.Matches()
	for _, matchBytes := range matches {
		matchCount++
		detectBytesPerMatch.Observe(float64(len(matchBytes)))

		ctx, cancel := context.WithTimeout(ctx, detectionTimeout)
		// The callback and the deferred release below hand the worker off through fired. t.Stop() returning false
		// means the callback started, not that it finished counting, so the release waits for the channel to close
		// before it decrements the gauge. The release is deferred inside the closure that owns the FromData call,
		// so it runs on normal return and on panic unwind alike (the common.Recover at the top of detectChunk
		// catches panics) and a panic inside FromData cannot leave the gauge high. The overrun histogram and the
		// return log stay on the normal-return path only: a panicked call never returns, so it has no duration to
		// record.
		fired := make(chan struct{})
		t := time.AfterFunc(detectionTimeout+1*time.Second, func() {
			detectorTimeoutIgnoredTotal.WithLabelValues(detectorNameStr).Inc()
			detectorWorkersOverTimeout.WithLabelValues(detectorNameStr).Inc()
			close(fired) // before the log: a slow log sink must not extend the worker hold
			ctx.Logger().Error(nil, "a detector ignored the context timeout")
		})
		// detectorExecutionDuration covers one detector run, which is this single FromData call, so it is timed here
		// regardless of printAvgDetectorTime.
		matchStart := time.Now()
		var timerFired bool
		results, matchElapsed, err := func() (results []detectors.Result, matchElapsed time.Duration, err error) {
			defer func() {
				timerFired = !t.Stop()
				if timerFired {
					<-fired
					detectorWorkersOverTimeout.WithLabelValues(detectorNameStr).Dec()
				}
			}()
			results, err = e.verificationCache.FromData(
				ctx,
				data.detector.Detector,
				data.verify,
				data.chunk.SecretID != 0,
				matchBytes)
			matchElapsed = time.Since(matchStart)
			return results, matchElapsed, err
		}()
		if timerFired {
			detectorOverrunDuration.WithLabelValues(detectorNameStr).Observe(matchElapsed.Seconds())
			ctx.Logger().V(2).Info("detector returned after overrunning the context timeout",
				"duration", matchElapsed.String())
		}
		cancel()
		if err != nil {
			ctx.Logger().Error(err, "error finding results in chunk")
			chunksDropped.WithLabelValues("detect", "detector_error", sourceTypeStr).Inc()
			continue
		}

		results = dropUnverifiedJWTResults(data.detector.Type(), data.verify, results)

		if len(results) > 0 {
			resultsProduced.WithLabelValues(detectorNameStr).Add(float64(len(results)))
		}

		// With verification disabled for this chunk and detector, results carry whatever verdict the detector assigned
		// without contacting the provider (normally unverified). Leave that verdict untouched and only record that the
		// verifier never ran. Verifying paths, including cache hits, leave VerificationSkipped false, except for results
		// the verification cache did not send to the verifier because the detector's deadline had already passed.
		if !data.verify {
			for i := range results {
				results[i].VerificationSkipped = true
			}
		}

		detectorExecutionCount.WithLabelValues(
			detectorNameStr,
			sourceTypeStr,
			data.chunk.SourceName,
		).Inc()
		detectorExecutionDuration.WithLabelValues(
			detectorNameStr,
		).Observe(float64(matchElapsed.Milliseconds()))

		if e.printAvgDetectorTime && len(results) > 0 {
			elapsed := time.Since(start)
			detectorName := results[0].DetectorType.String()
			avgTimeI, ok := e.metrics.detectorAvgTime.Load(detectorName)
			var avgTime []time.Duration
			if ok {
				avgTime, ok = avgTimeI.([]time.Duration)
				if !ok {
					return
				}
			}
			avgTime = append(avgTime, elapsed)
			e.metrics.detectorAvgTime.Store(detectorName, avgTime)
		}

		// If results filtration eliminates a rotated secret, then that rotation will never be reported. This problem
		// can theoretically occur for any scan, but we've only actually seen it in practice during targeted scans. (The
		// reason for this discrepancy is unclear.) The simplest fix is therefore to disable filtration for targeted
		// scans, but if you're here because this problem surfaced for a non-targeted scan then we'll have to solve it
		// correctly.
		if data.chunk.SecretID == 0 {
			results = e.filterResults(ctx, "detect", data.detector, results)
		}

		AssignDuplicateLineOffsets(&data.chunk, results)

		for _, res := range results {
			e.processResult(ctx, res, data.chunk, data.decoder, data.detector.Description(), isFalsePositive)
		}
	}

	matchesPerChunk.Observe(float64(matchCount))

	ctx.Logger().V(5).Info("Finished detecting chunk")

	data.wgDoneFn()
}

func (e *Engine) filterResults(
	ctx context.Context,
	stage string,
	detector *ahocorasick.DetectorMatch,
	results []detectors.Result,
) []detectors.Result {
	detectorNameStr := detector.Type().String()
	clean := detectors.CleanResults
	ignoreConfig := false
	if cleaner, ok := detector.Detector.(detectors.CustomResultsCleaner); ok {
		clean = cleaner.CleanResults
		ignoreConfig = cleaner.ShouldCleanResultsIrrespectiveOfConfiguration()
	}
	if e.filterUnverified || ignoreConfig {
		reason := "filter_unverified"
		if !e.filterUnverified && ignoreConfig {
			reason = "custom_cleaner"
		}
		// Cleaners keep unverified results by position, so the input order must not vary between scans. Custom cleaners
		// (for example aws.CleanResults) also build their output from a map, so the output is sorted again to hand the
		// caller a stable slice.
		detectors.SortResults(results)
		before := len(results)
		results = clean(results, e.verify)
		detectors.SortResults(results)
		if dropped := before - len(results); dropped > 0 {
			resultsDropped.WithLabelValues(stage, reason, detectorNameStr).Add(float64(dropped))
		}
	}

	if e.filterEntropy != 0 {
		before := len(results)
		results = detectors.FilterResultsWithEntropy(ctx, results, e.filterEntropy, e.retainFalsePositives)
		if dropped := before - len(results); dropped > 0 {
			resultsDropped.WithLabelValues(stage, "filter_entropy", detectorNameStr).Add(float64(dropped))
		}
	}

	return results
}

// processResult generates a detectors.ResultWithMetadata from the provided chunk and result and puts it on the results
// channel, unless the result exists on a line with an ignore tag and --no-ignore-tag is not passed, in which case
// no result is generated.
func (e *Engine) processResult(
	ctx context.Context,
	res detectors.Result,
	chunk sources.Chunk,
	decoderType detectorspb.DecoderType,
	detectorDescription string,
	isFalsePositive func(detectors.Result) (bool, string),
) {
	ignoreLinePresent := false
	if SupportsLineNumbers(chunk.SourceType) {
		copyChunk := chunk
		copyMetaDataClone := proto.Clone(chunk.SourceMetadata)
		if copyMetaData, ok := copyMetaDataClone.(*source_metadatapb.MetaData); ok {
			copyChunk.SourceMetadata = copyMetaData
		}
		fragStart, mdLine, link := FragmentFirstLineAndLink(&copyChunk)
		ignoreLinePresent = SetResultLineNumber(&copyChunk, &res, fragStart, mdLine)
		if err := UpdateLink(ctx, copyChunk.SourceMetadata, link, *mdLine); err != nil {
			ctx.Logger().Error(err, "error setting link")
			resultsDropped.WithLabelValues("process_result", "update_link_error", res.DetectorType.String()).Inc()
			return
		}
		chunk = copyChunk
	}
	if ignoreLinePresent && !e.noIgnoreTag {
		resultsDropped.WithLabelValues("process_result", "ignore_line_tag", res.DetectorType.String()).Inc()
		return
	}

	secret := detectors.CopyMetadata(&chunk, res)
	secret.DecoderType = decoderType
	secret.DetectorDescription = detectorDescription

	if !res.Verified && res.Raw != nil {
		isFp, _ := isFalsePositive(res)
		secret.IsWordlistFalsePositive = isFp
	}

	e.results <- secret
}

// dedupeKey hashes the fields that identify one finding at one location within one job. Every field is written
// with its byte length first, so fields that contain NUL bytes or share a prefix (JobID 1 + name "2x" versus JobID
// 12 + name "x") cannot run together into the same hash input.
func dedupeKey(result detectors.ResultWithMetadata) string {
	h := md5.New()
	var lenBuf [8]byte
	write := func(field []byte) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(field)))
		h.Write(lenBuf[:])
		h.Write(field)
	}
	write([]byte(strconv.FormatInt(int64(result.JobID), 10)))
	write([]byte(result.DetectorName))
	write([]byte(result.DetectorType.String()))
	write(result.Raw)
	write(result.RawV2)
	write([]byte(fmt.Sprintf("%+v", result.SourceMetadata)))
	return string(h.Sum(nil))
}

func (e *Engine) notifierWorker(ctx context.Context) {
	for result := range e.ResultsChan() {
		startTime := time.Now()
		detectorNameStr := result.DetectorType.String()
		// Filter unwanted results, based on `--results`.
		if !result.Verified {
			if result.IsWordlistFalsePositive && !e.retainFalsePositives {
				// Skip false positives
				resultsDropped.WithLabelValues("notifier", "wordlist_false_positive", detectorNameStr).Inc()
				continue
			} else if result.VerificationError() != nil {
				if !e.notifyUnknownResults {
					// Skip results with verification errors.
					resultsDropped.WithLabelValues("notifier", "unknown_result_filtered", detectorNameStr).Inc()
					continue
				}
			} else if !e.notifyUnverifiedResults {
				// Skip unverified results.
				resultsDropped.WithLabelValues("notifier", "unverified_result_filtered", detectorNameStr).Inc()
				continue
			}
		} else if !e.notifyVerifiedResults {
			// Skip verified results.
			// TODO: Is this a legitimate use case?
			resultsDropped.WithLabelValues("notifier", "verified_result_filtered", detectorNameStr).Inc()
			continue
		}
		atomic.AddUint32(&e.numFoundResults, 1)

		// Dedupe results by comparing the job, detector type, raw result, and source metadata.
		// The key includes SourceMetadata (file path, line numbers, etc.) so genuinely
		// different occurrences of the same credential at different locations are not
		// suppressed. Only exact duplicates — same credential at the same location — are
		// filtered, which handles peek-overlap re-scans and cross-decoder duplicates alike.
		// The key also include the DetectorName to prevent deduping the results for
		// custom detectors which have the same type.
		//
		// The key includes the JobID on purpose: dedupe is scoped to a single job. Each job
		// is expected to report every secret it finds, even when an earlier job in the same
		// engine run (a long-running engine re-scanning a target, or a CLI run whose sources
		// overlap) already reported the same secret at the same location. Without the JobID
		// a later job's finding would be silently dropped until the cache evicted the entry.
		// See dedupeKey for how the fields are encoded. MD5 hash of the key is used to
		// reduce memory usage of the dedupe cache, since the raw result and source
		// metadata can be large.
		//
		// This deduplication only applies to results that are *not*
		// from reverification, since we are expected to see the same
		// result from reverification and want to Dispatch it below.

		// Notifier workers share this cache; the check and insert must be one atomic step.
		if e.dedupeCacheEnabled() && result.SecretID == 0 {
			key := dedupeKey(result)
			if found, _ := e.dedupeCache.ContainsOrAdd(key, struct{}{}); found {
				resultsDropped.WithLabelValues("notifier", "dedupe_cache_hit", detectorNameStr).Inc()
				continue
			}
		}

		if result.Verified {
			atomic.AddUint64(&e.metrics.VerifiedSecretsFound, 1)
		} else {
			atomic.AddUint64(&e.metrics.UnverifiedSecretsFound, 1)
		}

		if err := e.dispatcher.Dispatch(ctx, result); err != nil {
			ctx.Logger().Error(err, "error notifying result")
			resultsDispatched.WithLabelValues(detectorNameStr, strconv.FormatBool(result.Verified), "false").Inc()
		} else {
			resultsDispatched.WithLabelValues(detectorNameStr, strconv.FormatBool(result.Verified), "true").Inc()
		}

		chunksNotifiedLatency.Observe(float64(time.Since(startTime).Milliseconds()))
	}
}

// SupportsLineNumbers determines if a line number can be found for a source type.
func SupportsLineNumbers(sourceType sourcespb.SourceType) bool {
	switch sourceType {
	case sourcespb.SourceType_SOURCE_TYPE_GIT,
		sourcespb.SourceType_SOURCE_TYPE_GITHUB,
		sourcespb.SourceType_SOURCE_TYPE_GITHUB_REALTIME,
		sourcespb.SourceType_SOURCE_TYPE_GITLAB,
		sourcespb.SourceType_SOURCE_TYPE_BITBUCKET,
		sourcespb.SourceType_SOURCE_TYPE_GERRIT,
		sourcespb.SourceType_SOURCE_TYPE_GITHUB_UNAUTHENTICATED_ORG,
		sourcespb.SourceType_SOURCE_TYPE_PUBLIC_GIT,
		sourcespb.SourceType_SOURCE_TYPE_FILESYSTEM,
		sourcespb.SourceType_SOURCE_TYPE_AZURE_REPOS:
		return true
	default:
		return false
	}
}

// effectiveSecret returns the canonical secret string for a result, preferring
// the primary secret value and falling back to Raw. Callers that compute or
// consume chunk offsets must go through this helper so the two stay in sync.
func effectiveSecret(r *detectors.Result) string {
	secret := r.GetPrimarySecretValue()
	if secret == "" {
		secret = string(r.Raw)
	}
	return secret
}

// FragmentLineOffset sets the line number for a provided source chunk with a given detector result.
func FragmentLineOffset(chunk *sources.Chunk, result *detectors.Result) (int64, bool) {
	secretBytes := []byte(effectiveSecret(result))

	// Locate the byte offset of the secret in chunk.Data. If a chunk offset was
	// pre-assigned (for duplicate secrets), use it directly to find the correct
	// occurrence instead of always matching the first one.
	var offset int
	if result.HasChunkOffset() {
		offset = int(result.ChunkOffset())
	} else {
		offset = bytes.Index(chunk.Data, secretBytes)
		if offset == -1 {
			return 0, false
		}
	}

	data := chunk.Data
	if originalOffset := sourceOffset(chunk.OriginalData, chunk.Data, offset, len(secretBytes)); originalOffset >= 0 {
		data, offset = chunk.OriginalData, originalOffset
	}

	lineNumber := int64(bytes.Count(data[:offset], []byte("\n")))
	result.SetPrimarySecretLine(lineNumber)

	// If the line containing the secret has the ignore tag, we should ignore the result.
	after := data[offset+len(secretBytes):]
	endLine := bytes.Index(after, []byte("\n"))
	if endLine == -1 {
		endLine = len(after)
	}
	if bytes.Contains(after[:endLine], []byte(ignoreTag)) {
		return lineNumber, true
	}
	return lineNumber, false
}

// sourceOffset maps an offset in decoded data back onto the pre-decode buffer,
// returning -1 when the detected value has no counterpart in the source.
func sourceOffset(originalData, data []byte, offset, length int) int {
	if len(originalData) == 0 || length == 0 || offset < 0 || offset+length > len(data) {
		return -1
	}
	if bytes.Equal(originalData, data) {
		return offset
	}

	secret := data[offset : offset+length]
	preceding := bytes.Count(data[:offset], secret)
	sourceIndex, sourceCount := nthOccurrence(originalData, secret, preceding)
	if sourceCount == 0 {
		return -1
	}
	// Decoders emit the occurrences they keep in source order, so an unchanged
	// occurrence count makes the nth decoded match the nth source match.
	if sourceCount == preceding+bytes.Count(data[offset:], secret) {
		return sourceIndex
	}
	// Decoding dropped or merged occurrences, so order alone no longer identifies
	// the match and the surrounding text has to break the tie.
	return bestAlignedOccurrence(originalData, data, offset, length)
}

// nthOccurrence returns the offset of the nth zero-indexed non-overlapping
// occurrence of sep in data along with the total occurrence count. The offset is
// -1 when data holds fewer than n+1 occurrences.
func nthOccurrence(data, sep []byte, n int) (int, int) {
	index, count, start := -1, 0, 0
	for {
		next := bytes.Index(data[start:], sep)
		if next == -1 {
			return index, count
		}
		if count == n {
			index = start + next
		}
		count++
		start += next + len(sep)
	}
}

// alignedContextBytes bounds the neighbourhood each candidate source occurrence is
// scored over, keeping the comparison linear in the number of candidates. A kilobyte
// is far more context than a decoder needs to give itself away.
const alignedContextBytes = 1024

// bestAlignedOccurrence picks the source occurrence of the detected value whose
// neighbourhood best survives into the decoded neighbourhood. No rule is exact here:
// when a decoder drops one copy of a value and keeps another, the copies are only
// distinguishable by the text around them.
func bestAlignedOccurrence(originalData, data []byte, offset, length int) int {
	secret := data[offset : offset+length]
	best, bestScore := -1, -1
	for start := 0; ; {
		next := bytes.Index(originalData[start:], secret)
		if next == -1 {
			return best
		}
		candidate := start + next
		if score := alignmentScore(originalData, data, candidate, offset, length); score > bestScore {
			best, bestScore = candidate, score
		}
		start = candidate + length
	}
}

// alignmentScore measures how much of the decoded neighbourhood still reads, in
// order, out of the source around a candidate. Decoders interleave removals with the
// text they keep, so the source side is allowed gaps that the decoded side is not.
func alignmentScore(originalData, data []byte, candidate, offset, length int) int {
	sourceBefore := lastBytes(originalData[:candidate], alignedContextBytes)
	decodedBefore := lastBytes(data[:offset], alignedContextBytes)
	sourceAfter := firstBytes(originalData[candidate+length:], alignedContextBytes)
	decodedAfter := firstBytes(data[offset+length:], alignedContextBytes)
	return matchBackward(sourceBefore, decodedBefore) + matchForward(sourceAfter, decodedAfter)
}

// matchBackward returns the length of the longest suffix of decoded that appears as a
// subsequence of source. Matching greedily from the right is optimal for that.
func matchBackward(source, decoded []byte) int {
	matched, j := 0, len(decoded)-1
	for i := len(source) - 1; i >= 0 && j >= 0; i-- {
		if source[i] == decoded[j] {
			matched, j = matched+1, j-1
		}
	}
	return matched
}

// matchForward returns the length of the longest prefix of decoded that appears as a
// subsequence of source.
func matchForward(source, decoded []byte) int {
	matched := 0
	for i := 0; i < len(source) && matched < len(decoded); i++ {
		if source[i] == decoded[matched] {
			matched++
		}
	}
	return matched
}

func lastBytes(data []byte, n int) []byte {
	if len(data) > n {
		return data[len(data)-n:]
	}
	return data
}

func firstBytes(data []byte, n int) []byte {
	if len(data) > n {
		return data[:n]
	}
	return data
}

// AssignDuplicateLineOffsets pre-computes byte offsets for results that share the same
// secret value within a chunk. This allows FragmentLineOffset to locate the correct
// occurrence instead of always finding the first one.
func AssignDuplicateLineOffsets(chunk *sources.Chunk, results []detectors.Result) {
	// Group result indices by their secret value.
	type group struct {
		secret  string
		indices []int
	}
	seen := make(map[string]int) // secret -> index into groups slice
	var groups []group

	for i := range results {
		secret := effectiveSecret(&results[i])
		if idx, ok := seen[secret]; ok {
			groups[idx].indices = append(groups[idx].indices, i)
		} else {
			seen[secret] = len(groups)
			groups = append(groups, group{secret: secret, indices: []int{i}})
		}
	}

	for _, g := range groups {
		if len(g.indices) <= 1 {
			continue
		}
		secretBytes := []byte(g.secret)
		searchStart := 0
		for _, ri := range g.indices {
			pos := bytes.Index(chunk.Data[searchStart:], secretBytes)
			if pos == -1 {
				break
			}
			absPos := searchStart + pos
			results[ri].SetChunkOffset(int64(absPos))
			searchStart = absPos + len(secretBytes)
		}
	}
}

// FragmentFirstLineAndLink extracts the first line number and the link from the chunk metadata.
// It returns:
//   - The first line number of the fragment.
//   - A pointer to the line number, facilitating direct updates.
//   - The link associated with the fragment. This link may be updated in the chunk metadata
//     if there's a change in the line number.
func FragmentFirstLineAndLink(chunk *sources.Chunk) (int64, *int64, string) {
	if chunk.SourceMetadata == nil {
		return 0, nil, ""
	}

	var (
		fragmentStart *int64
		link          string
	)
	switch metadata := chunk.SourceMetadata.GetData().(type) {
	case *source_metadatapb.MetaData_Git:
		fragmentStart = &metadata.Git.Line
	case *source_metadatapb.MetaData_Github:
		fragmentStart = &metadata.Github.Line
		link = metadata.Github.Link
	case *source_metadatapb.MetaData_Gitlab:
		fragmentStart = &metadata.Gitlab.Line
		link = metadata.Gitlab.Link
	case *source_metadatapb.MetaData_Bitbucket:
		fragmentStart = &metadata.Bitbucket.Line
		link = metadata.Bitbucket.Link
	case *source_metadatapb.MetaData_Gerrit:
		fragmentStart = &metadata.Gerrit.Line
	case *source_metadatapb.MetaData_Filesystem:
		fragmentStart = &metadata.Filesystem.Line
		link = metadata.Filesystem.Link
	case *source_metadatapb.MetaData_AzureRepos:
		fragmentStart = &metadata.AzureRepos.Line
		link = metadata.AzureRepos.Link
	default:
		return 1, nil, ""
	}

	// Ensure we maintain 1-based line indexing if fragmentStart is not set or is 0.
	if *fragmentStart == 0 {
		*fragmentStart = 1
	}

	return *fragmentStart, fragmentStart, link
}

// SetResultLineNumber sets the line number in the provided result.
func SetResultLineNumber(chunk *sources.Chunk, result *detectors.Result, fragStart int64, mdLine *int64) bool {
	offset, skip := FragmentLineOffset(chunk, result)
	*mdLine = fragStart + offset
	return skip
}

// UpdateLink updates the link of the provided source metadata.
func UpdateLink(ctx context.Context, metadata *source_metadatapb.MetaData, link string, line int64) error {
	if metadata == nil {
		return fmt.Errorf("metadata is nil when setting the link")
	}

	if link == "" {
		ctx.Logger().V(4).Info("link is empty, skipping update")
		return nil
	}

	newLink := giturl.UpdateLinkLineNumber(ctx, link, line)

	switch meta := metadata.GetData().(type) {
	case *source_metadatapb.MetaData_Github:
		meta.Github.Link = newLink
	case *source_metadatapb.MetaData_Gitlab:
		meta.Gitlab.Link = newLink
	case *source_metadatapb.MetaData_Bitbucket:
		meta.Bitbucket.Link = newLink
	case *source_metadatapb.MetaData_Filesystem:
		meta.Filesystem.Link = newLink
	case *source_metadatapb.MetaData_AzureRepos:
		meta.AzureRepos.Link = newLink
	default:
		return fmt.Errorf("unsupported metadata type")
	}
	return nil
}
