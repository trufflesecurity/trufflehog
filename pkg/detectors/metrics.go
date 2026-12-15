package detectors

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
)

// Detector call metrics, recorded by DetectAndVerify. They time Detect and Verify separately, which the engine's
// detector_execution_duration can't: it times a whole call, detection and verification together.
//
// Labels stay to detector_name, plus verify or outcome where they matter, since there are ~900 detectors. The verify
// outcome goes on a counter rather than the Verify histogram so it doesn't multiply the histogram's series.

// Verify outcomes for verifyTotal.
const (
	verifyOutcomeVerified   = "verified"
	verifyOutcomeUnverified = "unverified"
	verifyOutcomeError      = "error"
)

var (
	// Detect is regex work, so its buckets start at 10 µs.
	detectDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: common.MetricsNamespace,
			Subsystem: common.MetricsSubsystem,
			Name:      "detector_detect_duration_seconds",
			Help:      "Duration in seconds of each Detect call.",
			Buckets:   prometheus.ExponentialBuckets(0.00001, 4, 10), // 10 µs to ~2.6 s
		},
		[]string{"detector_name"},
	)

	detectCandidates = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: common.MetricsNamespace,
			Subsystem: common.MetricsSubsystem,
			Name:      "detector_detect_candidates_total",
			Help:      "Total number of candidates returned by Detect.",
		},
		[]string{"detector_name"},
	)

	// detectCalls counts every DetectAndVerify call, LegacyDetector or not. Comparing verify="false" with
	// verify="true" shows how often the same bytes are detected again: the verification cache's lookup pass and the
	// overlap worker both run without verification before the run that verifies.
	detectCalls = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: common.MetricsNamespace,
			Subsystem: common.MetricsSubsystem,
			Name:      "detector_detect_calls_total",
			Help:      "Total number of DetectAndVerify calls, by whether they verified.",
		},
		[]string{"verify"},
	)

	// Verify and FromData make network calls, so their buckets start at 10 ms and reach past the 10 s detection
	// timeout.
	verifyDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: common.MetricsNamespace,
			Subsystem: common.MetricsSubsystem,
			Name:      "detector_verify_duration_seconds",
			Help:      "Duration in seconds of each Verify call.",
			Buckets:   prometheus.ExponentialBuckets(0.01, 2, 12), // 10 ms to ~20 s
		},
		[]string{"detector_name"},
	)

	verifyTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: common.MetricsNamespace,
			Subsystem: common.MetricsSubsystem,
			Name:      "detector_verify_total",
			Help:      "Total number of Verify calls, by outcome: verified, unverified or error.",
		},
		[]string{"detector_name", "outcome"},
	)

	fromDataDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: common.MetricsNamespace,
			Subsystem: common.MetricsSubsystem,
			Name:      "detector_fromdata_duration_seconds",
			Help:      "Duration in seconds of each FromData call on a LegacyDetector.",
			Buckets:   prometheus.ExponentialBuckets(0.01, 2, 12), // 10 ms to ~20 s
		},
		[]string{"detector_name", "verify"},
	)
)
