package detectors

import (
	"context"
	"strconv"
	"time"
)

// LegacyDetector is implemented by detectors that keep their own FromData, because composing Detect and Verify would
// change their results, the verification requests they make, or how they handle verification errors. For example, a
// multi-part detector that stops at the first verified pair. DetectAndVerify calls FromData for them instead of Detect
// and Verify. Switching a detector to Detect and Verify means deleting its FromData.
type LegacyDetector interface {
	Detector
	// FromData finds secrets in data and, if verify is true, verifies them.
	FromData(ctx context.Context, verify bool, data []byte) ([]Result, error)
}

// DetectAndVerify finds the secrets in data and, if verify is true, verifies them. It is how callers get Results from
// bytes.
//
// For a LegacyDetector it returns d.FromData(ctx, verify, data). Otherwise it runs d.Detect, then d.Verify on each
// candidate if verify is true, and builds each Result with Candidate.ToResult. An error from Verify becomes the result's
// verification error. Each Detect, Verify and FromData call is recorded in the detector call metrics.
func DetectAndVerify(ctx context.Context, d Detector, verify bool, data []byte) ([]Result, error) {
	detectorName := d.Type().String()
	detectCalls.WithLabelValues(strconv.FormatBool(verify)).Inc()

	if legacy, ok := d.(LegacyDetector); ok {
		start := time.Now()
		results, err := legacy.FromData(ctx, verify, data)
		fromDataDuration.WithLabelValues(detectorName, strconv.FormatBool(verify)).Observe(time.Since(start).Seconds())
		return results, err
	}

	start := time.Now()
	candidates, err := d.Detect(ctx, DetectInputFromBytes(data))
	detectDuration.WithLabelValues(detectorName).Observe(time.Since(start).Seconds())
	if err != nil {
		return nil, err
	}
	detectCandidates.WithLabelValues(detectorName).Add(float64(len(candidates)))
	if len(candidates) == 0 {
		return nil, nil
	}

	results := make([]Result, 0, len(candidates))
	for _, candidate := range candidates {
		var verification VerificationResult
		if verify {
			verification = verifyCandidate(ctx, d, detectorName, candidate)
		}
		results = append(results, candidate.ToResult(verification))
	}
	return results, nil
}

// verifyCandidate calls d.Verify on one candidate, folds a returned error into the verification error, and records the
// call's duration and outcome.
func verifyCandidate(ctx context.Context, d Detector, detectorName string, candidate Candidate) VerificationResult {
	start := time.Now()
	verification, err := d.Verify(ctx, candidate)
	verifyDuration.WithLabelValues(detectorName).Observe(time.Since(start).Seconds())
	if err != nil {
		verification.VerificationError = err
	}

	outcome := verifyOutcomeUnverified
	switch {
	case verification.VerificationError != nil:
		outcome = verifyOutcomeError
	case verification.Verified:
		outcome = verifyOutcomeVerified
	}
	verifyTotal.WithLabelValues(detectorName, outcome).Inc()
	return verification
}
