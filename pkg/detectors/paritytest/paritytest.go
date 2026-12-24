// Package paritytest checks detectors in tests: that DetectAndVerify gives the same results as the FromData a detector
// had before it switched to Detect and Verify, that a LegacyDetector's Detect and Verify work on their own, and that a
// LegacyDetector's results can be rebuilt from their secret parts.
package paritytest

import (
	"context"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
)

// DetectThenVerify runs d.Detect, then d.Verify on each candidate if verify is true, and builds each Result with
// Candidate.ToResult, the way DetectAndVerify does for a detector without FromData. Unlike DetectAndVerify it does so
// for a LegacyDetector too, so tests can exercise the Detect and Verify that scans don't run yet.
func DetectThenVerify(ctx context.Context, d detectors.Detector, verify bool, data []byte) ([]detectors.Result, error) {
	candidates, err := d.Detect(ctx, detectors.DetectInputFromBytes(data))
	if err != nil {
		return nil, err
	}
	var results []detectors.Result
	for _, candidate := range candidates {
		var verification detectors.VerificationResult
		if verify {
			verification, err = d.Verify(ctx, candidate)
			if err != nil {
				verification.VerificationError = err
			}
		}
		results = append(results, candidate.ToResult(d, verification))
	}
	return results, nil
}
