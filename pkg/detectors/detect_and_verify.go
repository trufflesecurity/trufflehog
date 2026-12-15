package detectors

import "context"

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
// verification error.
func DetectAndVerify(ctx context.Context, d Detector, verify bool, data []byte) ([]Result, error) {
	if legacy, ok := d.(LegacyDetector); ok {
		return legacy.FromData(ctx, verify, data)
	}

	candidates, err := d.Detect(ctx, DetectInputFromBytes(data))
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	results := make([]Result, 0, len(candidates))
	for _, candidate := range candidates {
		var verification VerificationResult
		if verify {
			verification, err = d.Verify(ctx, candidate)
			if err != nil {
				verification.VerificationError = err
			}
		}
		results = append(results, candidate.ToResult(verification))
	}
	return results, nil
}
