package detectors

import "context"

// FromData finds secrets in data with d.Detect and, if verify is true, checks each one with d.Verify. An error from
// Verify becomes the result's verification error. It returns what a detector's FromData method used to.
func FromData(ctx context.Context, d Detector, verify bool, data []byte) ([]Result, error) {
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
