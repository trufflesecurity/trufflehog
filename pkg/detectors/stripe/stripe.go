package stripe

import (
	"context"
	"fmt"
	"net/http"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct{}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	// doesn't include test keys with "sk_test"
	secretKey = regexp.MustCompile(`[rs]k_live_[a-zA-Z0-9]{20,247}`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"k_live"}
}

// FromData will find and optionally verify Stripe secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Stripe secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate

	dataStr := string(input.Data)

	matches := secretKey.FindAllString(dataStr, -1)

	for _, match := range matches {

		result := detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Stripe,
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
			SecretParts:  map[string]string{"key": match},
		}
		result.ExtraData = map[string]string{
			"rotation_guide": "https://howtorotate.com/docs/tutorials/stripe/",
		}

		candidates = append(candidates, result)
	}

	return candidates, nil
}

// Verify checks a Stripe candidate against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	match := candidate.SecretParts["key"]
	var verification detectors.VerificationResult

	baseURL := "https://api.stripe.com/v1/charges"

	client := common.SaneHttpClient()

	// test `read_user` scope
	req, err := http.NewRequestWithContext(ctx, "GET", baseURL, nil)
	if err != nil {
		return detectors.VerificationResult{}, err
	}
	req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", match))
	req.Header.Add("Content-Type", "application/json")
	res, err := client.Do(req)
	if err == nil {
		_ = res.Body.Close() // The request body is unused.

		if res.StatusCode == http.StatusOK || res.StatusCode == http.StatusForbidden {
			verification.Verified = true
		}
	}
	return verification, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Stripe
}

func (s Scanner) Description() string {
	return "Stripe is a payment processing platform. Stripe API keys can be used to interact with Stripe's services for processing payments, managing subscriptions, and more."
}
