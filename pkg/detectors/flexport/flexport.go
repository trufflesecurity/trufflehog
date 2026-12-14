package flexport

import (
	"context"
	"fmt"
	"io"
	"net/http"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat = regexp.MustCompile(`\b(shltm_[0-9a-zA-Z-_]{40})`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"shltm_"}
}

// FromData will find and optionally verify Flexport secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds unique Flexport keys in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(string(input.Data), -1) {
		uniqueMatches[match[1]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueMatches))
	for match := range uniqueMatches {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Flexport,
			SecretParts:  map[string]string{"key": match},
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
			ExtraData: map[string]string{
				"rotation_guide": "https://howtorotate.com/docs/tutorials/flexport/",
			},
		})
	}
	return candidates, nil
}

// Verify checks a Flexport key against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}

	isVerified, err := verifyMatch(ctx, client, candidate.SecretParts["key"])
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, error) {
	// docs: https://docs.logistics-api.flexport.com/2024-04/tag/Webhooks#operation/GetWebhook
	url := "https://logistics-api.flexport.com/logistics/api/2024-04/webhooks"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK, http.StatusForbidden:
		// If the endpoint returns useful information, we can return it as a map.
		return true, nil
	case http.StatusUnauthorized:
		// The secret is determinately not verified (nothing to do)
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Flexport
}

func (s Scanner) Description() string {
	return "Flexport is a global logistics company that provides shipping, freight forwarding, and supply chain management services."
}
