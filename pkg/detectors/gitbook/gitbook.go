package gitbook

import (
	"cmp"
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
	// endpoint overrides defaultEndpoint in tests.
	endpoint string
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

const defaultEndpoint = "https://api.gitbook.com"

var (
	defaultClient = common.SaneHttpClient()

	// Personal API tokens are gb_api_ followed by 40 alphanumeric characters.
	apiTokenPat = regexp.MustCompile(`\b(gb_api_[A-Za-z0-9]{40})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"gb_api_"}
}

// FromData will find and optionally verify GitBook personal API tokens in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds unique GitBook API tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	tokens := make(map[string]struct{})
	for _, match := range apiTokenPat.FindAllStringSubmatch(string(input.Data), -1) {
		tokens[match[1]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(tokens))
	for token := range tokens {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_GitBook,
			SecretParts:  map[string]string{"key": token},
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
		})
	}
	return candidates, nil
}

// Verify checks a GitBook API token against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := cmp.Or(s.client, defaultClient)
	endpoint := cmp.Or(s.endpoint, defaultEndpoint)
	isVerified, err := verifyToken(ctx, client, endpoint, candidate.SecretParts["key"])
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

// verifyToken reads the profile of the token's owner.
//
// The error is non-nil only when verification is indeterminate. GitBook
// answers 401 for any unknown, expired or revoked token.
func verifyToken(ctx context.Context, client *http.Client, baseURL, token string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/user", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// IsFalsePositive keeps the default placeholder checks but skips the English
// word check: GitBook tokens have a fixed prefix and length, and their 40
// random characters often contain a short word by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(string(result.Raw), detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_GitBook
}

func (s Scanner) Description() string {
	return "GitBook is a documentation platform. Personal API tokens give access to a user's GitBook content and organizations."
}
