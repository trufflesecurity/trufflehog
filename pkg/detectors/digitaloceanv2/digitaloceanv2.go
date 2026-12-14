package digitaloceanv2

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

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
	keyPat = regexp.MustCompile(`\b((?:dop|doo|dor)_v1_[a-f0-9]{64})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"dop_v1_", "doo_v1_", "dor_v1_"}
}

// FromData will find and optionally verify DigitalOceanV2 secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds unique DigitalOcean V2 tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var uniqueTokens = make(map[string]struct{})

	for _, matches := range keyPat.FindAllStringSubmatch(string(input.Data), -1) {
		uniqueTokens[matches[0]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueTokens))
	for token := range uniqueTokens {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_DigitalOceanV2,
			SecretParts:  map[string]string{"key": token},
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
		})
	}
	return candidates, nil
}

// Verify checks a DigitalOcean V2 token against the API. A verified refresh token's key part becomes the new access
// token.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	var result detectors.VerificationResult
	token := candidate.SecretParts["key"]
	client := s.client
	if client == nil {
		client = defaultClient
	}

	// Check if the token is a refresh token or an access token
	switch {
	case strings.HasPrefix(token, "dor_v1_"):
		verified, newAccessToken, verificationErr := verifyRefreshToken(ctx, client, token)
		result.VerificationError = verificationErr
		result.Verified = verified
		if result.Verified {
			result.SecretParts = map[string]string{"key": newAccessToken}
		}
	case strings.HasPrefix(token, "doo_v1_"), strings.HasPrefix(token, "dop_v1_"):
		verified, verificationErr := verifyAccessToken(ctx, client, token)
		result.Verified = verified
		result.VerificationError = verificationErr
	}
	return result, nil
}

// verifyRefreshToken verifies the refresh token by making a request to the DigitalOcean API.
// If the token is valid, it returns the new access token and no error.
// If the token is invalid/expired, it returns an empty string and no error.
// If an error is encountered, it returns an empty string along and the error.
func verifyRefreshToken(ctx context.Context, client *http.Client, token string) (bool, string, error) {
	// Ref: https://docs.digitalocean.com/reference/api/oauth/

	url := "https://cloud.digitalocean.com/v1/oauth/token?grant_type=refresh_token&refresh_token=" + token
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return false, "", fmt.Errorf("failed to create request: %w", err)
	}

	res, err := client.Do(req)
	if err != nil {
		return false, "", fmt.Errorf("failed to make request: %w", err)
	}

	bodyBytes, err := io.ReadAll(res.Body)
	if err != nil {
		return false, "", fmt.Errorf("failed to read response body: %w", err)
	}
	defer func() { _ = res.Body.Close() }()

	switch res.StatusCode {
	case http.StatusOK:
		var responseMap map[string]interface{}
		if err := json.Unmarshal(bodyBytes, &responseMap); err != nil {
			return false, "", fmt.Errorf("failed to parse response body: %w", err)
		}
		// Extract the access token from the response
		accessToken, exists := responseMap["access_token"].(string)
		if !exists {
			return false, "", fmt.Errorf("access_token not found in response: %s", string(bodyBytes))
		}
		return true, accessToken, nil
	case http.StatusUnauthorized:
		return false, "", nil
	default:
		return false, "", fmt.Errorf("unexpected status code: %d", res.StatusCode)
	}
}

// verifyAccessToken verifies the access token by making a request to the DigitalOcean API.
// If the token is valid, it returns true and no error.
// If the token is invalid, it returns false and no error.
// If an error is encountered, it returns false along with the error.
func verifyAccessToken(ctx context.Context, client *http.Client, token string) (bool, error) {
	// Use the same token validation endpoint as doctl for API tokens and model access keys.
	// Ref: https://github.com/digitalocean/doctl/blob/main/do/oauth.go

	url := "https://cloud.digitalocean.com/v1/oauth/token/info"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", token))
	res, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to make request: %w", err)
	}
	defer func() { _ = res.Body.Close() }()

	switch res.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusBadRequest, http.StatusUnauthorized:
		// The token-info endpoint can reject invalid tokens with either status.
		return false, nil
	default:
		return false, fmt.Errorf("unexpected status code: %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_DigitalOceanV2
}

func (s Scanner) Description() string {
	return "DigitalOcean is a cloud service provider offering scalable compute and storage solutions. DigitalOcean API keys can be used to access and manage these resources."
}
