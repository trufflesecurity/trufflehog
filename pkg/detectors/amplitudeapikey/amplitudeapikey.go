package amplitudeapikey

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
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat    = regexp.MustCompile(detectors.PrefixRegex([]string{"amplitude"}) + `\b([0-9a-f]{32})\b`)
	secretPat = regexp.MustCompile(detectors.PrefixRegex([]string{"amplitude"}) + `\b([0-9a-f]{32})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"amplitude"}
}

// FromData will find and optionally verify AmplitudeApiKey secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every AmplitudeApiKey key in the input with every secret.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	var uniqueKeys, uniqueSecrets = make(map[string]struct{}), make(map[string]struct{})

	for _, matches := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueKeys[matches[1]] = struct{}{}
	}

	for _, matches := range secretPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueSecrets[matches[1]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueKeys)*len(uniqueSecrets))
	for key := range uniqueKeys {
		for secret := range uniqueSecrets {
			// regex for both key and secret are same so the set of strings could possibly be same as well
			if key == secret {
				continue
			}

			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_AmplitudeApiKey,
				SecretParts: map[string]string{
					"key":    key,
					"secret": secret,
				},
				RawSpec:   detectors.RawSpec{Keys: []string{"key"}},
				RawV2Spec: &detectors.RawSpec{Keys: []string{"key", "secret"}},
			})
		}
	}
	return candidates, nil
}

// Verify checks a AmplitudeApiKey key and secret pair against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}

	isVerified, err := verifyAdobeIOSecret(ctx, client, candidate.SecretParts["key"], candidate.SecretParts["secret"])
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

func verifyAdobeIOSecret(ctx context.Context, client *http.Client, key string, secret string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://amplitude.com/api/2/taxonomy/category", nil)
	if err != nil {
		return false, err
	}
	req.SetBasicAuth(key, secret)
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
	case http.StatusUnauthorized, http.StatusForbidden:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected status code: %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AmplitudeApiKey
}

func (s Scanner) Description() string {
	return "Amplitude is a product analytics service that helps companies track and analyze user behavior within web and mobile applications. Amplitude API keys can be used to access and modify this data."
}
