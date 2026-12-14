package envoyapikey

import (
	"context"
	"io"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct{}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	client = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"envoy"}) + `\b([a-zA-Z0-9]{220})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"envoy"}
}

// FromData will find and optionally verify Envoy secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Envoy keys in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	matches := keyPat.FindAllStringSubmatch(string(input.Data), -1)

	candidates := make([]detectors.Candidate, 0, len(matches))
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_EnvoyApiKey,
			SecretParts:  map[string]string{"key": resMatch},
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
		})
	}
	return candidates, nil
}

// Verify checks a Envoy key against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	var result detectors.VerificationResult
	resMatch := candidate.SecretParts["key"]
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.envoy.com/v1/locations", nil)
	if err != nil {
		return result, err
	}
	req.Header.Add("Accept", "application/vnd.envoy+json; version=3")
	req.Header.Add("X-Api-Key", resMatch)
	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		body, _ := io.ReadAll(res.Body)

		// Invalid API keys can also return status code 200, so check for presence of 'status 401' in response body.
		if res.StatusCode >= 200 && res.StatusCode < 300 || res.StatusCode == 403 {
			if !strings.Contains(string(body), `"status":401`) {
				result.Verified = true
			}
		}
	}
	return result, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_EnvoyApiKey
}

func (s Scanner) Description() string {
	return "Envoy is a cloud-based platform that provides visitor management solutions. Envoy API keys can be used to access and manage visitor data and other resources within the Envoy platform."
}
