package screenshotlayer

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct{}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	client = common.SaneHttpClientTimeOut(10 * time.Second)

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"screenshotlayer"}) + `\b([a-zA-Z0-9_]{32})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"screenshotlayer"}
}

// FromData will find and optionally verify ScreenshotLayer secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds ScreenshotLayer API keys in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	matches := keyPat.FindAllStringSubmatch(string(input.Data), -1)

	candidates := make([]detectors.Candidate, 0, len(matches))
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_ScreenshotLayer,
			SecretParts:  map[string]string{"key": resMatch},
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
		})
	}
	return candidates, nil
}

// Verify checks a ScreenshotLayer API key against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	resMatch := candidate.SecretParts["key"]
	var verified bool
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://api.screenshotlayer.com/api/capture?access_key=%s&url=https://google.com", resMatch), nil)
	if err != nil {
		return detectors.VerificationResult{}, err
	}
	res, err := client.Do(req)
	if err == nil {
		bodyBytes, err := io.ReadAll(res.Body)
		if err == nil {
			bodyString := string(bodyBytes)
			validResponse := strings.Contains(bodyString, `PNG`)
			defer func() { _ = res.Body.Close() }()
			if res.StatusCode >= 200 && res.StatusCode < 300 {
				if validResponse {
					verified = true
				} else {
					verified = false
				}
			}
		}
	}
	return detectors.VerificationResult{Verified: verified}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_ScreenshotLayer
}

func (s Scanner) Description() string {
	return "ScreenshotLayer is a service that provides website screenshots. Access keys can be used to capture and retrieve screenshots."
}
