package kanbantool

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time
var _ detectors.Detector = (*Scanner)(nil)

var (
	client = detectors.DetectorHttpClientWithNoLocalAddresses

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives
	keyPat    = regexp.MustCompile(detectors.PrefixRegex([]string{"kanbantool"}) + `\b([0-9A-Z]{12})\b`)
	domainPat = regexp.MustCompile(detectors.PrefixRegex([]string{"kanbantool"}) + `\b([a-z0-9A-Z]{2,22})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"kanbantool"}
}

// FromData will find and optionally verify Kanbantool secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds KanbanTool secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	idMatches := domainPat.FindAllStringSubmatch(dataStr, -1)
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		for _, idMatch := range idMatches {
			resIdMatch := strings.TrimSpace(idMatch[1])

			s1 := detectors.Candidate{
				VerificationContext: map[string]string{"resIdMatch": resIdMatch},
				DetectorType:        detector_typepb.DetectorType_Kanbantool,
				RawSpec:             detectors.RawSpec{Keys: []string{"key"}},
				SecretParts:         map[string]string{"key": resMatch},
			}

			candidates = append(candidates, s1)
		}

	}

	return candidates, nil
}

// Verify checks a KanbanTool secret against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	resMatch := candidate.SecretParts["key"]
	resIdMatch := candidate.VerificationContext["resIdMatch"]
	var result detectors.VerificationResult

	url := fmt.Sprintf("https://%s.kanbantool.com/api/v3/users/current.json", resIdMatch)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return result, nil
	}
	req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", resMatch))
	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			result.Verified = true
		}
	}
	return result, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Kanbantool
}

func (s Scanner) Description() string {
	return "Kanbantool is a project management software that uses API keys for accessing and modifying project data."
}
