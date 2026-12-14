package runrunit

import (
	"context"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	client = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat       = regexp.MustCompile(detectors.PrefixRegex([]string{"runrunit"}) + `\b([0-9a-f]{32})\b`)
	userTokenPat = regexp.MustCompile(detectors.PrefixRegex([]string{"runrunit"}) + `\b([0-9A-Za-z]{18,20})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"runrunit"}
}

// FromData will find and optionally verify RunRunIt secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every RunRunIt app key in the input with every user token.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	userTokenMatches := userTokenPat.FindAllStringSubmatch(dataStr, -1)

	var candidates []detectors.Candidate
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		for _, userTokenMatch := range userTokenMatches {
			resUserTokenMatch := strings.TrimSpace(userTokenMatch[1])

			candidates = append(candidates, detectors.Candidate{
				DetectorType:        detector_typepb.DetectorType_RunRunIt,
				SecretParts:         map[string]string{"key": resMatch},
				VerificationContext: map[string]string{"user_token": resUserTokenMatch},
				RawSpec:             detectors.RawSpec{Keys: []string{"key"}},
			})
		}
	}
	return candidates, nil
}

// Verify checks a RunRunIt app key and user token against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://runrun.it/api/v1.0/users", nil)
	if err != nil {
		return detectors.VerificationResult{}, err
	}
	req.Header.Add("App-Key", candidate.SecretParts["key"])
	req.Header.Add("User-Token", candidate.VerificationContext["user_token"])
	var verified bool
	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			verified = true
		}
	}
	return detectors.VerificationResult{Verified: verified}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_RunRunIt
}

func (s Scanner) Description() string {
	return "RunRunIt is a project management tool. App-Key and User-Token can be used to access and modify project data."
}
