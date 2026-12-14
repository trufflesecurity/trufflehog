package formsite

import (
	"context"
	"fmt"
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

// Ensure the Scanner satisfies the interface at compile time
var _ detectors.Detector = (*Scanner)(nil)

var (
	client = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives
	keyPat    = regexp.MustCompile(detectors.PrefixRegex([]string{"formsite"}) + `\b([a-zA-Z0-9]{32})\b`)
	serverPat = regexp.MustCompile(detectors.PrefixRegex([]string{"formsite"}) + `\b(fs[0-9]{1,4})\b`)
	userPat   = regexp.MustCompile(detectors.PrefixRegex([]string{"formsite"}) + `\b([a-zA-Z0-9]{6})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"formsite"}
}

// FromData will find and optionally verify Formsite secrets in a given set of bytes..
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect combines every Formsite key in the input with every server and user.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	serverMatches := serverPat.FindAllStringSubmatch(dataStr, -1)
	userMatches := userPat.FindAllStringSubmatch(dataStr, -1)

	candidates := make([]detectors.Candidate, 0, len(matches)*len(serverMatches)*len(userMatches))
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])
		for _, serverMatch := range serverMatches {
			resServerMatch := strings.TrimSpace(serverMatch[1])
			for _, userMatch := range userMatches {
				resUserMatch := strings.TrimSpace(userMatch[1])
				candidates = append(candidates, detectors.Candidate{
					DetectorType: detector_typepb.DetectorType_Formsite,
					SecretParts:  map[string]string{"key": resMatch},
					VerificationContext: map[string]string{
						"server": resServerMatch,
						"user":   resUserMatch,
					},
					RawSpec: detectors.RawSpec{Keys: []string{"key"}},
				})
			}
		}
	}
	return candidates, nil
}

// Verify checks a Formsite key against its server and user.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	var result detectors.VerificationResult
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://%s.formsite.com/api/v2/%s/forms", candidate.VerificationContext["server"], candidate.VerificationContext["user"]), nil)
	if err != nil {
		return result, err
	}
	req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", candidate.SecretParts["key"]))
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
	return detector_typepb.DetectorType_Formsite
}

func (s Scanner) Description() string {
	return "Formsite is an online form builder service. Formsite API keys can be used to access and manage forms and data submissions."
}
