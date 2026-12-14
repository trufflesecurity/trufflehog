package trelloapikey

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
	client   = common.SaneHttpClient()
	tokenPat = regexp.MustCompile(`\b([a-zA-Z-0-9]{64})\b`)
	keyPat   = regexp.MustCompile(detectors.PrefixRegex([]string{"trello"}) + `\b([a-zA-Z-0-9]{32})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"trello"}
}

// FromData will find and optionally verify TrelloApiKey secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds TrelloApiKey secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	tokenMatches := tokenPat.FindAllStringSubmatch(dataStr, -1)

	for i, match := range matches {
		if i == 0 {
			resMatch := strings.TrimSpace(match[1])
			for _, tokenMatch := range tokenMatches {

				token := strings.TrimSpace(tokenMatch[1])

				s1 := detectors.Candidate{
					DetectorType:        detector_typepb.DetectorType_TrelloApiKey,
					Redacted:            resMatch,
					RawSpec:             detectors.RawSpec{Keys: []string{"key"}},
					SecretParts:         map[string]string{"key": resMatch},
					VerificationContext: map[string]string{"token": token},
				}

				candidates = append(candidates, s1)

			}
		}

	}

	return candidates, nil
}

// Verify checks whether a TrelloApiKey candidate is live.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	resMatch := candidate.SecretParts["key"]
	token := candidate.VerificationContext["token"]
	var verification detectors.VerificationResult
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.trello.com/1/members/me?key="+resMatch+"&token="+token, nil)
	if err != nil {
		return verification, err
	}
	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			verification.Verified = true
		}
	}
	return verification, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_TrelloApiKey
}

func (s Scanner) Description() string {
	return "Trello is a collaboration tool that organizes your projects into boards. Trello API keys can be used to access and modify data within Trello."
}
