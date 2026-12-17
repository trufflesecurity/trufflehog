package mistral

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

const (
	verifyURL          = "https://api.mistral.ai/v1/models"
	rotationGuideURL   = "https://docs.mistral.ai/admin/identity-access/api-keys"
	contextKeyword     = "mistral"
	maxKeywordDistance = 40
	// A UTF-8 rune is at most four bytes. Read a bounded byte window and then
	// count runes so the proximity check matches detectors.PrefixRegex's
	// character-based {0,40} window without converting an entire chunk per hit.
	maxContextWindowBytes = (maxKeywordDistance + len(contextKeyword)) * 4
)

var (
	defaultClient = common.SaneHttpClient()

	// Mistral API keys are 32 alphanumeric characters without a distinctive
	// prefix. FromData requires the provider keyword near each candidate to
	// avoid reporting every 32-character identifier; verification is the
	// source of truth for whether a candidate is a real key.
	keyPat = regexp.MustCompile(`\b([A-Za-z0-9]{32})\b`)
)

type Scanner struct {
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{contextKeyword}
}

// FromData finds Mistral API keys and optionally verifies them.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, loc := range keyPat.FindAllStringSubmatchIndex(dataStr, -1) {
		start, end := loc[2], loc[3]
		if !hasMistralContext(dataStr, start, end) {
			continue
		}
		uniqueMatches[dataStr[start:end]] = struct{}{}
	}

	for match := range uniqueMatches {
		result := detectors.Result{
			DetectorType: detector_typepb.DetectorType_MistralAI,
			Raw:          []byte(match),
			ExtraData: map[string]string{
				"rotation_guide": rotationGuideURL,
			},
			SecretParts: map[string]string{"key": match},
		}

		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}

			isVerified, verificationErr := verifyMatch(ctx, client, match)
			result.Verified = isVerified
			result.SetVerificationError(verificationErr, match)
		}

		results = append(results, result)
	}

	return results, nil
}

// hasMistralContext reports whether the provider keyword is within 40 runes of
// the candidate, in either direction. The prefix direction matches the window
// used by detectors.PrefixRegex. Supporting the suffix direction covers
// configurations where an Authorization header precedes the api.mistral.ai
// base URL.
func hasMistralContext(data string, start, end int) bool {
	windowRunes := maxKeywordDistance + len(contextKeyword)

	prefixStart := start - maxContextWindowBytes
	if prefixStart < 0 {
		prefixStart = 0
	}
	prefix := []rune(strings.ToLower(data[prefixStart:start]))
	if len(prefix) > windowRunes {
		prefix = prefix[len(prefix)-windowRunes:]
	}
	if strings.Contains(string(prefix), contextKeyword) {
		return true
	}

	suffixEnd := end + maxContextWindowBytes
	if suffixEnd > len(data) {
		suffixEnd = len(data)
	}
	suffix := []rune(strings.ToLower(data[end:suffixEnd]))
	if len(suffix) > windowRunes {
		suffix = suffix[:windowRunes]
	}
	return strings.Contains(string(suffix), contextKeyword)
}

func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, error) {
	// Listing models is a read-only request and does not consume tokens.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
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

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_MistralAI
}

func (s Scanner) Description() string {
	return "Mistral AI is a platform that offers large language models through an API. Mistral AI API keys can be used to access these models."
}
