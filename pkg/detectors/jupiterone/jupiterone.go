package jupiterone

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
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"jupiterone"}) + `\b([0-9a-zA-Z]{76})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"jupiterone"}
}

// FromData will find and optionally verify Jupiterone secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds JupiterOne secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)

	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		s1 := detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_JupiterOne,
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
			SecretParts:  map[string]string{"key": resMatch},
		}

		candidates = append(candidates, s1)
	}

	return candidates, nil
}

// Verify checks a JupiterOne secret against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	resMatch := candidate.SecretParts["key"]
	var result detectors.VerificationResult

	client := s.client
	if client == nil {
		client = defaultClient
	}

	payload := strings.NewReader(`{
				"query": "query J1QL($query: String! = \"find jupiterone_account\", $variables: JSON, $cursor: String, $scopeFilters: [JSON!], $flags: QueryV1Flags) { queryV1(query: $query, variables: $variables, cursor: $cursor, scopeFilters: $scopeFilters, flags: $flags) { type data cursor }}"
			  }`,
	)
	req, err := http.NewRequestWithContext(ctx, "POST", "https://graphql.us.jupiterone.io/", payload)
	if err != nil {
		return result, nil
	}

	req.Header.Add("Authorization", "Bearer "+resMatch)
	req.Header.Add("JupiterOne-Account", "12345678-1234-1234-1234-123412341234") // dummy account number
	req.Header.Add("Content-Type", "application/json")

	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		switch res.StatusCode {
		case 200:
			result.Verified = true
		case 401:
			// The secret is determinately not verified (nothing to do)
		default:
			result.VerificationError = fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
		}
	} else {
		result.VerificationError = err
	}
	return result, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_JupiterOne
}

func (s Scanner) Description() string {
	return "JupiterOne is a cloud security management platform. JupiterOne API keys can be used to access and manage security data."
}
