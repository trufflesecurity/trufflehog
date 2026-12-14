package eventbrite

import (
	"context"
	"encoding/json"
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
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"eventbrite"}) + `\b([0-9A-Z]{20})\b`)
)

func (s *Scanner) getClient() *http.Client {
	if s.client == nil {
		return defaultClient
	}

	return s.client
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"eventbrite"}
}

// FromData will find and optionally verify Eventbrite secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds unique Eventbrite tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	uniqueTokenMatches := make(map[string]struct{})

	for _, match := range keyPat.FindAllStringSubmatch(string(input.Data), -1) {
		uniqueTokenMatches[match[1]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueTokenMatches))
	for token := range uniqueTokenMatches {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Eventbrite,
			SecretParts:  map[string]string{"key": token},
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
			ExtraData:    map[string]string{},
		})
	}
	return candidates, nil
}

// Verify checks an Eventbrite token against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	extraData, isVerified, err := verifyEventBrite(ctx, s.getClient(), candidate.SecretParts["key"])
	return detectors.VerificationResult{Verified: isVerified, ExtraData: extraData, VerificationError: err}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Eventbrite
}

func (s Scanner) Description() string {
	return "Eventbrite is an event management and ticketing website. Eventbrite API keys can be used to access and manage event data."
}

func verifyEventBrite(ctx context.Context, client *http.Client, token string) (map[string]string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://www.eventbriteapi.com/v3/users/me/?token="+token, nil)
	if err != nil {
		return nil, false, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}

	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK:
		var response map[string]interface{}
		if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
			return nil, false, err
		}

		userName := response["name"].(string)

		return map[string]string{"user name": userName}, true, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
}
