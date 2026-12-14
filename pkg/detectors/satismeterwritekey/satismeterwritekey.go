package satismeterwritekey

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	writeKeyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"satismeter"}) + `\b([a-z0-9A-Z]{32})\b`)
	tokenPat    = regexp.MustCompile(detectors.PrefixRegex([]string{"satismeter"}) + `\b([A-Za-z0-9]{32})\b`)
	projectPat  = regexp.MustCompile(detectors.PrefixRegex([]string{"satismeter"}) + `\b([a-zA-Z0-9]{24})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"satismeter"}
}

// FromData will find and optionally verify SatismeterWritekey secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect combines every SatisMeter project ID in the input with every token and write key.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	uniqueProjectMatches, uniqueWriteKeyMatches, uniqueTokenMatches := make(map[string]struct{}), make(map[string]struct{}), make(map[string]struct{})

	for _, match := range projectPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueProjectMatches[strings.TrimSpace(match[1])] = struct{}{}
	}

	for _, match := range writeKeyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueWriteKeyMatches[strings.TrimSpace(match[1])] = struct{}{}
	}

	for _, match := range tokenPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueTokenMatches[strings.TrimSpace(match[1])] = struct{}{}
	}

	var candidates []detectors.Candidate
	for projectID := range uniqueProjectMatches {
		for token := range uniqueTokenMatches {
			for writeKey := range uniqueWriteKeyMatches {
				// writekey and token has same pattern, so skip the process when both values are same
				if token == writeKey {
					continue
				}

				candidates = append(candidates, detectors.Candidate{
					DetectorType: detector_typepb.DetectorType_SatismeterWritekey,
					SecretParts: map[string]string{
						"project_id": projectID,
						"write_key":  writeKey,
					},
					VerificationContext: map[string]string{"token": token},
					RawSpec:             detectors.RawSpec{Keys: []string{"project_id"}},
					RawV2Spec:           &detectors.RawSpec{Keys: []string{"project_id", "write_key"}},
				})
			}
		}
	}
	return candidates, nil
}

// Verify checks a SatisMeter write key, using the token found with it, against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	isVerified, err := verifySatisMeterWriteKey(ctx, client, candidate.SecretParts["project_id"], candidate.SecretParts["write_key"], candidate.VerificationContext["token"])
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_SatismeterWritekey
}

func (s Scanner) Description() string {
	return "Satismeter is a customer feedback platform. Satismeter Writekeys can be used to send event data to Satismeter's API."
}

// API Docs with payload details: https://support.satismeter.com/hc/en-us/articles/6980481518227-Track-event-API
func verifySatisMeterWriteKey(ctx context.Context, client *http.Client, projectID, writeKey, token string) (bool, error) {
	payload := createPayload(writeKey, projectID)
	req, err := http.NewRequestWithContext(ctx, "POST", "https://app.satismeter.com/api/users?type=track", bytes.NewBuffer(payload))
	if err != nil {
		return false, err
	}

	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", token))
	resp, err := client.Do(req)
	if err != nil {
		return false, nil
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusNoContent:
		return true, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
}

// createPayload creates a payload for POST api with writekey and projectID
func createPayload(writeKey, projectID string) []byte {
	// create the payload as a map
	payload := map[string]interface{}{
		"type":     "track",
		"userId":   "007",
		"event":    "This is the event name",
		"writeKey": writeKey,
		"project":  projectID,
	}

	// convert payload to JSON
	payloadBytes, _ := json.Marshal(payload)

	return payloadBytes
}
