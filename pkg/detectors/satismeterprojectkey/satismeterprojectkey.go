package satismeterprojectkey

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

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	client = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	projectPat = regexp.MustCompile(detectors.PrefixRegex([]string{"satismeter"}) + `\b([a-zA-Z0-9]{24})\b`)
	tokenPat   = regexp.MustCompile(detectors.PrefixRegex([]string{"satismeter"}) + `\b([A-Za-z0-9]{32})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"satismeter"}
}

// Detect pairs every SatisMeter project ID in the input with every token.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	uniqueProjectMatches, uniqueTokenMatches := make(map[string]struct{}), make(map[string]struct{})
	for _, match := range projectPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueProjectMatches[strings.TrimSpace(match[1])] = struct{}{}
	}

	for _, match := range tokenPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueTokenMatches[strings.TrimSpace(match[1])] = struct{}{}
	}

	var candidates []detectors.Candidate
	for projectID := range uniqueProjectMatches {
		for token := range uniqueTokenMatches {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_SatismeterProjectkey,
				SecretParts: map[string]string{
					"project_id": projectID,
					"token":      token,
				},
			})
		}

	}
	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["project_id"]), []byte(parts["project_id"] + parts["token"])
}

// Verify checks a SatisMeter project ID and token against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	isVerified, err := verifySatisMeterApp(ctx, client, candidate.SecretParts["project_id"], candidate.SecretParts["token"])
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_SatismeterProjectkey
}

func (s Scanner) Description() string {
	return "Satismeter is a customer feedback platform. Satismeter project keys can be used to access project-specific data and manage feedback settings."
}

func verifySatisMeterApp(ctx context.Context, client *http.Client, projectID, token string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://app.satismeter.com/api/users?project="+projectID, nil)
	if err != nil {
		return false, err
	}

	req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", token))
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return false, nil
	case http.StatusNotFound:
		// if project id is not found, api return 401
		return false, nil
	default:
		return false, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
}
