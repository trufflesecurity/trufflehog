package salesforce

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

const (
	currentVersion = "58.0" // current Salesforce version
)

type Scanner struct {
	client *http.Client
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = detectors.DetectorHttpClientWithNoLocalAddresses
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	accessTokenPat = regexp.MustCompile(`\b00[a-zA-Z0-9]{13}![a-zA-Z0-9_.]{96}\b`)
	instancePat    = regexp.MustCompile(`\bhttps://[0-9a-zA-Z-\.]{1,100}\.my\.salesforce\.com\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"salesforce"}
}

// FromData will find and optionally verify Salesforce secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every Salesforce instance URL in the input with every access token.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	instanceMatches := instancePat.FindAllStringSubmatch(dataStr, -1)
	tokenMatches := accessTokenPat.FindAllStringSubmatch(dataStr, -1)

	var candidates []detectors.Candidate
	for _, instance := range instanceMatches {

		instanceMatch := strings.TrimSpace(instance[0])

		for _, token := range tokenMatches {

			tokenMatch := strings.TrimSpace(token[0])

			candidates = append(candidates, detectors.Candidate{
				DetectorType:        detector_typepb.DetectorType_Salesforce,
				SecretParts:         map[string]string{"key": tokenMatch},
				VerificationContext: map[string]string{"instance": instanceMatch},
				RawSpec:             detectors.RawSpec{Keys: []string{"key"}},
			})
		}
	}
	return candidates, nil
}

// Verify checks a Salesforce access token against its instance.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	tokenMatch := candidate.SecretParts["key"]
	instanceMatch := candidate.VerificationContext["instance"]

	client := s.client
	if client == nil {
		client = defaultClient
	}

	req, err := http.NewRequestWithContext(ctx, "GET", instanceMatch+"/services/data/v"+currentVersion+"/query?q=SELECT+name+from+Account", nil)
	if err != nil {
		return detectors.VerificationResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tokenMatch)

	res, err := client.Do(req)

	if err != nil {
		// End execution, append Detector Result if request fails to prevent panic on response body checks
		return detectors.VerificationResult{VerificationError: err}, nil
	}

	verifiedBodyResponse, err := common.ResponseContainsSubstring(res.Body, "records")

	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 200 && res.StatusCode < 300 && verifiedBodyResponse {
		return detectors.VerificationResult{Verified: true}, nil
	} else if res.StatusCode >= 200 && res.StatusCode < 300 && !verifiedBodyResponse {
		return detectors.VerificationResult{}, nil
	} else if res.StatusCode == 401 {
		return detectors.VerificationResult{}, nil
	}
	err = fmt.Errorf("request to %v returned status %d with error %+v", res.Request.URL, res.StatusCode, err)
	return detectors.VerificationResult{VerificationError: err}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Salesforce
}

func (s Scanner) Description() string {
	return "Salesforce is a cloud-based software company that provides customer relationship management (CRM) service. Salesforce access tokens can be used to authenticate and interact with Salesforce APIs."
}
