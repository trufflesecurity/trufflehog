package databrickstoken

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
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
	domain = regexp.MustCompile(`\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(cloud\.databricks\.com|gcp\.databricks\.com|azuredatabricks\.net))\b`)
	keyPat = regexp.MustCompile(`\b(dapi[0-9a-f]{32}(-\d)?)\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"databricks", "dapi"}
}

// FromData will find and optionally verify Databrickstoken secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every Databricks token in the input with every domain.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	var uniqueDomains, uniqueTokens = make(map[string]struct{}), make(map[string]struct{})
	for _, match := range domain.FindAllStringSubmatch(dataStr, -1) {
		uniqueDomains[strings.TrimSpace(match[1])] = struct{}{}
	}

	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueTokens[match[1]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueTokens)*len(uniqueDomains))
	for token := range uniqueTokens {
		for domain := range uniqueDomains {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_DatabricksToken,
				SecretParts: map[string]string{
					"token":  token,
					"domain": domain,
				},
				RawSpec:   detectors.RawSpec{Keys: []string{"token"}},
				RawV2Spec: &detectors.RawSpec{Keys: []string{"token", "domain"}},
			})
		}
	}
	return candidates, nil
}

// Verify checks a Databricks token against its domain.
func (s Scanner) Verify(_ context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}

	isVerified, err := verifyDatabricksToken(client, candidate.SecretParts["domain"], candidate.SecretParts["token"])
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_DatabricksToken
}

func (s Scanner) Description() string {
	return "Databricks is a cloud data platform. Databricks tokens can be used to authenticate and interact with Databricks services and APIs."
}

func verifyDatabricksToken(client *http.Client, domain, token string) (bool, error) {
	req, err := http.NewRequest(http.MethodGet, "https://"+domain+"/api/2.0/preview/scim/v2/Me", nil)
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
	default:
		return false, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
}
