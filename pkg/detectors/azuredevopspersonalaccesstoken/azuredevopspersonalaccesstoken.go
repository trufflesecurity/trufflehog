package azuredevopspersonalaccesstoken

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
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"azure"}) + `\b([0-9a-z]{52})\b`)
	orgPat = regexp.MustCompile(detectors.PrefixRegex([]string{"azure"}) + `\b([0-9a-zA-Z][0-9a-zA-Z-]{5,48}[0-9a-zA-Z])\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"azure"}
}

// FromData will find and optionally verify AzureDevopsPersonalAccessToken secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every personal access token in the input with every organization.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	orgMatches := orgPat.FindAllStringSubmatch(dataStr, -1)

	candidates := make([]detectors.Candidate, 0, len(matches)*len(orgMatches))
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])
		for _, orgMatch := range orgMatches {
			resOrgMatch := strings.TrimSpace(orgMatch[1])

			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_AzureDevopsPersonalAccessToken,
				SecretParts: map[string]string{
					"key":          resMatch,
					"organization": resOrgMatch,
				},
				RawSpec:   detectors.RawSpec{Keys: []string{"key"}},
				RawV2Spec: &detectors.RawSpec{Keys: []string{"key", "organization"}},
			})
		}
	}

	return candidates, nil
}

// Verify checks a personal access token against its organization.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	resMatch := candidate.SecretParts["key"]
	resOrgMatch := candidate.SecretParts["organization"]

	client := s.client
	if client == nil {
		client = defaultClient
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://dev.azure.com/"+resOrgMatch+"/_apis/projects", nil)
	if err != nil {
		return detectors.VerificationResult{VerificationError: err}, nil
	}
	req.SetBasicAuth("", resMatch)
	res, err := client.Do(req)
	if err != nil {
		return detectors.VerificationResult{VerificationError: err}, nil
	}
	defer func() { _ = res.Body.Close() }()
	hasVerifiedRes, _ := common.ResponseContainsSubstring(res.Body, "lastUpdateTime")
	if res.StatusCode >= 200 && res.StatusCode < 300 && hasVerifiedRes {
		return detectors.VerificationResult{Verified: true}, nil
	} else if res.StatusCode == 401 {
		// The secret is determinately not verified (nothing to do)
		return detectors.VerificationResult{}, nil
	}
	return detectors.VerificationResult{VerificationError: fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AzureDevopsPersonalAccessToken
}

func (s Scanner) Description() string {
	return "Azure DevOps is a suite of development tools provided by Microsoft. Personal Access Tokens (PATs) are used to authenticate and authorize access to Azure DevOps services and resources."
}
