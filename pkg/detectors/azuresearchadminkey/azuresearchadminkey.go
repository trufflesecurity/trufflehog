package azuresearchadminkey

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
	keyPat     = regexp.MustCompile(detectors.PrefixRegex([]string{"azure"}) + `\b([0-9a-zA-Z]{52})\b`)
	servicePat = regexp.MustCompile(detectors.PrefixRegex([]string{"azure"}) + `\b([0-9a-zA-Z]{7,40})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"azure"}
}

// FromData will find and optionally verify AzureSearchAdminKey secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every admin key in the input with every search service name.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	serviceMatches := servicePat.FindAllStringSubmatch(dataStr, -1)

	candidates := make([]detectors.Candidate, 0, len(matches)*len(serviceMatches))
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])
		for _, serviceMatch := range serviceMatches {
			resServiceMatch := strings.TrimSpace(serviceMatch[1])

			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_AzureSearchAdminKey,
				RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
				RawV2Spec:    &detectors.RawSpec{Keys: []string{"key", "service"}},
				SecretParts: map[string]string{
					"key":     resMatch,
					"service": resServiceMatch,
				},
			})
		}
	}

	return candidates, nil
}

// Verify checks an admin key against its search service.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+candidate.SecretParts["service"]+".search.windows.net/servicestats?api-version=2023-10-01-Preview", nil)
	if err != nil {
		return detectors.VerificationResult{VerificationError: err}, nil
	}
	req.Header.Add("api-key", candidate.SecretParts["key"])

	res, err := client.Do(req)
	if err != nil {
		return detectors.VerificationResult{VerificationError: err}, nil
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return detectors.VerificationResult{Verified: true}, nil
	} else if res.StatusCode == 401 || res.StatusCode == 403 {
		// The secret is determinately not verified (nothing to do)
		return detectors.VerificationResult{}, nil
	}
	return detectors.VerificationResult{VerificationError: fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AzureSearchAdminKey
}

func (s Scanner) Description() string {
	return "Azure Search is a search-as-a-service solution that allows developers to incorporate search capabilities into their applications. Azure Search Admin Keys can be used to manage and query search services."
}
