package planetscale

import (
	"context"
	"fmt"
	"net/http"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
	client *http.Client
}

var (
	defaultClient = common.SaneHttpClient()
	usernamePat   = regexp.MustCompile(`\b[a-z0-9]{12}\b`)
	passwordPat   = regexp.MustCompile(`\bpscale_tkn_[A-Za-z0-9_]{43}\b`)
)

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"pscale_tkn_"}
}

func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds candidate secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate
	dataStr := string(input.Data)

	usernameMatches := usernamePat.FindAllString(dataStr, -1)
	passwordMatches := passwordPat.FindAllString(dataStr, -1)

	for _, username := range usernameMatches {

		for _, password := range passwordMatches {

			s1 := detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_PlanetScale,
				RawSpec:      detectors.RawSpec{Keys: []string{"id", "token"}, Delimiter: ":"},
				SecretParts: map[string]string{
					"id":    username,
					"token": password,
				},
			}

			candidates = append(candidates, s1)
		}
	}

	return candidates, nil
}

// Verify checks one candidate against the provider.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	var s1 detectors.VerificationResult
	credentials := fmt.Sprintf("%s:%s", candidate.SecretParts["id"], candidate.SecretParts["token"])

	client := s.client
	if client == nil {
		client = defaultClient
	}

	// Construct HTTP request
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.planetscale.com/v1/organizations", nil)
	if err != nil {
		return s1, err
	}
	req.Header.Set("Authorization", credentials)
	req.Header.Set("accept", "application/json")

	// Send HTTP request
	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			s1.Verified = true
		} else if res.StatusCode == 401 {
			// The secret is determinately not verified
			s1.Verified = false
		} else {
			err = fmt.Errorf("unexpected status code %d", res.StatusCode)
			s1.VerificationError = err
		}
	} else {
		s1.VerificationError = err
	}

	return s1, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_PlanetScale
}

func (s Scanner) Description() string {
	return "PlanetScale is a database platform. PlanetScale tokens can be used to access and manage database instances."
}
