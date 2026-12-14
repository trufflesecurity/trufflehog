package denodeploy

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
	tokenPat      = regexp.MustCompile(`\b(dd[pw]_[a-zA-Z0-9]{36})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"ddp_", "ddw_"}
}

type userResponse struct {
	Login string `json:"login"`
}

// FromData will find and optionally verify DenoDeploy secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Deno Deploy tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	tokenMatches := tokenPat.FindAllStringSubmatch(string(input.Data), -1)

	candidates := make([]detectors.Candidate, 0, len(tokenMatches))
	for _, tokenMatch := range tokenMatches {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: s.Type(),
			SecretParts:  map[string]string{"key": tokenMatch[1]},
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
		})
	}
	return candidates, nil
}

// Verify checks a Deno Deploy token against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	var result detectors.VerificationResult
	client := s.client
	if client == nil {
		client = defaultClient
	}

	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.deno.com/user", nil)
	if err != nil {
		return result, err
	}
	req.Header.Set("Authorization", "Bearer "+candidate.SecretParts["key"])

	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		switch res.StatusCode {
		case 200:
			result.Verified = true

			body, err := io.ReadAll(res.Body)
			if err != nil {
				result.VerificationError = err
			} else {
				var user userResponse
				if err := json.Unmarshal(body, &user); err != nil {
					result.VerificationError = err
				} else {
					result.ExtraData = map[string]string{
						"login": user.Login,
					}
				}
			}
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
	return detector_typepb.DetectorType_DenoDeploy
}

func (s Scanner) Description() string {
	return "DenoDeploy is a cloud service for deploying JavaScript and TypeScript applications. DenoDeploy tokens can be used to access and manage these deployments."
}
