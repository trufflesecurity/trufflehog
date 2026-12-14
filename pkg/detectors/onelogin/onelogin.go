package onelogin

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	oauthClientIDPat     = regexp.MustCompile(`(?i)id[a-zA-Z0-9_' "=]{0,20}([a-z0-9]{64})`)
	oauthClientSecretPat = regexp.MustCompile(`(?i)secret[a-zA-Z0-9_' "=]{0,20}([a-z0-9]{64})`)

	// TODO: Legacy API tokens

	apiDomains = []string{"api.us.onelogin.com", "api.eu.onelogin.com"}

	client = http.Client{Timeout: time.Second * 5}
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"onelogin"}
}

// FromData will find and optionally verify Onelogin secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds candidate secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate
	dataStr := string(input.Data)

	for _, clientID := range oauthClientIDPat.FindAllStringSubmatch(dataStr, -1) {
		for _, clientSecret := range oauthClientSecretPat.FindAllStringSubmatch(dataStr, -1) {

			s1 := detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_OneLogin,
				RawSpec:      detectors.RawSpec{Keys: []string{"client_id"}},
				SecretParts: map[string]string{
					"client_id":     clientID[1],
					"client_secret": clientSecret[1],
				},
				RawV2Spec: &detectors.RawSpec{Keys: []string{"client_id", "client_secret"}, Delimiter: ":"},
				Redacted:  clientID[1],
			}

			candidates = append(candidates, s1)
		}
	}

	return candidates, nil
}

// Verify checks one candidate against the provider.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	var s1 detectors.VerificationResult
	clientID := candidate.SecretParts["client_id"]
	clientSecret := candidate.SecretParts["client_secret"]

	for _, domain := range apiDomains {
		tokenURL := fmt.Sprintf("https://%s/auth/oauth2/v2/token", domain)
		req, err := http.NewRequestWithContext(ctx, "POST", tokenURL, strings.NewReader(`{"grant_type":"client_credentials"}`))
		if err != nil {
			continue
		}
		req.Header.Add("Authorization", fmt.Sprintf("client_id:%s, client_secret:%s", clientID, clientSecret))
		req.Header.Add("Content-Type", "application/json; charset=utf-8")
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close() // The request body is unused.

			if res.StatusCode >= 200 && res.StatusCode < 300 {
				s1.Verified = true
			}
		}
	}

	return s1, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_OneLogin
}

func (s Scanner) Description() string {
	return "OneLogin is an identity and access management provider. OneLogin OAuth client IDs and secrets can be used to authenticate and authorize API requests."
}
