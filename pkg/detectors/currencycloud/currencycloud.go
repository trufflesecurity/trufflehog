package currencycloud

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
	keyPat   = regexp.MustCompile(detectors.PrefixRegex([]string{"currencycloud"}) + `\b([0-9a-z]{64})\b`)
	emailPat = regexp.MustCompile(common.EmailPattern)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"currencycloud"}
}

// FromData will find and optionally verify Currencycloud secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every Currencycloud API key in the input with every login email.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)

	uniqueEmailMatches := make(map[string]struct{})
	for _, match := range emailPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueEmailMatches[strings.TrimSpace(match[1])] = struct{}{}
	}

	var candidates []detectors.Candidate
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		for emailmatch := range uniqueEmailMatches {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_CurrencyCloud,
				RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
				SecretParts:  map[string]string{"key": resMatch},
				// The email is not a secret part, so it rides along for Verify.
				VerificationContext: map[string]string{"email": emailmatch},
			})
		}
	}
	return candidates, nil
}

// Verify checks a Currencycloud API key and login email against the demo and production APIs.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	resMatch := candidate.SecretParts["key"]
	emailmatch := candidate.VerificationContext["email"]
	environments := []string{"devapi", "api"}
	for _, env := range environments {
		// Get authentication token
		payload := strings.NewReader(`{"login_id":"` + emailmatch + `","api_key":"` + resMatch + `"`)
		req, err := http.NewRequestWithContext(ctx, "POST", "https://"+env+".currencycloud.com/v2/authenticate/api", payload)
		if err != nil {
			continue
		}
		req.Header.Add("Content-Type", "application/json")
		res, err := client.Do(req)
		if err == nil {
			defer func() { _ = res.Body.Close() }()
			bodyBytes, err := io.ReadAll(res.Body)
			if err != nil {
				continue
			}
			body := string(bodyBytes)
			if strings.Contains(body, "auth_token") {
				return detectors.VerificationResult{
					Verified:  true,
					ExtraData: map[string]string{"environment": fmt.Sprintf("https://%s.currencycloud.com", env)},
				}, nil
			}
		}
	}
	return detectors.VerificationResult{}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_CurrencyCloud
}

func (s Scanner) Description() string {
	return "Currencycloud provides a global payments platform that allows businesses to make payments and manage currency risk. Currencycloud API keys can be used to access and manage these financial services."
}
