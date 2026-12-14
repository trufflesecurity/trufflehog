package shopify

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.CustomFalsePositiveChecker = (*Scanner)(nil)

var (
	client = detectors.DetectorHttpClientWithNoLocalAddresses

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat    = regexp.MustCompile(`\b(shppa_|shpat_)([0-9A-Fa-f]{32})\b`)
	domainPat = regexp.MustCompile(`[a-zA-Z0-9-]+\.myshopify\.com`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"shppa_", "shpat_"}
}

// FromData will find and optionally verify Shopify secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Shopify secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate

	dataStr := string(input.Data)

	keyMatches := keyPat.FindAllString(dataStr, -1)
	domainMatches := domainPat.FindAllString(dataStr, -1)

	for _, match := range keyMatches {
		key := strings.TrimSpace(match)

		for _, domainMatch := range domainMatches {
			domainRes := strings.TrimSpace(domainMatch)

			s1 := detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_Shopify,
				Redacted:     domainRes,
				RawSpec:      detectors.RawSpec{Keys: []string{"key", "store_url"}},
				SecretParts: map[string]string{
					"key":       key,
					"store_url": domainRes,
				},
			}

			// set key as the primary secret for engine to find the line number
			s1.PrimarySecret = key

			candidates = append(candidates, s1)

		}

	}

	return candidates, nil

}

// Verify checks a Shopify candidate against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	domainRes := candidate.SecretParts["store_url"]
	key := candidate.SecretParts["key"]
	var verification detectors.VerificationResult
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+domainRes+"/admin/oauth/access_scopes.json", nil)
	if err != nil {
		return detectors.VerificationResult{}, err
	}
	req.Header.Add("X-Shopify-Access-Token", key)
	res, err := client.Do(req)
	if err == nil {
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			shopifyTokenAccessScopes := shopifyTokenAccessScopes{}
			err := json.NewDecoder(res.Body).Decode(&shopifyTokenAccessScopes)
			if err == nil {
				var handleArray []string
				for _, handle := range shopifyTokenAccessScopes.AccessScopes {
					handleArray = append(handleArray, handle.Handle)

				}
				verification.Verified = true
				verification.ExtraData = map[string]string{
					"access_scopes": strings.Join(handleArray, ","),
				}
			}
			_ = res.Body.Close()
		}
	}
	return verification, nil
}

func (s Scanner) IsFalsePositive(_ detectors.Result) (bool, string) {
	return false, ""
}

type shopifyTokenAccessScopes struct {
	AccessScopes []struct {
		Handle string `json:"handle"`
	} `json:"access_scopes"`
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Shopify
}

func (s Scanner) Description() string {
	return "An ecommerce platform, API keys can be used to access customer data"
}
