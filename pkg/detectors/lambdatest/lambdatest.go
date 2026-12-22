package lambdatest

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
	detectors.DefaultMultiPartCredentialProvider
	client *http.Client
	// apiURL is overridable in tests; empty means the production endpoint.
	apiURL string
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

// Listing builds is a non-destructive, read-only call that requires basic
// auth with the account username and access key.
const lambdaTestAPIURL = "https://api.lambdatest.com/automation/api/v1/builds"

var (
	// The LT_ prefix and fixed 47-character body make the access key itself
	// distinctive, so the context keywords can stay specific to LambdaTest
	// instead of generic terms like "key", which would invite false positives.
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{
		"hub.lambdatest.com",
		"lambdatest",
		"LT_ACCESS_KEY",
		"LT_AUTHKEY",
	}) + `\b(LT_[a-zA-Z0-9]{47})\b`)

	userPat = regexp.MustCompile(detectors.PrefixRegex([]string{
		"hub.lambdatest.com",
		"lambdatest",
		"LT_USERNAME",
	}) + `\b([a-zA-Z0-9][a-zA-Z0-9._-]{3,63})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"lambdatest"}
}

func (s Scanner) getClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return common.SaneHttpClient()
}

func (s Scanner) endpoint() string {
	if s.apiURL != "" {
		return s.apiURL
	}
	return lambdaTestAPIURL
}

// FromData will find and optionally verify LambdaTest secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)
	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	userMatches := userPat.FindAllStringSubmatch(dataStr, -1)

	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		for _, userMatch := range userMatches {
			resUserMatch := strings.TrimSpace(userMatch[1])

			s1 := detectors.Result{
				DetectorType: detector_typepb.DetectorType_LambdaTest,
				Raw:          []byte(resMatch),
				SecretParts: map[string]string{
					"key":      resMatch,
					"username": resUserMatch,
				},
				RawV2: []byte(resMatch + resUserMatch),
			}

			if verify {
				isVerified, verificationErr := s.verifyLambdaTestCredentials(ctx, resUserMatch, resMatch)
				s1.Verified = isVerified
				s1.SetVerificationError(verificationErr, resMatch)
			}

			results = append(results, s1)
		}
	}

	return results, nil
}

func (s Scanner) verifyLambdaTestCredentials(ctx context.Context, username, accessKey string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint(), nil)
	if err != nil {
		return false, err
	}
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("User-Agent", common.UserAgent())
	req.SetBasicAuth(username, accessKey)

	res, err := s.getClient().Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = res.Body.Close() }()

	switch res.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		// Determinate failure: the API rejected these credentials.
		return false, nil
	default:
		// Indeterminate failure: anything else says nothing about the secret.
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_LambdaTest
}

func (s Scanner) Description() string {
	return "LambdaTest is a cloud web and mobile testing platform. LambdaTest credentials can be used to access and manage testing environments."
}
