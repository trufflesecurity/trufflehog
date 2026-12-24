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

	// Username extraction is restricted to the explicit LT_USERNAME
	// identifier. Generic prefixes like "lambdatest" capture the wrong
	// token (and consume the LT_USERNAME prefix) whenever the product
	// name appears before the assignment.
	userPat = regexp.MustCompile(detectors.PrefixRegex([]string{
		"LT_USERNAME",
	}) + `\b([a-zA-Z0-9][a-zA-Z0-9._-]{3,63})\b`)

	// Credentials embedded in the hub URL, e.g.
	// https://username:LT_...@hub.lambdatest.com/wd/hub
	// Official grid hosts also include mobile-hub.lambdatest.com and the
	// regional hub.eu.lambdatest.com / hub.ap.lambdatest.com. The trailing
	// delimiter keeps lookalike suffixes such as hub.lambdatest.com.evil.com
	// from matching.
	hubPat = regexp.MustCompile(`(?i)https?://([a-zA-Z0-9][a-zA-Z0-9._-]{3,63}):(LT_[a-zA-Z0-9]{47})@(?:mobile-hub|hub(?:\.(?:eu|ap))?)\.lambdatest\.com(?:[/:?#\s"'` + "`" + `]|$)`)
)

// Keywords are used for efficiently pre-filtering chunks. The LT_*
// identifiers are included so .env-style chunks that never mention the
// product name still reach FromData.
func (s Scanner) Keywords() []string {
	return []string{"lambdatest", "lt_access_key", "lt_username", "lt_authkey"}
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
	hubMatches := hubPat.FindAllStringSubmatch(dataStr, -1)

	// Collect username/key pairs from both the identifier form and the
	// hub URL form, deduplicating pairs found by both.
	type credential struct{ username, key string }
	seen := make(map[credential]struct{})
	var credentials []credential
	add := func(username, key string) {
		c := credential{strings.TrimSpace(username), strings.TrimSpace(key)}
		if _, ok := seen[c]; ok {
			return
		}
		seen[c] = struct{}{}
		credentials = append(credentials, c)
	}
	for _, match := range matches {
		for _, userMatch := range userMatches {
			add(userMatch[1], match[1])
		}
	}
	for _, match := range hubMatches {
		add(match[1], match[2])
	}

	for _, cred := range credentials {
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_LambdaTest,
			Raw:          []byte(cred.key),
			SecretParts: map[string]string{
				"key":      cred.key,
				"username": cred.username,
			},
			RawV2: []byte(cred.key + cred.username),
		}

		if verify {
			isVerified, verificationErr := s.verifyLambdaTestCredentials(ctx, cred.username, cred.key)
			s1.Verified = isVerified
			s1.SetVerificationError(verificationErr, cred.key)
		}

		results = append(results, s1)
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
