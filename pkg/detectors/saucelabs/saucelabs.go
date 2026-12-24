package saucelabs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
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
	// as per signup page username can be between 2 to 70 characters and must only contain letters, numbers, or characters (_-.)
	usernamePat = regexp.MustCompile(detectors.PrefixRegex([]string{"saucelabs", "username"}) + `\b([a-zA-Z0-9_\.-]{2,70})`)
	keyPat      = regexp.MustCompile(detectors.PrefixRegex([]string{"saucelabs"}) + `\b([a-z0-9]{8}\-[a-z0-9]{4}\-[a-z0-9]{4}\-[a-z0-9]{4}\-[a-z0-9]{12})\b`)
	baseUrlPat  = regexp.MustCompile(`\b(api\.[a-z]+-[a-z]+-[0-9]+\.saucelabs\.com)\b`)

	// regionBaseURLs are the API hosts of every customer-facing region. A credential only exists in the region its
	// account lives in, so when the data doesn't name a host we try each of them.
	regionBaseURLs = []string{
		"api.us-west-1.saucelabs.com",
		"api.eu-central-1.saucelabs.com",
		"api.us-east-4.saucelabs.com",
		"api.asia-south-2.saucelabs.com",
	}
)

type identityResponse struct {
	Sub string `json:"sub"`
}

func (s Scanner) getClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return defaultClient
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"saucelabs"}
}

// baseURLsKey is the SecretParts key holding the newline-joined region hosts named in the data, which Verify tries
// before the other regions.
const baseURLsKey = "base_urls"

// Detect pairs every SauceLabs username in the input with every access key.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	uniqueUserNameMatches, uniqueKeyMatches, uniqueBaseURLMatches := make(map[string]struct{}), make(map[string]struct{}), make(map[string]struct{})

	for _, match := range usernamePat.FindAllStringSubmatch(dataStr, -1) {
		uniqueUserNameMatches[match[1]] = struct{}{}
	}

	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueKeyMatches[match[1]] = struct{}{}
	}

	// Verify tries known regions named in the data first, then the rest. Credentials are only ever sent to known
	// regions, so planted text can't direct them to another saucelabs.com host.
	var namedBaseURLs []string
	for _, match := range baseUrlPat.FindAllStringSubmatch(dataStr, -1) {
		if !slices.Contains(regionBaseURLs, match[1]) {
			continue
		}
		if _, ok := uniqueBaseURLMatches[match[1]]; !ok {
			uniqueBaseURLMatches[match[1]] = struct{}{}
			namedBaseURLs = append(namedBaseURLs, match[1])
		}
	}

	var candidates []detectors.Candidate
	for userName := range uniqueUserNameMatches {
		for key := range uniqueKeyMatches {
			c := detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_SauceLabs,
				SecretParts: map[string]string{
					"username": userName,
					"key":      key,
				},
				ExtraData: map[string]string{},
			}

			if len(namedBaseURLs) > 0 {
				c.SecretParts[baseURLsKey] = strings.Join(namedBaseURLs, "\n")
				c.SecretParts["base_url"] = namedBaseURLs[0]
				// the first host named in the data is the best guess at the credential's region
				c.ExtraData["Base URL"] = namedBaseURLs[0]
			}

			candidates = append(candidates, c)
		}
	}

	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["username"]), []byte(parts["username"] + parts["key"])
}

// Verify tries the credential against each region in turn.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	// Try the regions named in the data first, then the rest. Only known regions are tried.
	var baseURLs []string
	if joined := candidate.SecretParts[baseURLsKey]; joined != "" {
		for _, baseURL := range strings.Split(joined, "\n") {
			if slices.Contains(regionBaseURLs, baseURL) && !slices.Contains(baseURLs, baseURL) {
				baseURLs = append(baseURLs, baseURL)
			}
		}
	}
	for _, baseURL := range regionBaseURLs {
		if !slices.Contains(baseURLs, baseURL) {
			baseURLs = append(baseURLs, baseURL)
		}
	}

	baseURL, verificationErr := verifySauceLabKeyAnyRegion(ctx, s.getClient(), candidate.SecretParts["username"], candidate.SecretParts["key"], baseURLs)
	verification := detectors.VerificationResult{VerificationError: verificationErr}
	if baseURL != "" {
		verification.Verified = true
		// add base url in extradata to know which region the credential belongs to
		verification.ExtraData = map[string]string{"Base URL": baseURL}
		verification.SecretParts = map[string]string{"base_url": baseURL}
	}
	return verification, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_SauceLabs
}

func (s Scanner) Description() string {
	return "A service for cross browser testing, API keys can create and access tests from potentially sensitive internal websites"
}

// verifySauceLabKeyAnyRegion tries the credential against each base URL in order and returns the first one that
// accepts it. If none do, it returns the last indeterminate error, since the credential may be live in that region.
func verifySauceLabKeyAnyRegion(ctx context.Context, client *http.Client, userName, key string, baseURLs []string) (string, error) {
	var lastErr error
	for _, baseURL := range baseURLs {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		isVerified, err := verifySauceLabKey(ctx, client, userName, key, baseURL)
		if isVerified {
			return baseURL, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	return "", lastErr
}

// verifySauceLabKey calls the identity endpoint, which accepts any valid credential regardless of role
// and is documented to return only 200 or 401. Any other response (e.g. a 403 from a proxy) is indeterminate.
func verifySauceLabKey(ctx context.Context, client *http.Client, userName, key, baseURL string) (bool, error) {
	apiURL := fmt.Sprintf("https://%s/auth/v1/identity", baseURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, http.NoBody)
	if err != nil {
		return false, err
	}

	req.SetBasicAuth(userName, key)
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
		var identity identityResponse
		if err := json.NewDecoder(resp.Body).Decode(&identity); err != nil {
			return false, fmt.Errorf("unexpected response body: %w", err)
		}
		if identity.Sub == "" {
			return false, fmt.Errorf("unexpected response body: missing account id")
		}
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected status code %v", resp.StatusCode)
	}
}
