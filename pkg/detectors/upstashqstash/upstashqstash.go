package upstashqstash

import (
	"cmp"
	"context"
	"encoding/base64"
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
	// endpoints overrides defaultEndpoints in tests.
	endpoints []string
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

// QStash runs fully independent EU and US regions, each with its own tokens.
// https://upstash.com/docs/qstash/howto/multi-region
var defaultEndpoints = []string{
	"https://qstash-eu-central-1.upstash.io",
	"https://qstash-us-east-1.upstash.io",
}

var (
	defaultClient = common.SaneHttpClient()

	// QStash tokens are the standard base64 encoding of a JSON object that
	// starts with {"UserID":", whose first 14 characters always encode to
	// eyJVc2VySUQiOi (the 15th also depends on the first byte of the user ID).
	tokenPat = regexp.MustCompile(`\b(eyJVc2VySUQiOi[A-Za-z0-9+/]{40,300}={0,2})`)

	uuidPat = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type tokenPayload struct {
	UserID   string `json:"UserID"`
	Password string `json:"Password"`
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"eyJVc2VySUQiOi"}
}

// isQStashToken reports whether the token decodes to the JSON object QStash
// issues: a UUID user ID and a password. This rules out other base64 JSON that
// happens to start with a UserID field, and the fixed credentials of the local
// QStash development server (UserID "defaultUser", "testUser1", ...).
func isQStashToken(token string) bool {
	raw, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return false
	}
	var p tokenPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return false
	}
	return uuidPat.MatchString(p.UserID) && len(p.Password) >= 16
}

// FromData will find and optionally verify Upstash QStash tokens in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	tokens := make(map[string]struct{})
	for _, match := range tokenPat.FindAllStringSubmatch(dataStr, -1) {
		if isQStashToken(match[1]) {
			tokens[match[1]] = struct{}{}
		}
	}

	for token := range tokens {
		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_UpstashQStash,
			Raw:          []byte(token),
			SecretParts:  map[string]string{"key": token},
		}

		if verify {
			client := cmp.Or(s.client, defaultClient)
			endpoints := s.endpoints
			if len(endpoints) == 0 {
				endpoints = defaultEndpoints
			}
			isVerified, vErr := verifyToken(ctx, client, endpoints, token)
			r.Verified = isVerified
			r.SetVerificationError(vErr, token)
		}

		results = append(results, r)
	}

	return results, nil
}

// verifyToken lists the token's schedules, which only reads data, in each
// region until one of them knows the token's user.
//
// The error is non-nil only when verification is indeterminate. A region
// answers 404 when the user does not exist there, and 401 when the token is
// rejected; a token whose user exists in no region is invalid.
func verifyToken(ctx context.Context, client *http.Client, endpoints []string, token string) (bool, error) {
	for _, baseURL := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v2/schedules", nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")

		res, err := client.Do(req)
		if err != nil {
			return false, err
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()

		switch res.StatusCode {
		case http.StatusOK:
			return true, nil
		case http.StatusUnauthorized:
			return false, nil
		case http.StatusNotFound:
			// The user does not exist in this region: try the next one.
			continue
		default:
			return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
		}
	}
	return false, nil
}

// IsFalsePositive keeps the default placeholder checks but skips the English
// word check: a token is base64, which often contains a short word by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(string(result.Raw), detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_UpstashQStash
}

func (s Scanner) Description() string {
	return "Upstash QStash is a serverless message queue and scheduler. Its tokens can publish messages to any URL and read or change a user's schedules, queues and messages."
}
