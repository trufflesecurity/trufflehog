package chutes

import (
	"cmp"
	"context"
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

const verifyURL = "https://api.chutes.ai/users/me"

var (
	defaultClient = common.SaneHttpClient()

	// Chutes API keys start with the fixed "cpk_" prefix followed by an
	// alphanumeric body (docs examples show roughly 32 characters).
	keyPat = regexp.MustCompile(`\b(cpk_[A-Za-z0-9]{24,48})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"cpk_", "chutes_api_key", "chutes"}
}

// FromData will find and optionally verify Chutes API keys in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueMatches[match[1]] = struct{}{}
	}

	for match := range uniqueMatches {
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_Chutes,
			Raw:          []byte(match),
			SecretParts:  map[string]string{"key": match},
		}

		if verify {
			client := cmp.Or(s.client, defaultClient)
			isVerified, vErr := verifyKey(ctx, client, match)
			s1.Verified = isVerified
			s1.SetVerificationError(vErr, match)
		}

		results = append(results, s1)
	}

	return results, nil
}

// verifyKey calls the auth-gated GET /users/me endpoint, a read with no side effects.
//
// The error is non-nil only when verification is indeterminate:
//   - 200 OK           -> verified (true, nil)
//   - 401 Unauthorized -> determinate failure (false, nil)
//   - anything else    -> indeterminate failure (false, err), including 429 rate limits
func verifyKey(ctx context.Context, client *http.Client, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Accept", "application/json")

	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Chutes
}

func (s Scanner) Description() string {
	return "Chutes is a decentralized AI inference platform. Chutes API keys authenticate requests against the OpenAI-compatible inference API and are billed against the owner's balance."
}
