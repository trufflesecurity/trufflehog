package opencode

import (
	"cmp"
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
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

const verifyURL = "https://opencode.ai/console/api/v1/models"

var (
	defaultClient = common.SaneHttpClient()

	// OpenCode API keys are 51 characters: the fixed prefix oc_sk_, a
	// 12-character lowercase hex key identifier, an underscore, and a
	// 32-character base64url secret. The secret can start or end with "-"
	// or "_", so a trailing \b would fail to match a key ending in "-"
	// (no word boundary between two non-word characters). The explicit
	// trailing class below captures only the key, and also rejects a
	// longer base64url run instead of matching its first 32 characters.
	// The full secret is required, so the truncated prefix the Console
	// shows after creation (oc_sk_<12 hex>_...) does not match.
	//
	// The legacy sk- form is deliberately not matched: it collides with
	// every other sk- provider, and the distinctive oc_sk_ form is the
	// one current keys use.
	keyPat = regexp.MustCompile(`\b(oc_sk_[a-f0-9]{12}_[A-Za-z0-9_-]{32})(?:[^A-Za-z0-9_-]|$)`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"oc_sk_"}
}

// FromData will find and optionally verify OpenCode API keys in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	seen := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		key := match[1]
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_OpenCode,
			Raw:          []byte(key),
			SecretParts:  map[string]string{"key": key},
		}

		if verify {
			client := cmp.Or(s.client, defaultClient)
			isVerified, vErr := verifyKey(ctx, client, key)
			r.Verified = isVerified
			r.SetVerificationError(vErr, key)
		}

		results = append(results, r)
	}

	return results, nil
}

// verifyKey lists the models available to the key, a read with no side
// effects. The endpoint is auth-gated: it answers 401 without a valid key,
// so a 200 verifies the key and a 401 is a determinate failure (invalid,
// expired or revoked). Anything else is indeterminate, including a 403
// from a valid key that lacks the Models read permission and 429 or 5xx
// responses, so those return an error rather than reading as a miss.
func verifyKey(ctx context.Context, client *http.Client, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, http.NoBody)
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

// IsFalsePositive keeps the default placeholder checks but skips the English
// word check: OpenCode keys have a fixed prefix and length, and their random
// secret characters often contain a short word by chance. Only the secret
// part is checked, since the prefix and hex identifier are not secret
// material.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	secret := strings.TrimPrefix(string(result.Raw), "oc_sk_")
	if i := strings.IndexByte(secret, '_'); i >= 0 {
		secret = secret[i+1:]
	}
	return detectors.IsKnownFalsePositive(secret, detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_OpenCode
}

func (s Scanner) Description() string {
	return "OpenCode is an AI coding agent. OpenCode API keys authenticate calls to OpenCode Models and the Console API, billed against the owner's workspace, and at higher permission levels can read workspace usage, members and settings."
}
