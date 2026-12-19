package argospersonalapikey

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
	// verifyURL overrides defaultVerifyURL in tests.
	verifyURL string
}

// Ensure the Scanner satisfies the interfaces at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.CustomFalsePositiveChecker = (*Scanner)(nil)

// GET /v2/me reads the user who created the key. Every personal API key may
// call it, whatever teams it was given, and Argos answers 401 to an unknown,
// deleted or expired key.
const defaultVerifyURL = "https://api.argos-ci.com/v2/me"

var (
	defaultClient = common.SaneHttpClient()

	// Personal API keys are arp_ followed by 36 lowercase letters and digits.
	keyPat = regexp.MustCompile(`\b(arp_[a-z0-9]{36})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"arp_"}
}

// FromData will find and optionally verify Argos personal API keys in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	keys := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		keys[match[1]] = struct{}{}
	}

	for key := range keys {
		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_ArgosPersonalApiKey,
			Raw:          []byte(key),
			// CleanResults keeps one verified result per Redacted value, so
			// each key needs its own.
			Redacted:    key[:len("arp_")] + "..." + key[len(key)-4:],
			SecretParts: map[string]string{"key": key},
		}

		if verify {
			client := cmp.Or(s.client, defaultClient)
			isVerified, vErr := verifyKey(ctx, client, cmp.Or(s.verifyURL, defaultVerifyURL), key)
			r.Verified = isVerified
			r.SetVerificationError(vErr, key)
		}

		results = append(results, r)
	}

	return results, nil
}

// verifyKey reports whether the key is live. The error is non-nil only when
// verification is indeterminate.
func verifyKey(ctx context.Context, client *http.Client, verifyURL, key string) (bool, error) {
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
// word check: Argos keys have a fixed prefix and length, and their 36 random
// characters often contain a short word by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(string(result.Raw), detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_ArgosPersonalApiKey
}

func (s Scanner) Description() string {
	return "Argos is a visual testing platform. Personal API keys act as the user who created them, on their personal account and the teams the key was given, through the Argos REST API, CLI and MCP server."
}
