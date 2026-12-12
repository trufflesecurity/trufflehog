package e2b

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
	// endpoint overrides defaultEndpoint in tests.
	endpoint string
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

const defaultEndpoint = "https://api.e2b.app"

var (
	defaultClient = common.SaneHttpClient()

	// Team API keys are e2b_ followed by 20 random bytes, hex encoded.
	keyPat = regexp.MustCompile(`\b(e2b_[0-9a-f]{40})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"e2b_"}
}

// FromData will find and optionally verify E2B API keys in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	keys := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		keys[match[1]] = struct{}{}
	}

	for key := range keys {
		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_E2B,
			Raw:          []byte(key),
			SecretParts:  map[string]string{"key": key},
		}

		if verify {
			client := cmp.Or(s.client, defaultClient)
			endpoint := cmp.Or(s.endpoint, defaultEndpoint)
			isVerified, vErr := verifyKey(ctx, client, endpoint, key)
			r.Verified = isVerified
			r.SetVerificationError(vErr, key)
		}

		results = append(results, r)
	}

	return results, nil
}

// verifyKey lists the running sandboxes of the key's team, which only reads
// data.
//
// The error is non-nil only when verification is indeterminate. E2B answers
// 401 for any unknown or deleted key.
func verifyKey(ctx context.Context, client *http.Client, baseURL, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/sandboxes", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("X-API-Key", key)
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
// word check: E2B keys have a fixed prefix and length, and their 40 random hex
// characters can contain a short word such as "face" or "bead" by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(string(result.Raw), detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_E2B
}

func (s Scanner) Description() string {
	return "E2B provides cloud sandboxes for running AI-generated code. API keys can create, control and delete a team's sandboxes and templates."
}
