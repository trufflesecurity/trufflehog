package eusend

import (
	"cmp"
	"context"
	"encoding/json"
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

const verifyURL = "https://api.eusend.dev/domains"

var (
	defaultClient = common.SaneHttpClient()

	// API keys are eu_live_ or eu_test_ followed by 32 random bytes in unpadded
	// base64url: 43 characters, the last of which carries only 4 bits and so is
	// one of the 16 characters below.
	keyPat = regexp.MustCompile(`\b(eu_(live|test)_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])(?:[^A-Za-z0-9_-]|$)`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"eu_live_", "eu_test_"}
}

// Detect finds eusend API keys in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	keys := make(map[string]string)
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		keys[match[1]] = match[2]
	}

	candidates := make([]detectors.Candidate, 0, len(keys))
	for key, mode := range keys {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_EUSend,
			SecretParts:  map[string]string{"key": key},
			ExtraData:    map[string]string{"mode": mode},
		})
	}

	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["key"]), nil
}

// Verify checks whether an eusend API key is live.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := cmp.Or(s.client, defaultClient)
	isVerified, err := verifyKey(ctx, client, candidate.SecretParts["key"])
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

// verifyKey lists the key's domains, a read with no side effects.
//
// The error is non-nil only when verification is indeterminate. eusend
// answers 401 for an unknown or revoked key. A key with sending access only
// is valid but may not read domains, so it gets 403 with the code FORBIDDEN;
// a 403 with any other body does not come from the eusend API.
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
	case http.StatusForbidden:
		var body struct {
			Code string `json:"code"`
		}
		if err := json.NewDecoder(io.LimitReader(res.Body, 1<<10)).Decode(&body); err != nil {
			return false, fmt.Errorf("failed to decode 403 response body: %w", err)
		}
		if body.Code == "FORBIDDEN" {
			return true, nil
		}
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// IsFalsePositive keeps the default placeholder checks but skips the English
// word check: eusend keys have a fixed prefix and length, and their random
// characters often contain a short word by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(strings.TrimPrefix(strings.TrimPrefix(string(result.Raw), "eu_live_"), "eu_test_"), detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_EUSend
}

func (s Scanner) Description() string {
	return "eusend is an EU-hosted email API for transactional and marketing email. eusend API keys can be used to send email and to read the domains, audiences and contacts of an organization."
}
