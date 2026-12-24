package skybiometry

import (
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
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	client = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat    = regexp.MustCompile(detectors.PrefixRegex([]string{"skybiometry"}) + `\b([0-9a-z]{25,26})\b`)
	secretPat = regexp.MustCompile(detectors.PrefixRegex([]string{"skybiometry"}) + `\b([0-9a-z]{25,26})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"skybiometry"}
}

// Detect finds SkyBiometry secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate

	dataStr := string(input.Data)

	uniqueKeyMatches, uniqueSecretMatches := make(map[string]struct{}), make(map[string]struct{})

	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueKeyMatches[match[1]] = struct{}{}
	}

	for _, match := range secretPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueSecretMatches[match[1]] = struct{}{}
	}

	for key := range uniqueKeyMatches {
		for secret := range uniqueSecretMatches {
			if key == secret {
				continue
			}

			s1 := detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_SkyBiometry,
				// "key" holds the API secret, as it always has; the API key Verify needs is "api_key".
				SecretParts: map[string]string{"key": secret, "api_key": key},
			}

			candidates = append(candidates, s1)
		}
	}

	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["key"]), nil
}

// Verify checks a SkyBiometry candidate against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	key := candidate.SecretParts["api_key"]
	secret := candidate.SecretParts["key"]
	var verification detectors.VerificationResult
	isVerified, verificationErr := verifySkyBiometery(ctx, client, key, secret)
	verification.Verified = isVerified
	verification.VerificationError = verificationErr
	return verification, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_SkyBiometry
}

func (s Scanner) Description() string {
	return "SkyBiometry is a facial recognition service. SkyBiometry API keys can be used to access and utilize their facial recognition API."
}

func verifySkyBiometery(ctx context.Context, client *http.Client, apiKey, apiSecret string) (bool, error) {
	apiURL := fmt.Sprintf("https://api.skybiometry.com/fc/account/authenticate?api_key=%s&api_secret=%s", apiKey, apiSecret)

	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		return false, err
	}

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
		return true, nil
	case http.StatusBadRequest, http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
}
