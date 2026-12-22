package argosprojectapikey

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
	// verifyURL overrides defaultVerifyURL in tests.
	verifyURL string
}

// Ensure the Scanner satisfies the interfaces at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.CustomFalsePositiveChecker = (*Scanner)(nil)

// GET /v2/project reads the project the key belongs to. Argos authenticates
// the key before anything else, and answers 401 to every authentication
// failure, so:
//   - 200                      -> live key linked to one project
//   - 400 naming ARGOS_PROJECT -> live key linked to several projects, which
//     must name one with the project query parameter
//   - 401                      -> unknown, deleted or expired key
const defaultVerifyURL = "https://api.argos-ci.com/v2/project"

var (
	defaultClient = common.SaneHttpClient()

	// Project API keys are argos_ followed by 34 characters: lowercase
	// letters and the digits 1 to 9 for current keys, lowercase hex for keys
	// created between December 2024 and April 2026. Older keys have no
	// prefix and are not detected.
	keyPat = regexp.MustCompile(`\b(argos_[a-z0-9]{34})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"argos_"}
}

// FromData will find and optionally verify Argos project API keys in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	keys := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		keys[match[1]] = struct{}{}
	}

	for key := range keys {
		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_ArgosProjectApiKey,
			Raw:          []byte(key),
			// CleanResults keeps one verified result per Redacted value, so
			// each key needs its own.
			Redacted:    key[:len("argos_")] + "..." + key[len(key)-4:],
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

	case http.StatusBadRequest:
		// Only the error asking a key linked to several projects to choose
		// one says the key authenticated. Any other 400 says nothing about it.
		// Argos keeps ARGOS_PROJECT in that message for this detector, and
		// its API tests check it:
		// https://github.com/argos-ci/argos/blob/main/apps/backend/src/api/handlers/projectTokens.e2e.test.ts
		var body struct {
			Error string `json:"error"`
		}
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			return false, fmt.Errorf("failed to decode 400 response body: %w", err)
		}
		if strings.Contains(body.Error, "ARGOS_PROJECT") {
			return true, nil
		}
		return false, fmt.Errorf("unexpected 400 response: %q", body.Error)

	case http.StatusUnauthorized:
		return false, nil

	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// IsFalsePositive keeps the default placeholder checks but skips the English
// word check: Argos keys have a fixed prefix and length, and their 34 random
// characters often contain a short word by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(string(result.Raw), detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_ArgosProjectApiKey
}

func (s Scanner) Description() string {
	return "Argos is a visual testing platform. Project API keys let CI upload screenshots and create builds and deployments in the projects they are linked to."
}
