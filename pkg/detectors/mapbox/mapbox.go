package mapbox

import (
	"context"
	"encoding/json"
	"errors"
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
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.LegacyDetector = (*Scanner)(nil)

var (
	client = common.SaneHttpClient()
	keyPat = regexp.MustCompile(`\b(sk\.[a-zA-Z-_0-9\.]{80,240})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"mapbox"}
}

// FromData will find and optionally verify MapBox secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_MapBox,
			Raw:          []byte(resMatch),
			SecretParts:  map[string]string{"key": resMatch},
		}

		if verify {
			verified, badToken, err := verifyToken(ctx, client, resMatch)

			// [CG] The mapbox API is kind enough to tell us when a token is
			//      malformed or invalid, so we don't need to keep them even as
			//      unverified secrets.
			if badToken {
				continue
			}

			s1.SetVerificationError(err, resMatch)
			s1.Verified = verified
		}

		results = append(results, s1)
	}

	return results, nil
}

func verifyToken(
	ctx context.Context,
	client *http.Client,
	accessToken string,
) (verified, badToken bool, err error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.mapbox.com/tokens/v2?access_token="+accessToken, nil)
	if err != nil {
		err = fmt.Errorf("failed to create request: %w", err)
		return
	}

	res, err := client.Do(req)
	if err != nil {
		err = fmt.Errorf("failed to send request: %w", err)
		return
	}

	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		err = fmt.Errorf("failed to read resonse body: %w", err)
		return
	}

	// [CG] We should never get a 401 here; invalid/expired/revoked/malformed
	//      tokens return a 200 w/ a code instead
	if res.StatusCode != http.StatusOK {
		err = fmt.Errorf("unexpected response status %d", res.StatusCode)
		return
	}

	jsonBody := map[string]any{}
	if err = json.Unmarshal(body, &jsonBody); err != nil {
		err = fmt.Errorf("failed to parse response: %w", err)
		return
	}

	if code, ok := jsonBody["code"].(string); ok {
		switch code {
		case "TokenValid":
			verified = true
		case "TokenMalformed":
			badToken = true
		case "TokenInvalid":
			badToken = true
		case "TokenExpired":
		case "TokenRevoked":
		default:
			err = errors.New(`unexpected value for "code"`)
		}
	} else {
		err = errors.New(`malformed response; missing "code" field`)
	}

	return
}

// Detect finds MapBox tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	candidates := make([]detectors.Candidate, 0, len(matches))
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_MapBox,
			SecretParts:  map[string]string{"key": resMatch},
		})
	}
	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["key"]), nil
}

// Verify checks a MapBox token against the API. A malformed or invalid token is reported as unverified; FromData
// drops it instead, which is why this detector is still a LegacyDetector.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	verified, _, err := verifyToken(ctx, client, candidate.SecretParts["key"])
	return detectors.VerificationResult{Verified: verified, VerificationError: err}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_MapBox
}

func (s Scanner) Description() string {
	return "Mapbox provides location-based services and APIs. Mapbox access tokens can be used to interact with these services and modify data."
}
