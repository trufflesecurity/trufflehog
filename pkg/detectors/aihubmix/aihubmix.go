package aihubmix

import (
	"context"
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
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	// AIHubMix keys use the generic "sk-" prefix shared with many providers, so a match
	// needs "aihubmix" nearby. The body length is not documented: a real key had 48
	// characters, and 32 to 64 allows for variation. AIHubMix's API spec also shows the form "sk-gateway-...".
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"aihubmix"}) + `\b(sk-(?:gateway-)?[A-Za-z0-9]{32,64})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"aihubmix"}
}

// FromData will find and optionally verify AIHubMix secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueMatches[match[1]] = struct{}{}
	}

	for match := range uniqueMatches {
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_AIHubMix,
			Raw:          []byte(match),
			ExtraData: map[string]string{
				"rotation_guide": "https://docs.aihubmix.com/en/console/api-keys",
			},
			SecretParts: map[string]string{"key": match},
		}

		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}

			isVerified, verificationErr := verifyMatch(ctx, client, match)
			s1.Verified = isVerified
			s1.SetVerificationError(verificationErr, match)
		}

		results = append(results, s1)
	}

	return
}

type errorResponse struct {
	Error struct {
		Code string `json:"code"`
	} `json:"error"`
}

func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, error) {
	// Listing tasks is read-only, costs nothing and requires a valid key.
	// /v1/models cannot be used: it answers 200 without any key.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://aihubmix.com/ai/v1/tasks", nil)
	if err != nil {
		return false, err
	}
	req.Header.Add("Authorization", "Bearer "+token)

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
		// A valid key that has reached its usage limit also gets a 401. Only the error
		// code tells it apart from an invalid key ("authentication_failed"). The key
		// works again once the limit is raised, so it counts as verified.
		var body errorResponse
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			return false, fmt.Errorf("decoding HTTP 401 response: %w", err)
		}
		return body.Error.Code == "key_quota_exhausted", nil
	case http.StatusForbidden:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AIHubMix
}

func (s Scanner) Description() string {
	return "AIHubMix is an API gateway for AI models from many providers. AIHubMix API keys grant access to model inference billed to the key owner."
}
