package sendbird

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat   = regexp.MustCompile(detectors.PrefixRegex([]string{"sendbird"}) + `\b([0-9a-f]{40})\b`)
	appIdPat = regexp.MustCompile(detectors.PrefixRegex([]string{"sendbird"}) + `\b([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})\b`)
)

type userResp struct {
	Code int `json:"code"`
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"sendbird"}
}

// FromData will find and optionally verify Sendbird secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Sendbird secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate

	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	appIdMatches := appIdPat.FindAllStringSubmatch(dataStr, -1)

	for _, appIdMatch := range appIdMatches {
		resAppIdMatch := strings.TrimSpace(appIdMatch[1])

		for _, match := range matches {
			resMatch := strings.TrimSpace(match[1])

			s1 := detectors.Candidate{
				DetectorType:        detector_typepb.DetectorType_Sendbird,
				RawSpec:             detectors.RawSpec{Keys: []string{"key"}},
				SecretParts:         map[string]string{"key": resMatch},
				VerificationContext: map[string]string{"resAppIdMatch": resAppIdMatch},
			}
			s1.ExtraData = map[string]string{
				"rotation_guide": "https://howtorotate.com/docs/tutorials/sendbird/",
			}

			candidates = append(candidates, s1)
		}
	}

	return candidates, nil
}

// Verify checks a Sendbird candidate against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	resAppIdMatch := candidate.VerificationContext["resAppIdMatch"]
	resMatch := candidate.SecretParts["key"]
	var verification detectors.VerificationResult
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://api-%s.sendbird.com/v3/users", resAppIdMatch), nil)
	if err != nil {
		return detectors.VerificationResult{}, err
	}
	req.Header.Add("Api-Token", resMatch)

	client := s.client
	if client == nil {
		client = defaultClient
	}

	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			verification.Verified = true
		} else if res.StatusCode == 400 { // Sendbird returns 400 for all errors
			var userResp userResp
			err := json.NewDecoder(res.Body).Decode(&userResp)
			if err != nil {
				err = fmt.Errorf("error decoding json response body: %w", err)
				verification.VerificationError = err
			} else if userResp.Code != 400401 {
				// https://sendbird.com/docs/chat/platform-api/v3/error-codes
				// Sendbird always includes its own error codes with 400 responses
				// 400401 (InvalidApiToken) is the only one that indicates a bad token
				err = fmt.Errorf("unexpected response code: %d", userResp.Code)
				verification.VerificationError = err
			}
		} else {
			err = fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
			verification.VerificationError = err
		}
	} else {
		verification.VerificationError = err
	}
	return verification, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Sendbird
}

func (s Scanner) Description() string {
	return "Sendbird is a communication platform providing chat, voice, and video services. Sendbird API tokens can be used to access and manage communication services."
}
