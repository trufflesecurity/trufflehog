package doppler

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

type response struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Workplace struct {
		Name string `json:"name"`
	} `json:"workplace"`
}

type Scanner struct{}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.LegacyDetector = (*Scanner)(nil)

var (
	client = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	//keyPat = regexp.MustCompile(`\b(dp\.pt\.[a-zA-Z0-9]{43})\b`)
	keyPat = regexp.MustCompile(`\b(dp\.(?:ct|pt|st(?:\.[a-z0-9\-_]{2,35})?|sa|scim|audit)\.[a-zA-Z0-9]{40,44})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{
		"dp.ct.",
		"dp.pt.",
		"dp.st",
		"dp.sa.",
		"dp.scim.",
		"dp.audit.",
	}
}

// FromData will find and optionally verify Doppler secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)

	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_Doppler,
			Raw:          []byte(resMatch),
			SecretParts:  map[string]string{"key": resMatch},
			ExtraData:    map[string]string{},
		}

		if verify {
			req, err := http.NewRequestWithContext(ctx, "GET", "https://api.doppler.com/v3/me", nil)
			if err != nil {
				continue
			}
			req.Header.Add("Accept", "application/json")
			req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", resMatch))
			res, err := client.Do(req)
			if err == nil {
				defer func() { _ = res.Body.Close() }()
				if res.StatusCode >= 200 && res.StatusCode < 300 {
					s1.Verified = true
					var r response
					if err := json.NewDecoder(res.Body).Decode(&r); err != nil {
						s1.SetVerificationError(err, resMatch)
						continue
					}
					if r.Type != "" {
						s1.ExtraData["key type"] = r.Type
					}
					if r.Workplace.Name != "" {
						s1.ExtraData["workplace"] = r.Workplace.Name
					}
				}
			}
		}

		results = append(results, s1)
	}

	return results, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Doppler
}

func (s Scanner) Description() string {
	return "Doppler is a secrets management platform that allows teams to manage and secure environment variables and secrets. Doppler tokens can be used to access and manage these secrets."
}

// Detect finds Doppler tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	matches := keyPat.FindAllStringSubmatch(string(input.Data), -1)

	candidates := make([]detectors.Candidate, 0, len(matches))
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Doppler,
			SecretParts:  map[string]string{"key": resMatch},
			ExtraData:    map[string]string{},
		})
	}
	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["key"]), nil
}

// Verify checks a Doppler token against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	result := detectors.VerificationResult{ExtraData: map[string]string{}}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.doppler.com/v3/me", nil)
	if err != nil {
		return result, err
	}
	req.Header.Add("Accept", "application/json")
	req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", candidate.SecretParts["key"]))
	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			result.Verified = true
			var r response
			if err := json.NewDecoder(res.Body).Decode(&r); err != nil {
				result.VerificationError = err
				return result, nil
			}
			if r.Type != "" {
				result.ExtraData["key type"] = r.Type
			}
			if r.Workplace.Name != "" {
				result.ExtraData["workplace"] = r.Workplace.Name
			}
		}
	}
	return result, nil
}
