package azurefunctionkey

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.LegacyDetector = (*Scanner)(nil)

var (
	defaultClient = detectors.DetectorHttpClientWithNoLocalAddresses
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat      = regexp.MustCompile(detectors.PrefixRegex([]string{"azure"}) + `\b([a-zA-Z0-9_-]{20,56})\b={0,2}`)
	azureUrlPat = regexp.MustCompile(`\bhttps:\/\/([a-zA-Z0-9-]{2,30})\.azurewebsites\.net\/api\/([a-zA-Z0-9-]{2,30})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"azure"}
}

// FromData will find and optionally verify azure secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)
	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	urlMatches := azureUrlPat.FindAllStringSubmatch(dataStr, -1)
	for _, match := range matches {
		resTrim := strings.Split(strings.TrimSpace(match[0]), " ")
		resMatch := resTrim[len(resTrim)-1]
		for _, urlMatch := range urlMatches {
			resUrl := strings.TrimSpace(urlMatch[0])
			s1 := detectors.Result{
				DetectorType: detector_typepb.DetectorType_AzureFunctionKey,
				Raw:          []byte(resMatch),
				SecretParts: map[string]string{
					"key": resMatch,
					"url": resUrl,
				},
				RawV2: []byte(resMatch + resUrl),
			}

			if verify {
				client := s.client
				if client == nil {
					client = defaultClient
				}
				req, err := http.NewRequestWithContext(ctx, "GET", resUrl+"?code="+resMatch, nil)
				if err != nil {
					continue
				}
				res, err := client.Do(req)
				if err == nil {
					defer func() { _ = res.Body.Close() }()
					if res.StatusCode >= 200 && res.StatusCode < 300 {
						s1.Verified = true
					} else if res.StatusCode == 401 {
						// The secret is determinately not verified (nothing to do)
					} else {
						err = fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
						s1.SetVerificationError(err, resMatch)
					}
				} else {
					s1.SetVerificationError(err, resMatch)
				}
			}

			results = append(results, s1)
		}
	}

	return results, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AzureFunctionKey
}

func (s Scanner) Description() string {
	return "Azure Functions is a serverless compute service that lets you run event-triggered code without having to explicitly provision or manage infrastructure. Azure Function Keys can be used to access and manage these functions."
}

// Detect pairs every function key in the input with every function URL.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)
	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	urlMatches := azureUrlPat.FindAllStringSubmatch(dataStr, -1)
	candidates := make([]detectors.Candidate, 0, len(matches)*len(urlMatches))
	for _, match := range matches {
		resTrim := strings.Split(strings.TrimSpace(match[0]), " ")
		resMatch := resTrim[len(resTrim)-1]
		for _, urlMatch := range urlMatches {
			resUrl := strings.TrimSpace(urlMatch[0])
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_AzureFunctionKey,
				SecretParts: map[string]string{
					"key": resMatch,
					"url": resUrl,
				},
			})
		}
	}

	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["key"]), []byte(parts["key"] + parts["url"])
}

// Verify checks a function key against its function URL.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}
	req, err := http.NewRequestWithContext(ctx, "GET", candidate.SecretParts["url"]+"?code="+candidate.SecretParts["key"], nil)
	if err != nil {
		return detectors.VerificationResult{VerificationError: err}, nil
	}
	res, err := client.Do(req)
	if err != nil {
		return detectors.VerificationResult{VerificationError: err}, nil
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return detectors.VerificationResult{Verified: true}, nil
	} else if res.StatusCode == 401 {
		// The secret is determinately not verified (nothing to do)
		return detectors.VerificationResult{}, nil
	}
	return detectors.VerificationResult{VerificationError: fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)}, nil
}
