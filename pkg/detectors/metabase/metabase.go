package metabase

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	client = detectors.DetectorHttpClientWithLocalAddresses

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"metabase"}) + `\b([a-zA-Z0-9-]{36})\b`)

	baseURL = regexp.MustCompile(detectors.PrefixRegex([]string{"metabase"}) + `\b(https?:\/\/[-a-zA-Z0-9@:%._\+~#=]{7,256})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"metabase"}
}

// FromData will find and optionally verify Metabase secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every Metabase session token in the input with every valid base URL.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	urlMatches := baseURL.FindAllStringSubmatch(dataStr, -1)

	var candidates []detectors.Candidate
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		for _, urlMatch := range urlMatches {
			resURLMatch := strings.TrimSpace(urlMatch[1])

			if _, err := detectors.ParseURLAndStripPathAndParams(resURLMatch); err != nil {
				// if the URL is invalid just move onto the next one
				continue
			}

			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_Metabase,
				SecretParts: map[string]string{
					"key": resMatch,
					"url": resURLMatch,
				},
				RawSpec:   detectors.RawSpec{Keys: []string{"key"}},
				RawV2Spec: &detectors.RawSpec{Keys: []string{"key", "url"}},
			})
		}
	}
	return candidates, nil
}

// Verify checks a Metabase session token against its base URL.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	u, err := detectors.ParseURLAndStripPathAndParams(candidate.SecretParts["url"])
	if err != nil {
		return detectors.VerificationResult{VerificationError: err}, nil
	}
	isVerified, verificationErr := verifyMatch(ctx, client, u, candidate.SecretParts["key"])
	return detectors.VerificationResult{Verified: isVerified, VerificationError: verificationErr}, nil
}

func verifyMatch(ctx context.Context, client *http.Client, u *url.URL, resMatch string) (bool, error) {
	u.Path = "/api/user/current"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, err
	}
	req.Header.Add("X-Metabase-Session", resMatch)

	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return false, err
	}
	if res.StatusCode == http.StatusOK && json.Valid(body) {
		return true, nil
	}

	return false, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Metabase
}

func (s Scanner) Description() string {
	return "Metabase is an open-source business intelligence tool. Metabase session tokens can be used to access and interact with the Metabase API."
}
