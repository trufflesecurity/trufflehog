package azuresearchadminkey

import (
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
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	keyPat     = regexp.MustCompile(detectors.PrefixRegex([]string{"azure"}) + `\b([0-9a-zA-Z]{52})\b`)
	servicePat = regexp.MustCompile(detectors.PrefixRegex([]string{"azure"}) + `\b([0-9a-zA-Z]{7,40})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"azure"}
}

// FromData will find and optionally verify AzureSearchAdminKey secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	serviceMatches := servicePat.FindAllStringSubmatch(dataStr, -1)

	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])
		for _, serviceMatch := range serviceMatches {
			resServiceMatch := strings.TrimSpace(serviceMatch[1])

			s1 := detectors.Result{
				DetectorType: detector_typepb.DetectorType_AzureSearchAdminKey,
				Raw:          []byte(resMatch),
				RawV2:        []byte(resMatch + resServiceMatch),
				SecretParts: map[string]string{
					"key":     resMatch,
					"service": resServiceMatch,
				},
			}

			if verify {
				client := s.client
				if client == nil {
					client = defaultClient
				}
				verified, verificationErr := verifyKey(ctx, client, resServiceMatch, resMatch)
				s1.Verified = verified
				if verificationErr != nil {
					s1.SetVerificationError(verificationErr, resMatch)
				}
			}

			results = append(results, s1)
		}
	}

	return results, nil
}

const maxErrorBodySize = 4 << 10

type errorResponse struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func verifyKey(ctx context.Context, client *http.Client, service, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+service+".search.windows.net/servicestats?api-version=2023-10-01-Preview", nil)
	if err != nil {
		return false, err
	}
	req.Header.Add("api-key", key)

	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return true, nil
	case res.StatusCode == http.StatusUnauthorized, res.StatusCode == http.StatusForbidden:
		// The secret is determinately not verified (nothing to do).
		return false, nil
	case res.StatusCode == http.StatusBadRequest:
		body, readErr := io.ReadAll(io.LimitReader(res.Body, maxErrorBodySize))
		if readErr == nil && isDisabledServiceResponse(body) {
			// Azure Search returns HTTP 400 when the search service itself is disabled.
			return false, nil
		}
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func isDisabledServiceResponse(body []byte) bool {
	var errResp errorResponse
	if err := json.Unmarshal(body, &errResp); err != nil {
		return false
	}
	return strings.Contains(errResp.Error.Message, "The search service") &&
		strings.Contains(errResp.Error.Message, "is disabled")
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AzureSearchAdminKey
}

func (s Scanner) Description() string {
	return "Azure Search is a search-as-a-service solution that allows developers to incorporate search capabilities into their applications. Azure Search Admin Keys can be used to manage and query search services."
}
