package flightstats

import (
	"context"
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
var _ detectors.Detector = (*Scanner)(nil)

var (
	client = common.SaneHttpClient()

	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	idPat  = regexp.MustCompile(detectors.PrefixRegex([]string{"flightstats"}) + `\b([0-9a-z]{8})\b`)
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"flightstats"}) + `\b([0-9a-z]{32})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"flightstats"}
}

// FromData will find and optionally verify Flightstats secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every Flightstats key in the input with every id.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)
	otherMatches := idPat.FindAllStringSubmatch(dataStr, -1)

	candidates := make([]detectors.Candidate, 0, len(matches)*len(otherMatches))
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		for _, otherMatch := range otherMatches {
			resId := strings.TrimSpace(otherMatch[1])
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_Flightstats,
				SecretParts:  map[string]string{"key": resMatch},
				// The id was never a secret part, so it travels in VerificationContext.
				VerificationContext: map[string]string{"id": resId},
				RawSpec:             detectors.RawSpec{Keys: []string{"key"}},
			})
		}
	}
	return candidates, nil
}

// Verify checks a Flightstats id / key pair against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	isVerified, err := verifyMatch(ctx, client, candidate.VerificationContext["id"], candidate.SecretParts["key"])
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

func verifyMatch(ctx context.Context, client *http.Client, resId string, resMatch string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://api.flightstats.com/flex/aircraft/rest/v1/json/availableFields?appId=%s&appKey=%s", resId, resMatch), nil)
	if err != nil {
		return false, err
	}
	req.Header.Add("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = res.Body.Close() }()
	bodyBytes, err := io.ReadAll(res.Body)
	if err != nil {
		return false, err
	}
	body := string(bodyBytes)
	validResponse := (res.StatusCode >= 200 && res.StatusCode < 300 && strings.Contains(body, "id")) || (res.StatusCode == 403 && strings.Contains(body, "application is not active"))
	if validResponse {
		return true, nil
	}

	return false, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Flightstats
}

func (s Scanner) Description() string {
	return "Flightstats provides APIs for accessing flight data and statistics. Flightstats API keys can be used to retrieve and manipulate flight-related information."
}
