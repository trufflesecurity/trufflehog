package hive

import (
	"context"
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
	idPat  = regexp.MustCompile(detectors.PrefixRegex([]string{"hive"}) + `\b([0-9A-Za-z]{17})\b`)
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"hive"}) + `\b([0-9a-z]{32})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"hive"}
}

// FromData will find and optionally verify Hive secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Hive secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)
	var candidates []detectors.Candidate

	idMatches := idPat.FindAllStringSubmatch(dataStr, -1)
	keyMatches := keyPat.FindAllStringSubmatch(dataStr, -1)

	for _, match := range idMatches {

		idMatch := strings.TrimSpace(match[1])

		for _, match := range keyMatches {
			keyMatch := strings.TrimSpace(match[1])

			s1 := detectors.Candidate{
				DetectorType:        detector_typepb.DetectorType_Hive,
				RawSpec:             detectors.RawSpec{Keys: []string{"key"}},
				SecretParts:         map[string]string{"key": idMatch},
				VerificationContext: map[string]string{"api_key": keyMatch},
			}

			candidates = append(candidates, s1)
		}
	}

	return candidates, nil
}

// Verify checks a Hive secret against its API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	idMatch := candidate.SecretParts["key"]
	keyMatch := candidate.VerificationContext["api_key"]
	var s1 detectors.VerificationResult
	req, err := http.NewRequestWithContext(ctx, "GET", "https://app.hive.com/api/v1/testcredentials?user_id="+idMatch+"&api_key="+keyMatch, nil)
	if err != nil {
		return detectors.VerificationResult{VerificationError: err}, nil
	}
	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			s1.Verified = true
		}
	}
	return s1, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Hive
}

func (s Scanner) Description() string {
	return "Hive is a project management and collaboration tool. Hive API keys can be used to access and manage projects, tasks, and other data within a Hive workspace."
}
