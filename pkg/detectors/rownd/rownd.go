package rownd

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
	keyPat    = regexp.MustCompile(detectors.PrefixRegex([]string{"rownd"}) + `\b([a-z0-9]{8}\-[a-z0-9]{4}\-[a-z0-9]{4}\-[a-z0-9]{4}\-[a-z0-9]{12})\b`)
	secretPat = regexp.MustCompile(detectors.PrefixRegex([]string{"rownd"}) + `\b([a-z0-9]{48})\b`)
	idPat     = regexp.MustCompile(detectors.PrefixRegex([]string{"rownd"}) + `\b([0-9]{18})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"rownd"}
}

// FromData will find and optionally verify Rownd secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every Rownd app ID with every app key and secret in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	idMatches := idPat.FindAllStringSubmatch(dataStr, -1)
	keyMatches := keyPat.FindAllStringSubmatch(dataStr, -1)
	secretMatches := secretPat.FindAllStringSubmatch(dataStr, -1)

	var candidates []detectors.Candidate
	for _, idMatch := range idMatches {
		resId := strings.TrimSpace(idMatch[1])

		for _, match := range keyMatches {
			keyMatch := strings.TrimSpace(match[1])

			for _, secret := range secretMatches {

				secretMatch := strings.TrimSpace(secret[1])

				candidates = append(candidates, detectors.Candidate{
					DetectorType: detector_typepb.DetectorType_Rownd,
					SecretParts: map[string]string{
						"key":    keyMatch,
						"secret": secretMatch,
					},
					VerificationContext: map[string]string{"id": resId},
					RawSpec:             detectors.RawSpec{Keys: []string{"key"}},
					RawV2Spec:           &detectors.RawSpec{Keys: []string{"key", "secret"}},
				})
			}
		}
	}
	return candidates, nil
}

// Verify checks a Rownd app key and secret against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.rownd.io/applications/"+candidate.VerificationContext["id"]+"/users/data", nil)
	if err != nil {
		return detectors.VerificationResult{}, err
	}
	req.Header.Add("x-rownd-app-key", candidate.SecretParts["key"])
	req.Header.Add("x-rownd-app-secret", candidate.SecretParts["secret"])
	var verified bool
	res, err := client.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			verified = true
		}
	}
	return detectors.VerificationResult{Verified: verified}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Rownd
}

func (s Scanner) Description() string {
	return "Rownd is a platform for user data management. Rownd credentials can be used to access and modify user data and application settings."
}
