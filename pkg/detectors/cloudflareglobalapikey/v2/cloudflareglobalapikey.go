package cloudflareglobalapikey

import (
	"context"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	cfglobalapikey "github.com/trufflesecurity/trufflehog/v3/pkg/detectors/cloudflareglobalapikey"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interfaces at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.Versioner = (*Scanner)(nil)

func (Scanner) Version() int { return 2 }

var (
	client = common.SaneHttpClient()

	// 2026+ format: cfk_ prefix, sufficiently unique to match without keyword proximity.
	apiKeyPat = regexp.MustCompile(`\b(cfk_[a-zA-Z0-9]{40}[a-f0-9]{8})\b`)

	emailPat = regexp.MustCompile(common.EmailPattern)
)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"cfk_"}
}

// FromData will find and optionally verify CloudflareGlobalApiKey secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every Cloudflare global API key in the input with every email.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	apiKeyMatches := apiKeyPat.FindAllStringSubmatch(dataStr, -1)

	uniqueEmailMatches := make(map[string]struct{})
	for _, match := range emailPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueEmailMatches[strings.TrimSpace(match[1])] = struct{}{}
	}

	var candidates []detectors.Candidate
	for _, apiKeyMatch := range apiKeyMatches {
		apiKeyRes := strings.TrimSpace(apiKeyMatch[1])

		if len(uniqueEmailMatches) == 0 {
			// No email found; still report the token unverified.
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_CloudflareGlobalApiKey,
				RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
				SecretParts:  map[string]string{"key": apiKeyRes},
			})
			continue
		}

		for emailMatch := range uniqueEmailMatches {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_CloudflareGlobalApiKey,
				Redacted:     emailMatch,
				RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
				RawV2Spec:    &detectors.RawSpec{Keys: []string{"key", "email"}},
				SecretParts: map[string]string{
					"key":   apiKeyRes,
					"email": emailMatch,
				},
			})
		}
	}
	return candidates, nil
}

// Verify checks a Cloudflare global API key and email against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	emailMatch, ok := candidate.SecretParts["email"]
	if !ok {
		// A key without an email can't be verified.
		return detectors.VerificationResult{}, nil
	}
	isVerified, err := cfglobalapikey.VerifyGlobalAPIKey(ctx, client, candidate.SecretParts["key"], emailMatch)
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_CloudflareGlobalApiKey
}

func (s Scanner) Description() string {
	return "Cloudflare is a web infrastructure and website security company. Cloudflare API keys (cfk_ prefixed, 2026+ format) can be used to access and modify these services."
}
