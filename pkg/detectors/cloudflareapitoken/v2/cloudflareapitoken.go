package cloudflareapitoken

import (
	"context"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	cfapitoken "github.com/trufflesecurity/trufflehog/v3/pkg/detectors/cloudflareapitoken"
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

	// 2026+ formats: cfut_ (user token) and cfat_ (account token), self-identifying.
	keyPat = regexp.MustCompile(`\b(cf[ua]t_[a-zA-Z0-9]{40}[a-f0-9]{8})\b`)
	// Cloudflare account ID pattern for cfat_ token verification.
	accountIDPat = regexp.MustCompile(`\b([a-f0-9]{32})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"cfut_", "cfat_"}
}

// FromData will find and optionally verify CloudflareApiToken secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Cloudflare API tokens in the input, pairing account tokens with each nearby account ID.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)

	// Extract account IDs from surrounding data for cfat_ verification.
	uniqueAccountIDs := make(map[string]struct{})
	for _, match := range accountIDPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueAccountIDs[match[1]] = struct{}{}
	}

	var candidates []detectors.Candidate
	for _, match := range matches {
		resMatch := strings.TrimSpace(match[1])

		if strings.HasPrefix(resMatch, "cfat_") {
			// Account tokens: pair with each nearby account ID.
			if len(uniqueAccountIDs) == 0 {
				// No account ID found; still report the token. Verify leaves it unverified.
				candidates = append(candidates, detectors.Candidate{
					DetectorType: detector_typepb.DetectorType_CloudflareApiToken,
					RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
					SecretParts:  map[string]string{"key": resMatch},
				})
				continue
			}
			for accountID := range uniqueAccountIDs {
				candidates = append(candidates, detectors.Candidate{
					DetectorType: detector_typepb.DetectorType_CloudflareApiToken,
					RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
					RawV2Spec:    &detectors.RawSpec{Keys: []string{"key", "account_id"}},
					SecretParts: map[string]string{
						"key":        resMatch,
						"account_id": accountID,
					},
				})
			}
		} else {
			// cfut_ tokens use the user token verification endpoint.
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_CloudflareApiToken,
				RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
				SecretParts:  map[string]string{"key": resMatch},
			})
		}
	}
	return candidates, nil
}

// Verify checks a Cloudflare API token: account tokens with their account ID, user tokens on their own.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	resMatch := candidate.SecretParts["key"]
	if strings.HasPrefix(resMatch, "cfat_") {
		accountID, ok := candidate.SecretParts["account_id"]
		if !ok {
			// An account token without an account ID can't be verified.
			return detectors.VerificationResult{}, nil
		}
		isVerified, err := cfapitoken.VerifyAccountToken(ctx, client, resMatch, accountID)
		return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
	}
	isVerified, err := cfapitoken.VerifyUserToken(ctx, client, resMatch)
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_CloudflareApiToken
}

func (s Scanner) Description() string {
	return "Cloudflare is a web infrastructure and website security company. Cloudflare API tokens (cfut_/cfat_ prefixed, 2026+ format) can be used to manage and interact with Cloudflare services."
}
