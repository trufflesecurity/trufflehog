package kustomerauthtoken

import (
	"context"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

var (
	defaultClient = detectors.NewClientWithDedup(detectors.DetectorHttpClientWithNoLocalAddresses)

	jwtKeyPat = regexp.MustCompile(`\b((?:eyJ|ewogIC|ewoid)[A-Za-z0-9_-]{12,}={0,2}\.(?:eyJ|ewo)[A-Za-z0-9_-]{12,}={0,2}\.[A-Za-z0-9_-]{12,})\b`)
)

// Ensure the Scanner satisfies the interfaces at compile time.
var _ interface {
	detectors.Detector
	detectors.MaxSecretSizeProvider
	detectors.CustomFalsePositiveChecker
} = (*Scanner)(nil)

// maxAuthTokenJWTSize accommodates role-heavy OAuth tokens above the engine default.
const maxAuthTokenJWTSize = 8192

func (s Scanner) MaxSecretSize() int64 {
	return maxAuthTokenJWTSize
}

// Keywords pre-filter chunks. Brand strings plus base64url fragments from AuthToken JWT
// header (kst) and payload (iss urn:api, aud urn:consumer|urn:private) so bare API_KEY=<jwt> matches.
func (s Scanner) Keywords() []string {
	return []string{
		"kustomer",
		"kustomerapp",
		"ImtzdCI6I", // header: "kst":
		"aXNzIjoidXJuOmFwaS",
		"c3MiOiJ1cm46YXBp",
		"LCJpc3MiOiJ1cm46YXBp",
		"YXVkIjoidXJuOmNvbnN1bWVy",
		"YXVkIjoidXJuOnByaXZhdGUi",
	}
}

// IsFalsePositive skips the English wordlist check; AuthToken JWTs are base64url and
// often contain dictionary-like substrings by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(string(result.Raw), detectors.DefaultFalsePositives, false)
}

// FromData finds Kustomer AuthToken JWTs and optionally verifies them against the public API.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)
	seen := make(map[string]struct{})

	for _, matchGroups := range jwtKeyPat.FindAllStringSubmatch(dataStr, -1) {
		match := matchGroups[1]
		if _, dup := seen[match]; dup {
			continue
		}

		claims := jwt.MapClaims{}
		parsed, _, parseErr := jwt.NewParser().ParseUnverified(match, claims)
		if parseErr != nil {
			continue
		}
		if parsed.Method == nil || parsed.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			continue
		}

		if !isAuthTokenJWT(claims) {
			continue
		}
		seen[match] = struct{}{}

		extra := map[string]string{}
		if id, ok := stringClaim(claims, "id"); ok {
			extra["auth_token_id"] = id
		}
		if user, ok := stringClaim(claims, "user"); ok {
			extra["user_id"] = user
		}
		if org, ok := stringClaim(claims, "org"); ok {
			extra["org_id"] = org
		}
		if kst, ok := headerString(parsed.Header, "kst"); ok {
			extra["kst"] = kst
		}

		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_KustomerAuthToken,
			Raw:          []byte(match),
			SecretParts:  map[string]string{"key": match},
			ExtraData:    extra,
		}

		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}
			isVerified, verifyExtra, verificationErr := verifyAuthToken(ctx, client, match)
			s1.Verified = isVerified
			for k, v := range verifyExtra {
				if s1.ExtraData == nil {
					s1.ExtraData = map[string]string{}
				}
				s1.ExtraData[k] = v
			}
			s1.SetVerificationError(verificationErr, match)
		}

		results = append(results, s1)
	}

	return results, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_KustomerAuthToken
}

func (s Scanner) Description() string {
	return "Kustomer is a customer service CRM. AuthToken JWTs are bearer credentials for API keys, OAuth access tokens, and agent sessions on the Kustomer public API."
}
