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

	authTokenParser = jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithoutClaimsValidation(),
	)
)

// Ensure the Scanner satisfies the interfaces at compile time.
var _ interface {
	detectors.Detector
	detectors.MaxSecretSizeProvider
} = (*Scanner)(nil)

func (s Scanner) MaxSecretSize() int64 {
	return 4096
}

// Keywords pre-filter chunks. InVybjphcGki commonly appears in the base64url payload when iss is urn:api.
func (s Scanner) Keywords() []string {
	return []string{"kustomer", "kustomerapp", "kapi_", "InVybjphcGki"}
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
		parsed, _, parseErr := authTokenParser.ParseUnverified(match, claims)
		if parseErr != nil {
			continue
		}
		if parsed.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			continue
		}

		if !isAuthTokenJWT(parsed.Header, claims) {
			continue
		}
		seen[match] = struct{}{}

		id, _ := stringClaim(claims, "id")
		user, _ := stringClaim(claims, "user")
		org, _ := stringClaim(claims, "org")

		extra := map[string]string{}
		if kst, ok := headerString(parsed.Header, "kst"); ok {
			extra["kst"] = kst
		}

		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_KustomerAuthToken,
			Raw:          []byte(match),
			SecretParts: map[string]string{
				"key":           match,
				"auth_token_id": id,
				"user_id":       user,
				"org_id":        org,
			},
			ExtraData: extra,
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