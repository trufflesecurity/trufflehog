package github_oauth2

import (
	"context"
	"strings"

	regexp "github.com/wasilibs/go-re2"
	"golang.org/x/oauth2/clientcredentials"
	"golang.org/x/oauth2/github"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interfaces at compile time.
var _ detectors.Detector = (*Scanner)(nil)

// This detector emits the cartesian product of every client ID and client secret in a
// chunk, so chunks routinely carry dozens of candidate pairs. Implementing ResultVerifier
// lets the verification cache verify only the pairs it has not seen before instead of
// re-verifying the whole product whenever one pair is novel.
var _ detectors.ResultVerifier = (*Scanner)(nil)

var (
	// Oauth2 client ID and secret
	oauth2ClientIDPat     = regexp.MustCompile(detectors.PrefixRegex([]string{"github"}) + `\b([a-zA-Z0-9]{20})\b`)
	oauth2ClientSecretPat = regexp.MustCompile(detectors.PrefixRegex([]string{"github"}) + `\b([a-f0-9]{40})\b`)

	// tokenURL is a variable rather than a direct reference to github.Endpoint.TokenURL so
	// that verification tests can redirect it at an httptest server.
	tokenURL = github.Endpoint.TokenURL
)

const (
	githubBadVerificationCodeError        = "bad_verification_code"
	githubIncorrectClientCredentialsError = "incorrect_client_credentials"
	githubClientNotFoundError             = "404 Not Found"
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"github"}
}

// FromData will find and optionally verify GitHub secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every OAuth2 client ID in the input with every client secret.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	// Oauth2 client ID and secret
	oauth2ClientIDMatches := oauth2ClientIDPat.FindAllStringSubmatch(dataStr, -1)
	oauth2ClientSecretMatches := oauth2ClientSecretPat.FindAllStringSubmatch(dataStr, -1)

	candidates := make([]detectors.Candidate, 0, len(oauth2ClientIDMatches)*len(oauth2ClientSecretMatches))
	for _, idMatch := range oauth2ClientIDMatches {
		for _, secretMatch := range oauth2ClientSecretMatches {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_GitHubOauth2,
				SecretParts: map[string]string{
					"id":     idMatch[1],
					"secret": secretMatch[1],
				},
				RawSpec:   detectors.RawSpec{Keys: []string{"id"}},
				RawV2Spec: &detectors.RawSpec{Keys: []string{"id", "secret"}},
				ExtraData: map[string]string{
					"rotation_guide": "https://howtorotate.com/docs/tutorials/github/",
				},
			})
		}
	}
	return candidates, nil
}

// Verify checks a client ID / client secret pair.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	clientCredentials := &clientcredentials.Config{
		ClientID:     candidate.SecretParts["id"],
		ClientSecret: candidate.SecretParts["secret"],
		TokenURL:     tokenURL,
	}

	_, err := clientCredentials.Token(ctx)
	// a valid pair is rejected with bad_verification_code and an invalid pair with
	// incorrect_client_credentials.
	// docs: https://docs.github.com/en/apps/oauth-apps/maintaining-oauth-apps/troubleshooting-oauth-app-access-token-request-errors
	if err == nil {
		return detectors.VerificationResult{}, nil
	}

	errMsg := err.Error()
	switch {
	case strings.Contains(errMsg, githubBadVerificationCodeError):
		return detectors.VerificationResult{Verified: true}, nil
	case strings.Contains(errMsg, githubIncorrectClientCredentialsError),
		strings.Contains(errMsg, githubClientNotFoundError):
		// dead credential, leave unverified with no error
		return detectors.VerificationResult{}, nil
	default:
		return detectors.VerificationResult{VerificationError: err}, nil
	}
}

// VerifyResult verifies a single client ID / client secret pair.
// the verification cache calls it directly for results that missed the cache, which
// is what keeps a chunk of many pairs from re-verifying pairs whose status is already known.
func (s Scanner) VerifyResult(ctx context.Context, result *detectors.Result) {
	verification, err := s.Verify(ctx, detectors.Candidate{SecretParts: result.SecretParts})
	if err != nil {
		verification.VerificationError = err
	}
	result.Verified = verification.Verified
	result.SetVerificationError(verification.VerificationError, result.SecretParts["secret"])
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_GitHubOauth2
}

func (s Scanner) Description() string {
	return "GitHub OAuth2 credentials are used to authenticate and authorize applications to access GitHub's API on behalf of a user or organization. These credentials include a client ID and client secret, which can be used to obtain access tokens for accessing GitHub resources."
}
