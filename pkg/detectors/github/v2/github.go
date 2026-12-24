package github

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	v1 "github.com/trufflesecurity/trufflehog/v3/pkg/detectors/github/v1"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	v1.Scanner
}

// Ensure the Scanner satisfies the interfaces at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.Versioner = (*Scanner)(nil)
var _ detectors.EndpointCustomizer = (*Scanner)(nil)
var _ detectors.CloudProvider = (*Scanner)(nil)
var _ detectors.MaxSecretSizeProvider = (*Scanner)(nil)

func (s Scanner) Version() int {
	return 2
}
func (Scanner) CloudEndpoint() string { return "https://api.github.com" }

// MaxSecretSize is raised above the engine's 512 default so a stateless ghs_
// token (about 520 chars, sometimes more) is not cut off before keyPat sees it.
func (Scanner) MaxSecretSize() int64 { return 4096 }

var (
	// Oauth token
	// https://developer.github.com/v3/#oauth2-token-sent-in-a-header
	// Token type list:
	// https://github.blog/2021-04-05-behind-githubs-new-authentication-token-formats/
	// https://github.blog/changelog/2022-10-18-introducing-fine-grained-personal-access-tokens/
	//
	// App installation tokens (ghs_) come in two formats, each with its own branch:
	//   - stateless: ghs_ plus a signed JWT, e.g. ghs_<appid>_eyJ...: three
	//     base64url segments, two dots, about 520 chars. RE2 caps repeat counts
	//     at 1000.
	//   - stateful (old): ghs_ plus exactly 36 letters and digits.
	// ghs is kept out of the shared branch: its looser rule would also match a
	// piece of a stateless token, cut off where a dot was (for example in a
	// base64-decoded copy of the data), and report it as a second secret.
	// https://github.blog/changelog/2026-05-15-github-app-installation-tokens-per-request-override-header/
	keyPat = regexp.MustCompile(`\b(ghs_[A-Za-z0-9_-]{16,1000}\.[A-Za-z0-9_-]{16,1000}\.[A-Za-z0-9_-]{16,1000}|ghs_[a-zA-Z0-9]{36}\b|(?:ghp|gho|ghu|ghr|github_pat)_[a-zA-Z0-9_]{36,255}\b)`)

	// TODO: Oauth2 client_id and client_secret
	// https://developer.github.com/v3/#oauth2-keysecret

	// tokenTypesByPrefix maps each GitHub token prefix to a human-readable type.
	// Each prefix identifies a materially different credential (PAT, OAuth
	// grant, or GitHub App token) that is revoked/rotated through a different
	// GitHub settings page.
	// https://github.blog/2021-04-05-behind-githubs-new-authentication-token-formats/
	tokenTypesByPrefix = map[string]string{
		"ghp_":        "Personal Access Token (classic)",
		"github_pat_": "Personal Access Token (fine-grained)",
		"gho_":        "OAuth Access Token",
		"ghu_":        "GitHub App User-to-Server Token",
		"ghs_":        "GitHub App Server-to-Server (installation) Token",
		"ghr_":        "GitHub App Refresh Token",
	}
)

// githubTokenType returns the human-readable token type for a matched token,
// keyed off its prefix. Falls back to a generic label if no known prefix
// matches (should not happen given keyPat, but keeps this safe).
func githubTokenType(token string) string {
	for prefix, tokenType := range tokenTypesByPrefix {
		if strings.HasPrefix(token, prefix) {
			return tokenType
		}
	}
	return "Unknown GitHub token"
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}
}

// Detect finds GitHub tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)

	candidates := make([]detectors.Candidate, 0, len(matches))
	for _, match := range matches {
		// First match is entire regex, second is the first group.

		token := match[1]

		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Github,
			ExtraData: map[string]string{
				"rotation_guide": "https://howtorotate.com/docs/tutorials/github/",
				"version":        fmt.Sprintf("%d", s.Version()),
				"token_type":     githubTokenType(token),
			},
			SecretParts: map[string]string{"key": token},
		})
	}

	return candidates, nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["key"]), nil
}

// Verify checks a GitHub token against the configured endpoints.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.VerificationClient(common.SaneHttpClient())
	token := candidate.SecretParts["key"]

	// Installation tokens have no user behind them, so /user always
	// returns 403 for them. They are checked against /rate_limit instead.
	if strings.HasPrefix(token, "ghs_") {
		isVerified, err := s.verifyInstallationToken(ctx, client, token)
		return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
	}

	isVerified, userResponse, headers, err := s.VerifyGithub(ctx, client, token)
	return v1.VerificationFromResponse(isVerified, userResponse, headers, err), nil
}

// verifyInstallationToken checks a ghs_ token with GET /rate_limit, which
// accepts any valid token whatever its permissions and does not count against
// its rate limit. 200 means live, 401 means invalid or expired. Any other
// status is returned as an error so the result shows as unknown.
func (s Scanner) verifyInstallationToken(ctx context.Context, client *http.Client, token string) (bool, error) {
	var verifyErr error
	for _, url := range s.Endpoints() {
		verifyErr = nil

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/rate_limit", nil)
		if err != nil {
			verifyErr = err
			continue
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("Authorization", "token "+token)

		res, err := client.Do(req)
		if err != nil {
			verifyErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()

		switch res.StatusCode {
		case http.StatusOK:
			return true, nil
		case http.StatusUnauthorized:
			continue
		default:
			verifyErr = fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
		}
	}
	return false, verifyErr
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Github
}

func (s Scanner) Description() string {
	return "GitHub is a platform for version control and collaboration. Personal access tokens (PATs) can be used to access and modify repositories and other resources."
}
