package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct{ detectors.EndpointSetter }

// Ensure the Scanner satisfies the interfaces at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.Versioner = (*Scanner)(nil)
var _ detectors.EndpointCustomizer = (*Scanner)(nil)
var _ detectors.CloudProvider = (*Scanner)(nil)

func (Scanner) Version() int          { return 1 }
func (Scanner) CloudEndpoint() string { return "https://api.github.com" }

var (
	// Oauth token
	// https://developer.github.com/v3/#oauth2-token-sent-in-a-header
	keyPat = regexp.MustCompile(
		detectors.PrefixRegex([]string{
			"github_token", "github_secret", "github_key", "github_api", "github_pat",
			"githubtoken", "githubsecret", "githubkey", "githubapi", "githubpat",
			"gh_token", "gh_secret", "gh_key", "gh_api", "gh_pat",
			"ghtoken", "ghsecret", "ghkey", "ghapi", "ghpat",
		}) + `\b([0-9a-f]{40})\b`,
	)
)

// TODO: Add secret context?? Information about access, ownership etc
type UserRes struct {
	Login     string `json:"login"`
	Type      string `json:"type"`
	SiteAdmin bool   `json:"site_admin"`
	Name      string `json:"name"`
	Company   string `json:"company"`
	UserURL   string `json:"html_url"`
	Email     string `json:"email"`
	Location  string `json:"location"`
	// Included in GitHub Enterprise Server.
	LdapDN string `json:"ldap_dn"`
}

type HeaderInfo struct {
	Scopes string `json:"X-OAuth-Scopes"`
	Expiry string `json:"github-authentication-token-expiration"`
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"github", "gh"}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Github
}

func (s Scanner) Description() string {
	return "GitHub is a web-based platform used for version control and collaborative software development. GitHub tokens can be used to access and modify repositories and other resources."
}

var ghFalsePositives = map[detectors.FalsePositive]struct{}{
	detectors.FalsePositive("github commit"): {},
}

var ghKnownNonSensitivePrefixes = []string{
	"avatars.githubusercontent.com",            // GitHub avatar URLs
	"actions/",                                 // GitHub Actions paths
	"raw.githubusercontent.com/",               // Raw file URLs from GitHub
	"api.github.com/repos/",                    // GitHub API repository endpoints
	"gist.github.com/",                         // GitHub Gist URLs
	"sha256:",                                  // SHA256 hash prefix
	"github.com/",                              // General GitHub repo URLs
	"pipelines.actions.githubusercontent.com/", // GitHub Actions infrastructure
	"ghcr.io/",                                 // GitHub Container Registry
}

// FromData will find and optionally verify GitHub secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds GitHub tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	matches := keyPat.FindAllStringSubmatch(dataStr, -1)

	var candidates []detectors.Candidate
	for _, match := range matches {
		// First match is entire regex, second is the first group.
		matchPrefix := match[0]
		token := match[1]

		// It may seem strange to filter out findings prior to verifying them. However, this credential looks like a
		// normal sha256 hash, which is an incredibly common string to see. So the filter here prevents an excessive
		// number of requests to be sent for findings which will almost certainly not be verified. It must occur before
		// verification, because otherwise the number of verification requests can be quite excessive.
		if isKnownNonSensitiveCommonPrefix(matchPrefix) {
			continue
		}

		// Note that this false positive check happens **before** verification! I don't know why it's written this way
		// but that's why this logic wasn't moved into a CustomFalsePositiveChecker implementation.
		if isFp, _ := detectors.IsKnownFalsePositive(token, ghFalsePositives, false); isFp {
			continue
		}

		if detectors.StringShannonEntropy(token) < 3.5 {
			continue
		}

		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Github,
			ExtraData: map[string]string{
				"rotation_guide": "https://howtorotate.com/docs/tutorials/github/",
				"version":        fmt.Sprintf("%d", s.Version()),
			},
			SecretParts: map[string]string{"key": token},
			RawSpec:     detectors.RawSpec{Keys: []string{"key"}},
		})
	}

	return candidates, nil
}

// Verify checks a GitHub token against the configured endpoints.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.VerificationClient(common.SaneHttpClient())
	isVerified, userResponse, headers, err := s.VerifyGithub(ctx, client, candidate.SecretParts["key"])
	return VerificationFromResponse(isVerified, userResponse, headers, err), nil
}

// VerificationFromResponse builds a VerificationResult from what VerifyGithub returned.
func VerificationFromResponse(isVerified bool, userResponse *UserRes, headers *HeaderInfo, err error) detectors.VerificationResult {
	extraData := map[string]string{}
	if userResponse != nil {
		SetUserResponse(userResponse, extraData)
	}
	if headers != nil {
		SetHeaderInfo(headers, extraData)
	}
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err, ExtraData: extraData}
}

func (s Scanner) VerifyGithub(ctx context.Context, client *http.Client, token string) (bool, *UserRes, *HeaderInfo, error) {
	// https://developer.github.com/v3/users/#get-the-authenticated-user
	var requestErr error
	for _, url := range s.Endpoints() {
		requestErr = nil

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/user", url), nil)
		if err != nil {
			continue
		}

		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("Authorization", fmt.Sprintf("token %s", token))
		res, err := client.Do(req)
		if err != nil {
			requestErr = err
			continue
		}

		if res.StatusCode >= 200 && res.StatusCode < 300 {
			var userResponse UserRes
			err = json.NewDecoder(res.Body).Decode(&userResponse)
			_ = res.Body.Close()
			if err == nil {
				// GitHub does not seem to consistently return this header.
				scopes := res.Header.Get("X-OAuth-Scopes")
				expiry := res.Header.Get("github-authentication-token-expiration")
				return true, &userResponse, &HeaderInfo{Scopes: scopes, Expiry: expiry}, nil
			}
		}
	}
	return false, nil, nil, requestErr
}

func SetUserResponse(userResponse *UserRes, extraData map[string]string) {
	extraData["username"] = userResponse.Login
	extraData["url"] = userResponse.UserURL
	extraData["account_type"] = userResponse.Type

	if userResponse.SiteAdmin {
		extraData["site_admin"] = "true"
	}
	if userResponse.Name != "" {
		extraData["name"] = userResponse.Name
	}
	if userResponse.Company != "" {
		extraData["company"] = userResponse.Company
	}
	if userResponse.LdapDN != "" {
		extraData["ldap_dn"] = userResponse.LdapDN
	}

	// email & location if user has made them public
	if userResponse.Email != "" {
		extraData["email"] = userResponse.Email
	}
	if userResponse.Location != "" {
		extraData["location"] = userResponse.Location
	}
}

func SetHeaderInfo(headers *HeaderInfo, extraData map[string]string) {
	if headers.Scopes != "" {
		extraData["scopes"] = headers.Scopes
	}
	if headers.Expiry != "" {
		extraData["expiry"] = headers.Expiry
	}
}

// isKnownNonSensitiveCommonPrefix checks if the given prefix is a known, non-sensitive value.
// The GitHub v1 detector uses a broad regex that can capture many false positives.
// This function helps filter out matches that begin with common, safe prefixes.
// Example: avatars.githubusercontent.com/u/56769451?u=088102b6160822bc68c25a2a5df170080d0b16a2
func isKnownNonSensitiveCommonPrefix(matchPrefix string) bool {
	for _, prefix := range ghKnownNonSensitivePrefixes {
		if strings.Contains(matchPrefix, prefix) {
			return true
		}
	}

	return false
}
