package gitlab

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.EndpointSetter
}

// Ensure the Scanner satisfies the interfaces at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.EndpointCustomizer = (*Scanner)(nil)
var _ detectors.Versioner = (*Scanner)(nil)

func (Scanner) Version() int          { return 4 }
func (Scanner) CloudEndpoint() string { return "https://gitlab.com" }

var (
	defaultClient = common.SaneHttpClient()

	// Classic 20-character tokens. GitLab generates 20 characters after the
	// prefix for deploy tokens (gldt-) and runner authentication tokens
	// (glrt-, glrtr-). CI/CD job tokens (glcbt-) carry a 1-5 character
	// partition id, an underscore, then 20 characters, so the plain 20
	// character form would miss every real job token.
	classicKeyPat = regexp.MustCompile(`\b((?:gldt|glrtr|glrt)-[a-zA-Z0-9\-=_]{20}|glcbt-(?:[0-9a-zA-Z]{1,5}_)?[a-zA-Z0-9\-=_]{20})\b`)
	// Routable runner tokens share the shape GitLab introduced for routable
	// personal access tokens: glrt-t<version>_<body>.<2 chars>.<9 chars>.
	routableKeyPat = regexp.MustCompile(`\b(glrt-t[0-9]_[a-zA-Z0-9\-=_]{27,300}\.[0-9a-z]{2}\.[a-z0-9]{9})\b`)
)

func (s Scanner) getClient() *http.Client {
	return s.VerificationClient(cmp.Or(s.client, defaultClient))
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string { return []string{"gldt-", "glrt-", "glrtr-", "glcbt-"} }

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Gitlab
}

func (s Scanner) Description() string {
	return "GitLab deploy tokens, runner authentication tokens, and CI/CD job tokens can be used to authenticate to GitLab resources. Deploy tokens grant repository, package, and registry access without a user, runner tokens let a runner fetch jobs and execute them, and CI/CD job tokens give a running job limited API access."
}

func tokenType(token string) string {
	switch {
	case strings.HasPrefix(token, "gldt-"):
		return "deploy_token"
	case strings.HasPrefix(token, "glrt-"), strings.HasPrefix(token, "glrtr-"):
		return "runner_token"
	case strings.HasPrefix(token, "glcbt-"):
		return "ci_job_token"
	default:
		return ""
	}
}

// FromData will find and optionally verify Gitlab secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	seen := make(map[string]struct{})
	var matches []string
	for _, pat := range []*regexp.Regexp{routableKeyPat, classicKeyPat} {
		for _, match := range pat.FindAllStringSubmatch(dataStr, -1) {
			resMatch := strings.TrimSpace(match[1])
			if _, ok := seen[resMatch]; ok {
				continue
			}
			seen[resMatch] = struct{}{}
			matches = append(matches, resMatch)
		}
	}

	for _, resMatch := range matches {
		if detectors.StringShannonEntropy(resMatch) < 3.6 {
			continue
		}

		typ := tokenType(resMatch)

		for _, endpoint := range s.Endpoints() {
			s1 := detectors.Result{
				DetectorType: detector_typepb.DetectorType_Gitlab,
				Raw:          []byte(resMatch),
				RawV2:        []byte(resMatch + endpoint),
				ExtraData: map[string]string{
					"rotation_guide": "https://howtorotate.com/docs/tutorials/gitlab/",
					"version":        fmt.Sprintf("%d", s.Version()),
					"token_type":     typ,
				},
				SecretParts: map[string]string{
					"key":  resMatch,
					"host": endpoint,
				},
			}

			if verify && typ == "runner_token" {
				isVerified, extraData, verificationErr := VerifyRunnerToken(ctx, s.getClient(), endpoint, resMatch)
				s1.Verified = isVerified
				maps.Copy(s1.ExtraData, extraData)

				s1.SetVerificationError(verificationErr, resMatch)

				// for verified keys break out of the endpoint loop to continue to next secret
				if s1.Verified {
					results = append(results, s1)
					break
				}
			}

			results = append(results, s1)
		}
	}

	return results, nil
}

// VerifyRunnerToken checks a runner authentication token against
// POST /api/v4/runners/verify. A 200 response means the token is valid, a
// 403 means it is invalid. The endpoint requires a system identifier for
// glrt- tokens; runners generate one per machine and GitLab records it on
// first verify, so a fresh random identifier is accepted the same way. Note
// that a successful verify registers that identifier as a runner machine
// under the runner.
func VerifyRunnerToken(ctx context.Context, client *http.Client, baseEndpoint, token string) (bool, map[string]string, error) {
	form := url.Values{}
	form.Set("token", token)
	form.Set("system_id", uuid.NewString())

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseEndpoint+"/api/v4/runners/verify", strings.NewReader(form.Encode()))
	if err != nil {
		return false, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	res, err := client.Do(req)
	if err != nil {
		return false, nil, err
	}
	defer func() { _ = res.Body.Close() }()

	bodyBytes, err := io.ReadAll(res.Body)
	if err != nil {
		return false, nil, err
	}

	// 200 means the credentials are valid
	// 403 means the credentials are invalid
	switch res.StatusCode {
	case http.StatusOK:
		var body struct {
			TokenExpiresAt string `json:"token_expires_at"`
		}
		extraData := map[string]string{}
		if err := json.Unmarshal(bodyBytes, &body); err == nil && body.TokenExpiresAt != "" {
			extraData["token_expires_at"] = body.TokenExpiresAt
		}
		return true, extraData, nil
	case http.StatusForbidden:
		return false, nil, nil
	default:
		return false, nil, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}
