package github

import (
	"io"
	"net/http"
	"strings"
	"testing"

	gh "github.com/google/go-github/v67/github"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/analyzer/analyzers"
	"github.com/trufflesecurity/trufflehog/v3/pkg/analyzer/analyzers/github/classic"
	githubcommon "github.com/trufflesecurity/trufflehog/v3/pkg/analyzer/analyzers/github/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/analyzer/analyzers/github/finegrained"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResp(req *http.Request, status int, headers map[string]string, body string) *http.Response {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{
		Request:    req,
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// TestEMUGistForbidden verifies issue #4351: GitHub Enterprise Managed Users (EMUs)
// return HTTP 403 with body "Rate Limit Exceeded" and X-RateLimit-Remaining > 0 on
// GET /gists. GetAllGistsForUser and both classic & fine-grained token analyzers
// must succeed without failing or discarding repo/user metadata.
func TestEMUGistForbidden(t *testing.T) {
	emuGistHeaders := map[string]string{
		"X-RateLimit-Limit":     "5000",
		"X-RateLimit-Remaining": "4996",
		"X-RateLimit-Reset":     "1753720865",
	}
	emuGistBody := `{"message":"Rate Limit Exceeded","documentation_url":"https://docs.github.com/rest","status":"403"}`

	makeClient := func(gistsHeaders map[string]string) *gh.Client {
		httpClient := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/gists":
					return jsonResp(req, http.StatusForbidden, gistsHeaders, emuGistBody), nil
				case "/user/repos":
					return jsonResp(req, http.StatusOK, nil, `[{"name":"emu-repo","full_name":"corp/emu-repo","private":true,"owner":{"login":"corp","type":"Organization"}}]`), nil
				case "/repos/corp/emu-repo/collaborators":
					return jsonResp(req, http.StatusOK, nil, `[]`), nil
				default:
					return jsonResp(req, http.StatusForbidden, nil, `{"message":"Forbidden"}`), nil
				}
			}),
		}
		return gh.NewClient(httpClient)
	}

	t.Run("GetAllGistsForUser returns nil,nil on EMU 403 with remaining quota", func(t *testing.T) {
		gists, err := githubcommon.GetAllGistsForUser(makeClient(emuGistHeaders))
		require.NoError(t, err)
		require.Nil(t, gists)
	})

	t.Run("GetAllGistsForUser returns error on real rate limit exhaustion", func(t *testing.T) {
		exhausted := map[string]string{
			"X-RateLimit-Limit":     "5000",
			"X-RateLimit-Remaining": "0",
			"X-RateLimit-Reset":     "1753720865",
		}
		gists, err := githubcommon.GetAllGistsForUser(makeClient(exhausted))
		require.Error(t, err)
		require.Nil(t, gists)
	})

	t.Run("Classic token analysis succeeds on EMU 403", func(t *testing.T) {
		meta := &githubcommon.TokenMetadata{
			Type:        githubcommon.TokenTypeClassicPAT,
			FineGrained: false,
			User:        makeOwner("jdoe_corp", "User"),
			OauthScopes: []analyzers.Permission{{Value: "repo"}},
		}
		info, err := classic.AnalyzeClassicToken(makeClient(emuGistHeaders), meta)
		require.NoError(t, err)
		require.NotNil(t, info)
		require.Len(t, info.Repos, 1)
		require.Empty(t, info.Gists)
	})

	t.Run("Fine-grained token analysis succeeds on EMU 403", func(t *testing.T) {
		meta := &githubcommon.TokenMetadata{
			Type:        githubcommon.TokenTypeFineGrainedPAT,
			FineGrained: true,
			User:        makeOwner("jdoe_corp", "User"),
		}
		info, err := finegrained.AnalyzeFineGrainedToken(makeClient(emuGistHeaders), meta, true)
		require.NoError(t, err)
		require.NotNil(t, info)
		require.Len(t, info.AccessibleRepos, 1)
		require.Empty(t, info.Gists)
	})
}
