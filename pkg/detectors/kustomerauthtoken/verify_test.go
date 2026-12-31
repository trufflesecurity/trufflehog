package kustomerauthtoken

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func httpResponse(status int, body string, headers map[string]string) *http.Response {
	h := make(http.Header)
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func validValidationJSON() string {
	return `{
  "data": {
    "type": "auth-validation",
    "attributes": {
      "userId": "507f191e810c19729de860ea",
      "orgId": "507f191e810c19729de860eb",
      "roles": ["org.permission.customer.read"]
    }
  }
}`
}

func testVerifyClient(fn roundTripFunc) *http.Client {
	base := &http.Client{
		Transport: fn,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return detectors.NewClientWithDedup(base)
}

func TestVerifyAuthToken(t *testing.T) {
	ctx := context.Background()
	token := "test.jwt.token"

	oldURL := validateTokenURL
	t.Cleanup(func() { validateTokenURL = oldURL })
	validateTokenURL = defaultValidateTokenURL

	t.Run("200 verified", func(t *testing.T) {
		client := testVerifyClient(func(req *http.Request) (*http.Response, error) {
			assert.Equal(t, "Bearer "+token, req.Header.Get("Authorization"))
			assert.Equal(t, defaultValidateTokenURL, req.URL.String())
			return httpResponse(http.StatusOK, validValidationJSON(), nil), nil
		})
		ok, extra, err := verifyAuthToken(ctx, client, token)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "507f191e810c19729de860ea", extra["user_id"])
		assert.Contains(t, extra["roles"], "org.permission.customer.read")
	})

	t.Run("401 unverified", func(t *testing.T) {
		client := testVerifyClient(func(*http.Request) (*http.Response, error) {
			return httpResponse(http.StatusUnauthorized, `{}`, nil), nil
		})
		ok, _, err := verifyAuthToken(ctx, client, token)
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("403 unverified", func(t *testing.T) {
		client := testVerifyClient(func(*http.Request) (*http.Response, error) {
			return httpResponse(http.StatusForbidden, `{}`, nil), nil
		})
		ok, _, err := verifyAuthToken(ctx, client, token)
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("301 pod redirect then 200", func(t *testing.T) {
		var calls []string
		client := testVerifyClient(func(req *http.Request) (*http.Response, error) {
			calls = append(calls, req.URL.String())
			switch req.URL.Hostname() {
			case "api.kustomerapp.com":
				return httpResponse(http.StatusMovedPermanently, "", map[string]string{
					"Location": "https://eu.api.kustomerapp.com/v1/auth/validate/token",
				}), nil
			case "eu.api.kustomerapp.com":
				return httpResponse(http.StatusOK, validValidationJSON(), nil), nil
			default:
				t.Fatalf("unexpected host %q", req.URL.Hostname())
				return nil, nil
			}
		})
		ok, _, err := verifyAuthToken(ctx, client, token)
		require.NoError(t, err)
		assert.True(t, ok)
		require.Len(t, calls, 2)
	})

	t.Run("308 pod redirect then 200", func(t *testing.T) {
		client := testVerifyClient(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Hostname() {
			case "api.kustomerapp.com":
				return httpResponse(http.StatusPermanentRedirect, "", map[string]string{
					"Location": "https://in.api.kustomerapp.com/v1/auth/validate/token",
				}), nil
			case "in.api.kustomerapp.com":
				return httpResponse(http.StatusOK, validValidationJSON(), nil), nil
			default:
				t.Fatalf("unexpected host %q", req.URL.Hostname())
				return nil, nil
			}
		})
		ok, _, err := verifyAuthToken(ctx, client, token)
		require.NoError(t, err)
		assert.True(t, ok)
	})

	t.Run("307 pod redirect then 200", func(t *testing.T) {
		var calls []string
		client := testVerifyClient(func(req *http.Request) (*http.Response, error) {
			calls = append(calls, req.URL.String())
			switch req.URL.Hostname() {
			case "api.kustomerapp.com":
				return httpResponse(http.StatusTemporaryRedirect, "", map[string]string{
					"Location": "https://eu.api.kustomerapp.com/v1/auth/validate/token",
				}), nil
			case "eu.api.kustomerapp.com":
				return httpResponse(http.StatusOK, validValidationJSON(), nil), nil
			default:
				t.Fatalf("unexpected host %q", req.URL.Hostname())
				return nil, nil
			}
		})
		ok, _, err := verifyAuthToken(ctx, client, token)
		require.NoError(t, err)
		assert.True(t, ok)
		require.Len(t, calls, 2)
	})

	t.Run("redirect untrusted host", func(t *testing.T) {
		client := testVerifyClient(func(*http.Request) (*http.Response, error) {
			return httpResponse(http.StatusFound, "", map[string]string{
				"Location": "https://evil.example/v1/auth/validate/token",
			}), nil
		})
		ok, _, err := verifyAuthToken(ctx, client, token)
		assert.False(t, ok)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "untrusted host")
	})

	t.Run("500 indeterminate", func(t *testing.T) {
		client := testVerifyClient(func(*http.Request) (*http.Response, error) {
			return httpResponse(http.StatusInternalServerError, ``, nil), nil
		})
		ok, _, err := verifyAuthToken(ctx, client, token)
		assert.False(t, ok)
		require.Error(t, err)
	})
}

func TestIsPodRedirectStatus(t *testing.T) {
	assert.True(t, isPodRedirectStatus(http.StatusMovedPermanently))
	assert.True(t, isPodRedirectStatus(http.StatusFound))
	assert.True(t, isPodRedirectStatus(http.StatusTemporaryRedirect))
	assert.True(t, isPodRedirectStatus(http.StatusPermanentRedirect))
	assert.False(t, isPodRedirectStatus(http.StatusOK))
	assert.False(t, isPodRedirectStatus(http.StatusBadGateway))
}

func TestIsAllowedKustomerAPIHost(t *testing.T) {
	assert.True(t, isAllowedKustomerAPIHost("api.kustomerapp.com"))
	assert.True(t, isAllowedKustomerAPIHost("eu.api.kustomerapp.com"))
	assert.False(t, isAllowedKustomerAPIHost("evil.example.com"))
}
