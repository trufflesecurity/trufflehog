package kustomerauthtoken

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestScanner_KeywordPrefilter(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	token := signTestToken(t, validAuthTokenClaims(), nil)
	input := "export kustomer_api_key=" + token

	matches := ahoCorasickCore.FindDetectorMatches([]byte(input))
	require.NotEmpty(t, matches, "keywords %v should match input", d.Keywords())

	results, err := d.FromData(context.Background(), false, []byte(input))
	require.NoError(t, err)
	require.Len(t, results, 1)
}

func TestScanner_KeywordPrefilterBareAPIKey(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	token := signTestToken(t, validAuthTokenClaims(), map[string]any{"kst": "kapi_prod4"})
	input := "API_KEY=" + token

	matches := ahoCorasickCore.FindDetectorMatches([]byte(input))
	require.NotEmpty(t, matches, "payload/header JWT substrings should match without brand keywords")

	results, err := d.FromData(context.Background(), false, []byte(input))
	require.NoError(t, err)
	require.Len(t, results, 1)
}

func TestScanner_IsFalsePositive(t *testing.T) {
	// Long base64url blobs can contain English-word matches; AuthToken JWTs should not use wordlist FP.
	token := signTestToken(t, validAuthTokenClaims(), nil)
	got, _ := Scanner{}.IsFalsePositive(detectors.Result{Raw: []byte(token)})
	assert.False(t, got)

	got, _ = Scanner{}.IsFalsePositive(detectors.Result{Raw: []byte("example")})
	assert.True(t, got)
}

func TestScanner_MaxSecretSize(t *testing.T) {
	assert.Equal(t, int64(maxAuthTokenJWTSize), Scanner{}.MaxSecretSize())
}

func TestScanner_SecretPartsSingleKey(t *testing.T) {
	token := signTestToken(t, validAuthTokenClaims(), nil)
	results, err := Scanner{}.FromData(context.Background(), false, []byte("kustomer "+token))
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Len(t, results[0].SecretParts, 1)
	assert.NotEmpty(t, results[0].SecretParts["key"])
	assert.NotContains(t, strings.Join(keys(results[0].SecretParts), ","), "auth_token_id")
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
