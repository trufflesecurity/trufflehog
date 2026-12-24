package triggerdev

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Synthetic credentials, put together at run time. GitHub reports Trigger.dev
// keys that it finds in public repositories, so none is written out in full.
const random = "CaqP2y042TOouoWsf9hsSdXF"

var (
	devKey       = withChecksum("tr_dev_" + random)
	stagingKey   = withChecksum("tr_stg_" + random)
	prodKey      = withChecksum("tr_prod_" + random)
	namedKey     = withChecksum("tr_prod_sk_" + random)
	accessToken  = withChecksum("tr_pat_" + random + random[:12])
	earlierKey20 = "tr_dev_" + random[:20]
	earlierKey24 = "tr_prod_" + random
	earlierNamed = "tr_stg_sk_" + random
	earlierToken = "tr_pat_" + random + random[:16]
)

func withChecksum(payload string) string {
	return payload + checksum(payload)
}

// The example from https://trigger.dev/docs/apikeys#checksum.
func TestTriggerDev_Checksum(t *testing.T) {
	payload := "tr_prod_" + random
	assert.Equal(t, "2Xj5jp", checksum(payload))
	assert.True(t, validChecksum(payload+"2Xj5jp"))
	assert.False(t, validChecksum(payload+"2Xj5jq"))
}

func TestTriggerDev_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{name: "development key", input: "TRIGGER_SECRET_KEY=" + devKey, want: []string{devKey}},
		{name: "staging key", input: "TRIGGER_SECRET_KEY=" + stagingKey, want: []string{stagingKey}},
		{name: "production key", input: `secretKey: "` + prodKey + `",`, want: []string{prodKey}},
		{name: "named API key", input: "TRIGGER_SECRET_KEY=" + namedKey + "\n", want: []string{namedKey}},
		{name: "personal access token", input: "TRIGGER_ACCESS_TOKEN=" + accessToken, want: []string{accessToken}},
		{name: "earlier key with 20 characters", input: "TRIGGER_SECRET_KEY=" + earlierKey20, want: []string{earlierKey20}},
		{name: "earlier key with 24 characters", input: "TRIGGER_SECRET_KEY=" + earlierKey24, want: []string{earlierKey24}},
		{name: "earlier named API key", input: "TRIGGER_SECRET_KEY=" + earlierNamed, want: []string{earlierNamed}},
		{name: "earlier personal access token", input: "TRIGGER_ACCESS_TOKEN=" + earlierToken, want: []string{earlierToken}},
		{name: "keys separated by a single character", input: devKey + "," + prodKey, want: []string{devKey, prodKey}},
		{name: "same key twice", input: prodKey + "\n" + prodKey, want: []string{prodKey}},

		{name: "key with an incorrect checksum", input: "tr_prod_" + random + "a1B2c3"},
		{name: "token with an incorrect checksum", input: "tr_pat_" + random + random[:12] + "a1B2c3"},
		{name: "checksum of another environment", input: "tr_dev_" + strings.TrimPrefix(prodKey, "tr_prod_")},
		{name: "key too long", input: prodKey + "X"},
		{name: "key too short", input: prodKey[:len(prodKey)-1]},
		{name: "key followed by a hyphen", input: prodKey + "-x"},
		{name: "key followed by an underscore", input: prodKey + "_x"},
		{name: "key inside a longer word", input: "x" + prodKey},
		{name: "preview key, which cannot be verified", input: withChecksum("tr_preview_" + random)},
		{name: "documentation placeholder", input: `TRIGGER_SECRET_KEY="tr_prod_sk_…"`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if len(test.want) > 0 {
				require.NotEmpty(t, ahoCorasickCore.FindDetectorMatches([]byte(test.input)),
					"keywords %v not matched by the input", d.Keywords())
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			require.NoError(t, err)

			got := make([]string, 0, len(results))
			for _, r := range results {
				assert.Equal(t, string(r.Raw), r.SecretParts["key"])
				got = append(got, string(r.Raw))
			}
			assert.ElementsMatch(t, test.want, got)
		})
	}
}

func TestTriggerDev_ExtraData(t *testing.T) {
	tests := []struct {
		key  string
		want map[string]string
	}{
		{key: devKey, want: map[string]string{"type": "environment_key", "environment": "dev"}},
		{key: stagingKey, want: map[string]string{"type": "environment_key", "environment": "stg"}},
		{key: namedKey, want: map[string]string{"type": "environment_key", "environment": "prod"}},
		{key: accessToken, want: map[string]string{"type": "personal_access_token"}},
	}

	for _, test := range tests {
		results, err := Scanner{}.FromData(context.Background(), false, []byte(test.key))
		require.NoError(t, err)
		require.Len(t, results, 1)
		assert.Equal(t, test.want, results[0].ExtraData)
	}
}

// Captured from the API on 2026-12-23, except for the last two: the quarantined
// body follows Trigger.dev's public source code, and the blocked one stands for
// any 403 without the expected code and type.
const (
	bodyInvalidKey        = `{"error":"Invalid API key"}`
	bodyInvalidToken      = `{"error":"Invalid or Missing Access Token"}`
	bodyMissingPermission = `{"error":"Unauthorized. Missing permission: read:runs or read:tasks","code":"unauthorized","param":"access_token","type":"authorization"}`
	bodyQuarantined       = `{"error":"This API key can only trigger tasks until 2026-12-05T13:20:00.000Z. See the security notice on your API keys page.","code":"unauthorized","param":"access_token","type":"authorization"}`
	bodyBlocked           = `{"error":"Unauthorized"}`
)

func TestTriggerDev_Verification(t *testing.T) {
	tests := []struct {
		name                string
		key                 string
		wantURL             string
		status              int
		body                string
		transportErr        error
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "live key", key: prodKey, wantURL: runsURL, status: http.StatusOK, body: `{"data":[]}`, wantVerified: true},
		{name: "live earlier key", key: earlierKey24, wantURL: runsURL, status: http.StatusOK, body: `{"data":[]}`, wantVerified: true},
		{name: "live key without access to runs", key: namedKey, wantURL: runsURL, status: http.StatusForbidden, body: bodyMissingPermission, wantVerified: true},
		{name: "leaked key that can still trigger tasks", key: prodKey, wantURL: runsURL, status: http.StatusForbidden, body: bodyQuarantined, wantVerified: true},
		{name: "unknown, revoked or expired key", key: prodKey, wantURL: runsURL, status: http.StatusUnauthorized, body: bodyInvalidKey},
		{name: "live token", key: accessToken, wantURL: whoamiURL, status: http.StatusOK, body: `{"userId":"user_1"}`, wantVerified: true},
		{name: "unknown, revoked or expired token", key: accessToken, wantURL: whoamiURL, status: http.StatusUnauthorized, body: bodyInvalidToken},
		{name: "forbidden for another reason", key: prodKey, wantURL: runsURL, status: http.StatusForbidden, body: bodyBlocked, wantVerificationErr: true},
		{name: "forbidden by a different service", key: prodKey, wantURL: runsURL, status: http.StatusForbidden, body: `<html>Forbidden</html>`, wantVerificationErr: true},
		{name: "rate limited", key: prodKey, wantURL: runsURL, status: http.StatusTooManyRequests, wantVerificationErr: true},
		{name: "server error", key: prodKey, wantURL: runsURL, status: http.StatusInternalServerError, wantVerificationErr: true},
		{name: "network error", key: prodKey, wantURL: runsURL, transportErr: errors.New("connection refused"), wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requests := 0
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(r *http.Request) (*http.Response, error) {
					requests++
					assert.Equal(t, http.MethodGet, r.Method)
					assert.Equal(t, test.wantURL, r.URL.String())
					assert.Equal(t, "Bearer "+test.key, r.Header.Get("Authorization"))
					if test.transportErr != nil {
						return nil, test.transportErr
					}
					return &http.Response{
						Request:    r,
						StatusCode: test.status,
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				},
			}}}

			results, err := s.FromData(context.Background(), true, []byte(test.key))
			require.NoError(t, err)
			require.Len(t, results, 1)
			assert.Equal(t, 1, requests)
			assert.Equal(t, test.wantVerified, results[0].Verified)
			assert.Equal(t, test.wantVerificationErr, results[0].VerificationError() != nil,
				"verification error = %v", results[0].VerificationError())
		})
	}
}

// With --filter-unverified, detectors.CleanResults keeps one verified result
// per Redacted value. Every live key in a chunk must survive it.
func TestTriggerDev_CleanResultsKeepsEveryVerifiedKey(t *testing.T) {
	s := Scanner{client: common.ConstantResponseHttpClient(http.StatusOK, "{}")}
	results, err := s.FromData(context.Background(), true, []byte(prodKey+"\n"+devKey+"\n"+accessToken))
	require.NoError(t, err)

	got := make([]string, 0, len(results))
	for _, r := range detectors.CleanResults(results, false) {
		got = append(got, r.Redacted)
	}
	assert.ElementsMatch(t, []string{
		"tr_prod_...j5jp",
		"tr_dev_..." + devKey[len(devKey)-4:],
		"tr_pat_..." + accessToken[len(accessToken)-4:],
	}, got)
}

func TestTriggerDev_IsFalsePositive(t *testing.T) {
	const randomWithWord = "q7Vh2TableWz9Kp4Rm8Tn3Jx"

	tests := []struct {
		name string
		key  string
		want bool
	}{
		{name: "key", key: prodKey, want: false},
		{name: "earlier key", key: earlierKey24, want: false},
		{name: "key containing a word", key: withChecksum("tr_prod_" + randomWithWord), want: false},
		{name: "earlier key containing a word", key: "tr_prod_" + randomWithWord, want: true},
		{name: "placeholder", key: withChecksum("tr_prod_" + strings.Repeat("x", 24)), want: true},
		{name: "earlier placeholder", key: "tr_prod_" + strings.Repeat("x", 24), want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, reason := Scanner{}.IsFalsePositive(detectors.Result{Raw: []byte(test.key)})
			assert.Equal(t, test.want, got, reason)
		})
	}
}
