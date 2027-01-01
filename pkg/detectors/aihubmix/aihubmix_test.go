package aihubmix

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestAIHubMix_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{name: "env variable", input: "AIHUBMIX_API_KEY=sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{"sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "openai client config", input: "base_url=\"https://aihubmix.com/v1\"\napi_key=\"sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu\"", want: []string{"sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "anthropic style config", input: "ANTHROPIC_BASE_URL=https://aihubmix.com\nANTHROPIC_AUTH_TOKEN=sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{"sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "json", input: "{\"AIHUBMIX_API_KEY\": \"sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu\"}", want: []string{"sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "gateway form", input: "AIHUBMIX_API_KEY=sk-gateway-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{"sk-gateway-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "48 characters", input: "AIHUBMIX_API_KEY=sk-Qw7xNp2rTz9vKmL5eBc8dF3gQw7xNp2rTz9vKmL5eBc8dF3g", want: []string{"sk-Qw7xNp2rTz9vKmL5eBc8dF3gQw7xNp2rTz9vKmL5eBc8dF3g"}},
		{name: "64 characters", input: "AIHUBMIX_API_KEY=sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYuQw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{"sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYuQw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "too short", input: "AIHUBMIX_API_KEY=sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tY", want: []string{}},
		{name: "too long", input: "AIHUBMIX_API_KEY=sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYuQw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYua", want: []string{}},
		{name: "no prefix", input: "AIHUBMIX_API_KEY=Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{}},
		{name: "prefix inside a word", input: "AIHUBMIX_API_KEY=task-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{}},
		{name: "keyword too far away", input: "aihubmix x x x x x x x x x x x x x x x x x x x x x x x x x x x x x x sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Errorf("test %q failed: expected keywords %v to be found in the input", test.name, d.Keywords())
				return
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			require.NoError(t, err)

			if len(results) != len(test.want) {
				t.Errorf("mismatch in result count: expected %d, got %d", len(test.want), len(results))
				return
			}

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				if len(r.RawV2) > 0 {
					actual[string(r.RawV2)] = struct{}{}
				} else {
					actual[string(r.Raw)] = struct{}{}
				}
			}

			expected := make(map[string]struct{}, len(test.want))
			for _, v := range test.want {
				expected[v] = struct{}{}
			}

			if diff := cmp.Diff(expected, actual); diff != "" {
				t.Errorf("%s diff: (-want +got)\n%s", test.name, diff)
			}
		})
	}
}

func TestAIHubMix_VerifyMatch(t *testing.T) {
	const token = "sk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"
	errTransport := errors.New("transport failure")

	tests := []struct {
		name         string
		responseCode int
		responseBody string
		transportErr error
		wantVerified bool
		wantErr      string
	}{
		{name: "200 - verified", responseCode: http.StatusOK, wantVerified: true},
		{name: "401 invalid key - unverified", responseCode: http.StatusUnauthorized, responseBody: `{"error": {"code": "authentication_failed", "message": "Authentication failed: invalid or missing API key.", "type": "invalid_request_error"}}`},
		{name: "401 usage limit reached - verified", responseCode: http.StatusUnauthorized, responseBody: `{"error": {"code": "key_quota_exhausted", "message": "Due to the usage limit set on your key, the current limit has been exhausted."}}`, wantVerified: true},
		{name: "401 without error code - unverified", responseCode: http.StatusUnauthorized, responseBody: "{}"},
		{name: "401 not JSON - verification error", responseCode: http.StatusUnauthorized, responseBody: "<html></html>", wantErr: "invalid character"},
		{name: "403 - unverified", responseCode: http.StatusForbidden},
		{name: "404 - verification error", responseCode: http.StatusNotFound, wantErr: "unexpected HTTP response status 404"},
		{name: "429 - verification error", responseCode: http.StatusTooManyRequests, wantErr: "unexpected HTTP response status 429"},
		{name: "500 - verification error", responseCode: http.StatusInternalServerError, wantErr: "unexpected HTTP response status 500"},
		{name: "transport failure - verification error", transportErr: errTransport, wantErr: errTransport.Error()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					require.Equal(t, http.MethodGet, req.Method)
					require.Equal(t, "https://aihubmix.com/ai/v1/tasks", req.URL.String())
					require.Equal(t, "Bearer "+token, req.Header.Get("Authorization"))
					if tt.transportErr != nil {
						return nil, tt.transportErr
					}
					return &http.Response{
						Request:    req,
						StatusCode: tt.responseCode,
						Body:       io.NopCloser(strings.NewReader(tt.responseBody)),
					}, nil
				},
			}}}

			results, err := s.FromData(context.Background(), true, []byte("AIHUBMIX_API_KEY="+token))
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.Equal(t, tt.wantVerified, results[0].Verified)
			require.Equal(t, token, results[0].SecretParts["key"])
			if tt.wantErr == "" {
				require.NoError(t, results[0].VerificationError())
			} else {
				require.ErrorContains(t, results[0].VerificationError(), tt.wantErr)
			}
		})
	}
}
