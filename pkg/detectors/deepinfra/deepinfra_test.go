package deepinfra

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

func TestDeepInfra_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{name: "env variable", input: "DEEPINFRA_API_KEY=Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{"Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "token variable, exported and quoted", input: "export DEEPINFRA_TOKEN=\"Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu\"", want: []string{"Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "json", input: "{\"DEEPINFRA_API_KEY\": \"Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu\"}", want: []string{"Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "yaml", input: "deepinfra_api_key: 'Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu'", want: []string{"Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "camel case go assignment", input: "deepInfraApiKey := \"Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu\"", want: []string{"Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "bare keyword", input: "deepinfra Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{"Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "64 characters", input: "DEEPINFRA_API_KEY=Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYuQw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{"Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYuQw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"}},
		{name: "too short", input: "DEEPINFRA_API_KEY=Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tY", want: []string{}},
		{name: "too long", input: "DEEPINFRA_API_KEY=Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYuQw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYua", want: []string{}},
		{name: "not directly after keyword", input: "deepinfra config, checksum Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{}},
		{name: "value on the next line", input: "# deepinfra\nQw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{}},
		{name: "api host followed by a path", input: "https://api.deepinfra.com/v1/openai/Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu", want: []string{}},
		{name: "scoped JWT", input: "DEEPINFRA_API_KEY=jwt:eyJhbGciOiJIUzI1NiIsImtpZCI6IjEyMzQ1Njc4OTAifQ.eyJzdWIiOiJ4In0.c2ln", want: []string{}},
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

func TestDeepInfra_VerifyMatch(t *testing.T) {
	const token = "Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu"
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
		{name: "401 - unverified", responseCode: http.StatusUnauthorized},
		{
			name:         "403 missing account:read scope - verified",
			responseCode: http.StatusForbidden,
			responseBody: `{"detail": {"error": "this API key does not have the 'account:read' scope"}}`,
			wantVerified: true,
		},
		{name: "403 other - verification error", responseCode: http.StatusForbidden, wantErr: "unexpected HTTP response status 403"},
		{name: "429 - verification error", responseCode: http.StatusTooManyRequests, wantErr: "unexpected HTTP response status 429"},
		{name: "500 - verification error", responseCode: http.StatusInternalServerError, wantErr: "unexpected HTTP response status 500"},
		{name: "transport failure - verification error", transportErr: errTransport, wantErr: errTransport.Error()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					require.Equal(t, http.MethodGet, req.Method)
					require.Equal(t, "https://api.deepinfra.com/v1/me", req.URL.String())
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

			results, err := s.FromData(context.Background(), true, []byte("DEEPINFRA_API_KEY="+token))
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
