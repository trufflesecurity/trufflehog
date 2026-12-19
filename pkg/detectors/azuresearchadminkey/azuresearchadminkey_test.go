package azuresearchadminkey

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestAzureSearchAdminKey_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name: "valid pattern",
			input: `
				azure:
					azureKey: wRRPyhjv8m6JGRujUUrPKa8d3rJ0mrGAxhmqf3A68OgZmlWUJyma
					azureService: TestingService01
				`,
			want: []string{"wRRPyhjv8m6JGRujUUrPKa8d3rJ0mrGAxhmqf3A68OgZmlWUJymaTestingService01", "wRRPyhjv8m6JGRujUUrPKa8d3rJ0mrGAxhmqf3A68OgZmlWUJymaazureKey"},
		},
		{
			name: "valid pattern - xml",
			input: `
				<com.cloudbees.plugins.credentials.impl.StringCredentialsImpl>
  					<scope>GLOBAL</scope>
  					<id>{azure bhIIhGTLlW7gLxy4rM93gLPaPFwdRajJX}</id>
  					<secret>{azure AQAAABAAA Pntv3pDD31oczaYT99OanBBZyYlnKGUpQb4WEFnK6uUsKiR0Mc09}</secret>
  					<description>configuration for production</description>
					<creationDate>2023-05-18T14:32:10Z</creationDate>
  					<owner>jenkins-admin</owner>
				</com.cloudbees.plugins.credentials.impl.StringCredentialsImpl>
			`,
			want: []string{
				"Pntv3pDD31oczaYT99OanBBZyYlnKGUpQb4WEFnK6uUsKiR0Mc09bhIIhGTLlW7gLxy4rM93gLPaPFwdRajJX",
				"Pntv3pDD31oczaYT99OanBBZyYlnKGUpQb4WEFnK6uUsKiR0Mc09AQAAABAAA",
			},
		},
		{
			name: "invalid pattern",
			input: `
				azure:
					Key: wRRPyhjv8m6JGRujUUr-PK#a8d3rJ0mrGAxhmqf3A68OgZmlWUJyma
					Service: TS01
				`,
			want: nil,
		},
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAzureSearchAdminKey_Verification(t *testing.T) {
	const (
		testKey     = "wRRPyhjv8m6JGRujUUrPKa8d3rJ0mrGAxhmqf3A68OgZmlWUJyma"
		testService = "TestingService01"
	)
	input := "azure key: " + testKey + "\nazure srv: " + testService

	tests := []struct {
		name         string
		statusCode   int
		body         string
		wantVerified bool
		wantErrPart  string
	}{
		{
			name:         "verified on 200 OK",
			statusCode:   http.StatusOK,
			body:         `{}`,
			wantVerified: true,
		},
		{
			name:       "unverified on 401 Unauthorized",
			statusCode: http.StatusUnauthorized,
		},
		{
			name:       "unverified on 403 Forbidden",
			statusCode: http.StatusForbidden,
		},
		{
			name:       "unverified on 400 disabled search service",
			statusCode: http.StatusBadRequest,
			body:       `{"error":{"code":"","message":"The search service 'TestingService01' is disabled."}}`,
		},
		{
			name:        "indeterminate on 400 unrelated error",
			statusCode:  http.StatusBadRequest,
			body:        `{"error":{"code":"BadRequest","message":"Invalid API version."}}`,
			wantErrPart: "unexpected HTTP response status 400",
		},
		{
			name:        "indeterminate on 400 non-JSON error",
			statusCode:  http.StatusBadRequest,
			body:        `<html><body>400 Bad Request</body></html>`,
			wantErrPart: "unexpected HTTP response status 400",
		},
		{
			name:        "indeterminate on 500 server error",
			statusCode:  http.StatusInternalServerError,
			wantErrPart: "unexpected HTTP response status 500",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, http.MethodGet, r.Method)
				require.Equal(t, "/servicestats", r.URL.Path)
				require.Equal(t, "2023-10-01-Preview", r.URL.Query().Get("api-version"))
				require.Equal(t, testKey, r.Header.Get("api-key"))

				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()

			srvURL, err := url.Parse(srv.URL)
			require.NoError(t, err)

			client := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					require.Equal(t, testService+".search.windows.net", req.URL.Host)
					cloned := req.Clone(req.Context())
					cloned.URL.Scheme = srvURL.Scheme
					cloned.URL.Host = srvURL.Host
					return srv.Client().Transport.RoundTrip(cloned)
				}),
			}

			s := Scanner{client: client}
			results, err := s.FromData(context.Background(), true, []byte(input))
			require.NoError(t, err)
			require.Len(t, results, 1)

			r := results[0]
			require.Equal(t, tt.wantVerified, r.Verified)
			if tt.wantErrPart == "" {
				require.NoError(t, r.VerificationError())
			} else {
				require.Error(t, r.VerificationError())
				require.True(t, strings.Contains(r.VerificationError().Error(), tt.wantErrPart), "got %q, want substring %q", r.VerificationError().Error(), tt.wantErrPart)
			}
		})
	}
}
