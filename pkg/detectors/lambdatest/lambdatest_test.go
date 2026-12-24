package lambdatest

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// fakeKey is a syntactically valid but invented access key (LT_ + 47 chars).
var fakeKey = "LT_" + strings.Repeat("a1B2", 11) + "c3D"

func TestLambdaTest_Pattern(t *testing.T) {
	require.Len(t, fakeKey, 50)

	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name: "valid pattern",
			input: fmt.Sprintf(`
				LT_USERNAME = "truffle-tester91"
				LT_ACCESS_KEY = "%s"
				hub := "https://hub.lambdatest.com/wd/hub"
			`, fakeKey),
			want: []string{fakeKey + "truffle-tester91"},
		},
		{
			name: "valid pattern - env style without product name",
			input: fmt.Sprintf(`
				LT_USERNAME=truffle-tester91
				LT_ACCESS_KEY=%s
			`, fakeKey),
			want: []string{fakeKey + "truffle-tester91"},
		},
		{
			name: "valid pattern - product name before LT_USERNAME",
			input: fmt.Sprintf(`
				// lambdatest credentials for the staging account
				LT_USERNAME = "truffle-tester91"
				LT_ACCESS_KEY = "%s"
			`, fakeKey),
			want: []string{fakeKey + "truffle-tester91"},
		},
		{
			name:  "valid pattern - hub URL credentials",
			input: fmt.Sprintf(`hub := "https://truffle-tester91:%s@hub.lambdatest.com/wd/hub"`, fakeKey),
			want:  []string{fakeKey + "truffle-tester91"},
		},
		{
			name:  "valid pattern - mobile hub URL credentials",
			input: fmt.Sprintf(`hub := "https://truffle-tester91:%s@mobile-hub.lambdatest.com/wd/hub"`, fakeKey),
			want:  []string{fakeKey + "truffle-tester91"},
		},
		{
			name:  "valid pattern - EU hub URL credentials",
			input: fmt.Sprintf(`hub := "https://truffle-tester91:%s@hub.eu.lambdatest.com/wd/hub"`, fakeKey),
			want:  []string{fakeKey + "truffle-tester91"},
		},
		{
			name:  "valid pattern - AP hub URL credentials",
			input: fmt.Sprintf(`hub := "https://truffle-tester91:%s@hub.ap.lambdatest.com/wd/hub"`, fakeKey),
			want:  []string{fakeKey + "truffle-tester91"},
		},
		{
			name:  "invalid pattern - lookalike hub host suffix",
			input: fmt.Sprintf(`hub := "https://truffle-tester91:%s@hub.lambdatest.com.evil.com/wd/hub"`, fakeKey),
			want:  nil,
		},
		{
			name: "invalid pattern - key too short",
			input: `
				LT_USERNAME = "truffle-tester91"
				LT_ACCESS_KEY = "LT_tooshort"
				hub := "https://hub.lambdatest.com/wd/hub"
			`,
			want: nil,
		},
		{
			name: "invalid pattern - no lambdatest context",
			input: fmt.Sprintf(`
				username = "someone"
				accessKey = "%s"
			`, fakeKey),
			want: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if len(test.want) > 0 {
				matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
				require.NotEmpty(t, matchedDetectors,
					"expected keywords %v to be found in the input", d.Keywords())
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			require.NoError(t, err)
			require.Len(t, results, len(test.want))

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				actual[string(r.RawV2)] = struct{}{}
				require.Equal(t, fakeKey, r.SecretParts["key"])
				require.NotEmpty(t, r.SecretParts["username"])
				require.False(t, r.Verified)
			}
			for _, want := range test.want {
				_, ok := actual[want]
				require.True(t, ok, "expected result %q not found in %v", want, actual)
			}
		})
	}
}

func TestLambdaTest_Verification(t *testing.T) {
	input := fmt.Sprintf(`
		LT_USERNAME = "truffle-tester91"
		LT_ACCESS_KEY = "%s"
		hub := "https://hub.lambdatest.com/wd/hub"
	`, fakeKey)

	tests := []struct {
		name         string
		statusCode   int
		wantVerified bool
		wantErr      bool
	}{
		{name: "verified", statusCode: http.StatusOK, wantVerified: true},
		{name: "unverified determinate 401", statusCode: http.StatusUnauthorized},
		{name: "unverified determinate 403", statusCode: http.StatusForbidden},
		{name: "unverified indeterminate 500", statusCode: http.StatusInternalServerError, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				user, pass, ok := r.BasicAuth()
				require.True(t, ok)
				require.Equal(t, "truffle-tester91", user)
				require.Equal(t, fakeKey, pass)
				w.WriteHeader(test.statusCode)
			}))
			defer server.Close()

			d := Scanner{client: server.Client(), apiURL: server.URL}
			results, err := d.FromData(context.Background(), true, []byte(input))
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.Equal(t, test.wantVerified, results[0].Verified)
			if test.wantErr {
				require.Error(t, results[0].VerificationError())
			} else {
				require.NoError(t, results[0].VerificationError())
			}
		})
	}
}
