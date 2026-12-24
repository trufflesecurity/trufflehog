package runcomputer

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// testKey is a synthetic key with the documented shape: the "rc_live_"
// prefix followed by 40 lowercase hexadecimal characters. It is not a
// real credential.
const testKey = "rc_live_9f2c7a1e4b8d3056f1a9c2e7b4d6083f5a1c9e2b"

func TestRunComputer_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "valid pattern",
			input: "RUNCOMPUTER_API_KEY=" + testKey,
			want:  []string{testKey},
		},
		{
			name:  "valid pattern in quoted config",
			input: `{"api_key": "` + testKey + `"}`,
			want:  []string{testKey},
		},
		{
			name:  "duplicate key is reported once",
			input: testKey + "\n" + testKey,
			want:  []string{testKey},
		},
		{
			name:  "body one character too short",
			input: "RUNCOMPUTER_API_KEY=" + testKey[:len(testKey)-1],
			want:  nil,
		},
		{
			name:  "body one character too long",
			input: "RUNCOMPUTER_API_KEY=" + testKey + "a",
			want:  nil,
		},
		{
			name:  "uppercase hex body is not a key",
			input: "RUNCOMPUTER_API_KEY=rc_live_9F2C7A1E4B8D3056F1A9C2E7B4D6083F5A1C9E2B",
			want:  nil,
		},
		{
			name:  "non-hexadecimal body is not a key",
			input: "RUNCOMPUTER_API_KEY=rc_live_9f2c7a1e4b8d3056f1a9c2e7b4d6083f5a1c9e2g",
			want:  nil,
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
			require.Len(t, results, len(test.want))

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				actual[string(r.Raw)] = struct{}{}
				assert.Equal(t, testKey, r.SecretParts["key"])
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

func TestRunComputer_Verify(t *testing.T) {
	tests := []struct {
		name         string
		statusCode   int
		body         string
		wantVerified bool
		wantErr      bool
	}{
		{
			name:         "200 is verified",
			statusCode:   http.StatusOK,
			body:         `{"object":"list","data":[]}`,
			wantVerified: true,
		},
		{
			name:       "401 is determinate not-live",
			statusCode: http.StatusUnauthorized,
			body:       `{"error":{"message":"Invalid API key.","code":401}}`,
		},
		{
			// An exhausted prepaid balance does not prove the key itself is dead.
			name:       "402 stays indeterminate",
			statusCode: http.StatusPaymentRequired,
			body:       `{"error":{"message":"Insufficient balance.","code":402}}`,
			wantErr:    true,
		},
		{
			name:       "429 stays indeterminate",
			statusCode: http.StatusTooManyRequests,
			body:       `{"error":{"message":"Rate limit exceeded.","type":"rate_limit_error","code":429}}`,
			wantErr:    true,
		},
		{
			name:       "500 stays indeterminate",
			statusCode: http.StatusInternalServerError,
			body:       `Internal server error`,
			wantErr:    true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := Scanner{client: common.ConstantResponseHttpClient(test.statusCode, test.body)}

			results, err := s.FromData(context.Background(), true, []byte("key: "+testKey))
			require.NoError(t, err)
			require.Len(t, results, 1)

			assert.Equal(t, test.wantVerified, results[0].Verified)
			if test.wantErr {
				assert.Error(t, results[0].VerificationError())
			} else {
				assert.NoError(t, results[0].VerificationError())
			}
		})
	}
}
