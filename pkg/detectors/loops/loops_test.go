package loops

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Synthetic keys in the exact shape Loops issues. Not real credentials.
var (
	apiKey  = "loops_ak_0123456789ABCDEFGHIJKLMNabcdefghijklmnOPQRSTUVWX_16euND"
	apiKey2 = "loops_ak_9876543210ZYXWVUTSRQPONMzyxwvutsrqponmLKJIHGFEDC_0jXdSH"
)

func TestLoops_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  map[string]struct{}
	}{
		{
			name:  "API key",
			input: `LOOPS_API_KEY=` + apiKey,
			want:  map[string]struct{}{apiKey: {}},
		},
		{
			name:  "keys separated by a single character",
			input: apiKey + "," + apiKey2,
			want: map[string]struct{}{
				apiKey:  {},
				apiKey2: {},
			},
		},
		{
			name:  "API key too long",
			input: `LOOPS_API_KEY=` + apiKey + `X`,
		},
		{
			name:  "API key too short",
			input: `LOOPS_API_KEY=` + apiKey[:len(apiKey)-1],
		},
		{
			name:  "API key with an incorrect checksum",
			input: `LOOPS_API_KEY=` + apiKey[:len(apiKey)-6] + `a1B2c3`,
		},
		{
			name:  "API key without the suffix",
			input: `LOOPS_API_KEY=` + apiKey[:len(apiKey)-7],
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Fatalf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
			}

			results, err := detectors.DetectAndVerify(context.Background(), d, false, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData: %v", err)
			}

			got := make(map[string]struct{}, len(results))
			for _, r := range results {
				if r.SecretParts["key"] != string(r.Raw) {
					t.Errorf("SecretParts[key] = %q, want %q", r.SecretParts["key"], r.Raw)
				}
				got[string(r.Raw)] = struct{}{}
			}
			want := test.want
			if want == nil {
				want = map[string]struct{}{}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want +got)\n%s", diff)
			}
		})
	}
}

func TestLoops_Verification(t *testing.T) {
	tests := []struct {
		name                string
		status              int
		body                string
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "valid key", status: http.StatusOK, wantVerified: true},
		{name: "invalid key", status: http.StatusUnauthorized},
		{name: "API access disabled", status: http.StatusForbidden, body: `{"success":false,"message":"API access disabled"}`},
		{name: "forbidden by a different service", status: http.StatusForbidden, body: `<html>Forbidden</html>`, wantVerificationErr: true},
		{name: "forbidden with a different message", status: http.StatusForbidden, body: `{"message":"Forbidden"}`, wantVerificationErr: true},
		{name: "unexpected response", status: http.StatusInternalServerError, wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodGet || r.URL.String() != verifyURL {
						t.Errorf("request = %s %s, want GET %s", r.Method, r.URL, verifyURL)
					}
					if got, want := r.Header.Get("Authorization"), "Bearer "+apiKey; got != want {
						t.Errorf("Authorization = %q, want %q", got, want)
					}
					return &http.Response{
						Request:    r,
						StatusCode: test.status,
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				},
			}}}
			results, err := detectors.DetectAndVerify(context.Background(), s, true, []byte(apiKey))
			if err != nil {
				t.Fatalf("FromData: %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("got %d results, want 1", len(results))
			}
			if results[0].Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", results[0].Verified, test.wantVerified)
			}
			if gotErr := results[0].VerificationError() != nil; gotErr != test.wantVerificationErr {
				t.Errorf("verification error = %v, wantVerificationErr %v", results[0].VerificationError(), test.wantVerificationErr)
			}
		})
	}
}

func TestLoops_IsFalsePositive(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "random key containing a word", token: "loops_ak_q7Vh2HelloWz9Kp4Rm8Tn3Jx6Ld1Fy5Bc0Gs2Nq7Pv4Tk8Wm_36DcCe", want: false},
		{name: "placeholder key", token: "loops_ak_exampleExampleExampleExampleExampleExample000000_4Yq32c", want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _ := Scanner{}.IsFalsePositive(detectors.Result{Raw: []byte(test.token)})
			if got != test.want {
				t.Errorf("IsFalsePositive = %v, want %v", got, test.want)
			}
		})
	}
}
