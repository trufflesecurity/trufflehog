package eusend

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

// Synthetic keys in the exact shape eusend issues. Not real credentials.
var (
	liveKey = "eu_live_AAgQGCAoMDhASFBYYGhweICIkJigqLC4wMjQ2ODo8Pg"
	testKey = "eu_test___fv59_Xz8e_t6-nn5ePh393b2dfV09HPzcvJx8XDwc"
)

func TestEUSend_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  map[string]string
	}{
		{
			name:  "live key",
			input: `EUSEND_API_KEY=` + liveKey,
			want:  map[string]string{liveKey: "live"},
		},
		{
			name:  "test key",
			input: `const eusend = new EUSend("` + testKey + `")`,
			want:  map[string]string{testKey: "test"},
		},
		{
			name:  "keys separated by a single character",
			input: liveKey + "," + testKey,
			want:  map[string]string{liveKey: "live", testKey: "test"},
		},
		{
			name:  "key too long",
			input: `EUSEND_API_KEY=` + liveKey + `x`,
		},
		{
			name:  "key followed by a hyphen",
			input: `EUSEND_API_KEY=` + liveKey + `-x`,
		},
		{
			name:  "key too short",
			input: `EUSEND_API_KEY=` + liveKey[:len(liveKey)-1],
		},
		{
			name:  "key with a final character base64url cannot end on",
			input: `EUSEND_API_KEY=` + liveKey[:len(liveKey)-1] + `h`,
		},
		{
			name:  "unknown mode",
			input: `EUSEND_API_KEY=eu_prod_` + liveKey[len("eu_live_"):],
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				if test.want == nil {
					return
				}
				t.Fatalf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
			}

			results, err := detectors.DetectAndVerify(context.Background(), d, false, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData: %v", err)
			}

			got := make(map[string]string, len(results))
			for _, r := range results {
				if r.SecretParts["key"] != string(r.Raw) {
					t.Errorf("SecretParts[key] = %q, want %q", r.SecretParts["key"], r.Raw)
				}
				got[string(r.Raw)] = r.ExtraData["mode"]
			}
			want := test.want
			if want == nil {
				want = map[string]string{}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want +got)\n%s", diff)
			}
		})
	}
}

func TestEUSend_Verification(t *testing.T) {
	tests := []struct {
		name                string
		status              int
		body                string
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "valid key", status: http.StatusOK, body: `{"data":[]}`, wantVerified: true},
		{name: "invalid or revoked key", status: http.StatusUnauthorized, body: `{"error":"Invalid API key","code":"UNAUTHORIZED"}`},
		{name: "valid key with sending access only", status: http.StatusForbidden, body: `{"error":"This API key has sending access only and cannot access this endpoint. Use a full-access key.","code":"FORBIDDEN"}`, wantVerified: true},
		{name: "forbidden by a different service", status: http.StatusForbidden, body: `<html>Forbidden</html>`, wantVerificationErr: true},
		{name: "forbidden with a different code", status: http.StatusForbidden, body: `{"code":"SOMETHING_ELSE"}`, wantVerificationErr: true},
		{name: "rate limited", status: http.StatusTooManyRequests, body: `{"code":"RATE_LIMIT_EXCEEDED"}`, wantVerificationErr: true},
		{name: "unexpected response", status: http.StatusInternalServerError, wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodGet || r.URL.String() != verifyURL {
						t.Errorf("request = %s %s, want GET %s", r.Method, r.URL, verifyURL)
					}
					if got, want := r.Header.Get("Authorization"), "Bearer "+liveKey; got != want {
						t.Errorf("Authorization = %q, want %q", got, want)
					}
					return &http.Response{
						Request:    r,
						StatusCode: test.status,
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				},
			}}}
			results, err := detectors.DetectAndVerify(context.Background(), s, true, []byte(liveKey))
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

func TestEUSend_IsFalsePositive(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "random key containing a word", token: "eu_live_q7Vh2HelloWz9Kp4Rm8Tn3Jx6Ld1Fy5Bc0Gs2Nq7Pv4", want: false},
		{name: "placeholder key", token: "eu_live_exampleExampleExampleExampleExample00000000", want: true},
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
