package stackradar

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

// Synthetic tokens in the exact shape StackRadar issues. Not real credentials.
var (
	token  = "sr_api_L5b0WP1e4cjeXPwvgstraGHMwYVWChBdbgXGl1oCITt"
	token2 = "sr_api_CsYrQ7bpGxLSEX4TVSvwmEFyeyRBUI25omkp11gicTx"
)

func TestStackRadar_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  map[string]struct{}
	}{
		{
			name:  "token",
			input: `STACKRADAR_API_TOKEN=` + token,
			want:  map[string]struct{}{token: {}},
		},
		{
			name:  "authorization header",
			input: `curl -H "Authorization: Bearer ` + token + `" https://stackradar.com/api/v1/organizations`,
			want:  map[string]struct{}{token: {}},
		},
		{
			name:  "tokens separated by a single character",
			input: token + "," + token2,
			want: map[string]struct{}{
				token:  {},
				token2: {},
			},
		},
		{
			name:  "published test vector",
			input: `STACKRADAR_API_TOKEN=sr_api_0123456789abcdefghijklmnopqrstuvwxyzA4dthEH`,
			want:  map[string]struct{}{"sr_api_0123456789abcdefghijklmnopqrstuvwxyzA4dthEH": {}},
		},
		{
			name:  "published test vector with a zero-padded checksum",
			input: `STACKRADAR_API_TOKEN=sr_api_StackRadarChecksumPaddingVector00024200sep1`,
			want:  map[string]struct{}{"sr_api_StackRadarChecksumPaddingVector00024200sep1": {}},
		},
		{
			name:  "token too long",
			input: `STACKRADAR_API_TOKEN=` + token + `X`,
		},
		{
			name:  "token too short",
			input: `STACKRADAR_API_TOKEN=` + token[:len(token)-1],
		},
		{
			name:  "token with an incorrect checksum",
			input: `STACKRADAR_API_TOKEN=` + token[:len(token)-6] + `a1B2c3`,
		},
		{
			name:  "token with one random character changed",
			input: `STACKRADAR_API_TOKEN=` + strings.Replace(token, "L5b0", "L5b1", 1),
		},
		{
			name:  "token inside a longer identifier",
			input: `my_` + token,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Fatalf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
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

func TestStackRadar_Verification(t *testing.T) {
	tests := []struct {
		name                string
		status              int
		body                string
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "live token", status: http.StatusOK, body: `{"data":[],"links":{},"meta":{}}`, wantVerified: true},
		{name: "unknown, expired or revoked token", status: http.StatusUnauthorized, body: `{"message":"Unauthenticated."}`},
		{name: "owner without a verified email", status: http.StatusForbidden, body: `{"message":"A verified email address is required to use the StackRadar API."}`, wantVerificationErr: true},
		{name: "forbidden by a different service", status: http.StatusForbidden, body: `<html>Forbidden</html>`, wantVerificationErr: true},
		{name: "rate limited", status: http.StatusTooManyRequests, wantVerificationErr: true},
		{name: "unexpected response", status: http.StatusInternalServerError, wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requests := 0
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(r *http.Request) (*http.Response, error) {
					requests++
					if r.Method != http.MethodGet || r.URL.String() != verifyURL {
						t.Errorf("request = %s %s, want GET %s", r.Method, r.URL, verifyURL)
					}
					if got, want := r.Header.Get("Authorization"), "Bearer "+token; got != want {
						t.Errorf("Authorization = %q, want %q", got, want)
					}
					return &http.Response{
						Request:    r,
						StatusCode: test.status,
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				},
			}}}
			results, err := s.FromData(context.Background(), true, []byte(token))
			if err != nil {
				t.Fatalf("FromData: %v", err)
			}
			if requests != 1 {
				t.Errorf("sent %d requests, want 1", requests)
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

func TestStackRadar_IsFalsePositive(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "random token containing a word", token: "sr_api_q7Vh2HelloWz9Kp4Rm8Tn3Jx6Ld1Fy5Bc0Gs24fVvtu", want: false},
		{name: "placeholder token", token: "sr_api_exampleExampleExampleExampleExample004StFw1", want: true},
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
