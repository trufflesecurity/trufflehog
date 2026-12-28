package opencode

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Synthetic keys in the exact shape OpenCode issues. Not real credentials.
var (
	validKey        = "oc_sk_1a2b3c4d5e6f_Ab3dEf6hIjKlMnOpQrStUvWxYz012345"
	leadingDashKey  = "oc_sk_0123456789ab_-b3dEf6hIjKlMnOpQrStUvWxYz012345"
	trailingDashKey = "oc_sk_0123456789ab_Ab3dEf6hIjKlMnOpQrStUvWxYz01234-"
	trailingUndKey  = "oc_sk_0123456789ab_Ab3dEf6hIjKlMnOpQrStUvWxYz01234_"
)

func TestOpenCode_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "env assignment",
			input: "OPENCODE_API_KEY=" + validKey,
			want:  []string{validKey},
		},
		{
			name:  "export with quotes",
			input: `export OPENCODE_API_KEY="` + validKey + `"`,
			want:  []string{validKey},
		},
		{
			name:  "json value, comma not swallowed",
			input: `{"apiKey": "` + validKey + `", "model": "x"}`,
			want:  []string{validKey},
		},
		{
			name:  "yaml value, semicolon not swallowed",
			input: "api_key: " + validKey + ";",
			want:  []string{validKey},
		},
		{
			name:  "secret starts with dash",
			input: "OPENCODE_API_KEY=" + leadingDashKey,
			want:  []string{leadingDashKey},
		},
		{
			name:  "secret ends with dash before quote",
			input: `"` + trailingDashKey + `"`,
			want:  []string{trailingDashKey},
		},
		{
			name:  "secret ends with underscore at end of input",
			input: "OPENCODE_API_KEY=" + trailingUndKey,
			want:  []string{trailingUndKey},
		},
		{
			name:  "two keys separated by a single character",
			input: validKey + "," + trailingDashKey,
			want:  []string{validKey, trailingDashKey},
		},
		{
			name:  "duplicate key reported once",
			input: validKey + " " + validKey,
			want:  []string{validKey},
		},
		{
			name:  "truncated prefix from dashboard",
			input: "oc_sk_1a2b3c4d5e6f_...",
		},
		{
			name:  "secret too short",
			input: "oc_sk_1a2b3c4d5e6f_Ab3dEf6hIjKlMnOpQrStUvWxYz01234",
		},
		{
			name:  "secret too long",
			input: validKey + "6",
		},
		{
			name:  "key followed by a dash and more text",
			input: validKey + "-extra",
		},
		{
			name:  "identifier too short",
			input: "oc_sk_1a2b3c4d5e6_Ab3dEf6hIjKlMnOpQrStUvWxYz012345",
		},
		{
			name:  "identifier not lowercase hex",
			input: "oc_sk_1A2B3C4D5E6F_Ab3dEf6hIjKlMnOpQrStUvWxYz012345",
		},
		{
			name:  "legacy sk- form is not matched",
			input: "OPENCODE_API_KEY=sk-" + strings.Repeat("a1", 32),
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

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData: %v", err)
			}

			var got []string
			for _, r := range results {
				if r.SecretParts["key"] != string(r.Raw) {
					t.Errorf("SecretParts[key] = %q, want %q", r.SecretParts["key"], r.Raw)
				}
				if len(r.Raw) != 51 {
					t.Errorf("key length = %d, want 51: %q", len(r.Raw), r.Raw)
				}
				got = append(got, string(r.Raw))
			}
			if diff := cmp.Diff(test.want, got); diff != "" {
				t.Errorf("(-want +got)\n%s", diff)
			}
		})
	}
}

func TestOpenCode_Verification(t *testing.T) {
	tests := []struct {
		name                string
		status              int
		body                string
		transportErr        error
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "valid key", status: http.StatusOK, body: `{"data":[]}`, wantVerified: true},
		{name: "invalid, expired or revoked key", status: http.StatusUnauthorized, body: `{"_tag":"Unauthorized"}`},
		{name: "valid key without models permission", status: http.StatusForbidden, wantVerificationErr: true},
		{name: "rate limited", status: http.StatusTooManyRequests, wantVerificationErr: true},
		{name: "unexpected response", status: http.StatusInternalServerError, wantVerificationErr: true},
		{name: "transport error", transportErr: errors.New("connection refused"), wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodGet || r.URL.String() != verifyURL {
						t.Errorf("request = %s %s, want GET %s", r.Method, r.URL, verifyURL)
					}
					if got, want := r.Header.Get("Authorization"), "Bearer "+validKey; got != want {
						t.Errorf("Authorization = %q, want %q", got, want)
					}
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
			results, err := s.FromData(context.Background(), true, []byte(validKey))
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

func TestOpenCode_IsFalsePositive(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "random key containing a word", token: "oc_sk_1a2b3c4d5e6f_q7Vh2HelloWz9Kp4Rm8Tn3Jx6Ld1Fy5Bc", want: false},
		{name: "placeholder key", token: "oc_sk_1a2b3c4d5e6f_exampleExampleExampleExample0000", want: true},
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
