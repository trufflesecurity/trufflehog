package minimax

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
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

// Synthetic keys in the shape MiniMax issues. Not real credentials.
var (
	key   = "sk-api-0123456789abcdefABCDEF0123456789abcdef0123456789"
	cpKey = "sk-cp-0123456789abcdefABCDEF0123456789abcdef0123456789"
)

func TestMinimax_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "pay-as-you-go key in an environment file",
			input: `MINIMAX_API_KEY=` + key,
			want:  []string{key},
		},
		{
			name:  "token plan key in a provider config",
			input: `{"provider":"minimax","apiKey":"` + cpKey + `"}`,
			want:  []string{cpKey},
		},
		{
			name:  "key without provider keyword",
			input: `api_key="` + key + `"`,
			want:  []string{key},
		},
		{
			name:  "two keys",
			input: `MINIMAX_API_KEY=` + key + "\n" + `token=` + cpKey,
			want:  []string{key, cpKey},
		},
		{
			name:  "short placeholder is ignored",
			input: `MINIMAX_API_KEY=sk-api-your-key-here`,
		},
		{
			name:  "generic JWT near minimax is not a MiniMax API key",
			input: `MINIMAX_API_KEY=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJtaW5pbWF4LXRlc3QiLCJpc3MiOiJtaW5pbWF4In0.c2lnbmF0dXJlLWZvci10ZXN0aW5n`,
		},
		{
			name:  "unknown prefix is ignored",
			input: `MINIMAX_API_KEY=sk-other-0123456789abcdefABCDEF0123456789abcdef0123456789`,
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

			got := make(map[string]struct{}, len(results))
			for _, r := range results {
				if r.DetectorType != detector_typepb.DetectorType_MiniMax {
					t.Errorf("DetectorType = %v, want MiniMax", r.DetectorType)
				}
				if r.SecretParts["key"] != string(r.Raw) {
					t.Errorf("SecretParts[key] = %q, want %q", r.SecretParts["key"], r.Raw)
				}
				got[string(r.Raw)] = struct{}{}
			}
			want := make(map[string]struct{}, len(test.want))
			for _, v := range test.want {
				want[v] = struct{}{}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want +got)\n%s", diff)
			}
		})
	}
}

func TestMinimax_Verification(t *testing.T) {
	tests := []struct {
		name                string
		status              int
		body                string
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "valid key", status: http.StatusOK, body: `{"data":[]}`, wantVerified: true},
		{name: "invalid or revoked key", status: http.StatusUnauthorized, body: `{"error":{"message":"invalid api key"}}`},
		{name: "insufficient balance is ambiguous", status: http.StatusPaymentRequired, body: `{"error":{"message":"insufficient balance"}}`, wantVerificationErr: true},
		{name: "rate limited", status: http.StatusTooManyRequests, body: `{"error":{"message":"rate limit"}}`, wantVerificationErr: true},
		{name: "server error", status: http.StatusInternalServerError, wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodGet || r.URL.String() != verifyURL {
						t.Errorf("request = %s %s, want GET %s", r.Method, r.URL, verifyURL)
					}
					if got, want := r.Header.Get("Authorization"), "Bearer "+key; got != want {
						t.Errorf("Authorization = %q, want %q", got, want)
					}
					return &http.Response{
						Request:    r,
						StatusCode: test.status,
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				},
			}}}
			results, err := s.FromData(context.Background(), true, []byte("MINIMAX_API_KEY="+key))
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

func TestMinimax_NetworkErrorIsIndeterminate(t *testing.T) {
	s := Scanner{client: &http.Client{Transport: common.FakeTransport{
		CreateResponse: func(*http.Request) (*http.Response, error) {
			return nil, errors.New("connection refused")
		},
	}}}
	results, err := s.FromData(context.Background(), true, []byte("MINIMAX_API_KEY="+key))
	if err != nil {
		t.Fatalf("FromData: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if results[0].Verified {
		t.Error("Verified = true, want false")
	}
	if results[0].VerificationError() == nil {
		t.Error("VerificationError() = nil, want the transport error")
	}
}
