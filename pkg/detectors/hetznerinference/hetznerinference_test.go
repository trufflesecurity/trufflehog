package hetznerinference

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

// Synthetic tokens in the shape Hetzner issues. Not real credentials.
var (
	inferenceToken = "hit_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKl"
	otherToken     = "hit_ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210ZyXwVuTsRqPo"
)

func TestHetznerInference_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "environment variable",
			input: `HETZNER_INFERENCE_TOKEN=` + inferenceToken,
			want:  []string{inferenceToken},
		},
		{
			name:  "issue example token",
			input: `HETZNER_INFERENCE_TOKEN=hit_Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu1Io5PaS2DfGh5jKl`,
			want:  []string{"hit_Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu1Io5PaS2DfGh5jKl"},
		},
		{
			name:  "bearer header",
			input: `curl -H "Authorization: Bearer ` + inferenceToken + `" https://inference.hetzner.com/v1/models`,
			want:  []string{inferenceToken},
		},
		{
			name:  "tokens separated by a comma",
			input: inferenceToken + "," + otherToken,
			want:  []string{inferenceToken, otherToken},
		},
		{
			name:  "body too short",
			input: `HETZNER_INFERENCE_TOKEN=` + inferenceToken[:len(inferenceToken)-1],
		},
		{
			name:  "body too long",
			input: `HETZNER_INFERENCE_TOKEN=` + inferenceToken + "A",
		},
		{
			name:  "missing prefix",
			input: `HETZNER_INFERENCE_TOKEN=` + strings.TrimPrefix(inferenceToken, "hit_"),
		},
		{
			name:  "wrong prefix",
			input: `HETZNER_INFERENCE_TOKEN=hat_` + strings.TrimPrefix(inferenceToken, "hit_"),
		},
		{
			name:  "underscore in body",
			input: `HETZNER_INFERENCE_TOKEN=hit_` + strings.TrimPrefix(inferenceToken, "hit_")[:47] + `_`,
		},
		{
			name:  "adjacent alphanumeric text",
			input: `HETZNER_INFERENCE_TOKEN=x` + inferenceToken,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				if len(test.want) == 0 {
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
				if r.SecretParts["key"] != string(r.Raw) {
					t.Errorf("SecretParts[key] = %q, want %q", r.SecretParts["key"], r.Raw)
				}
				got[string(r.Raw)] = struct{}{}
			}
			want := make(map[string]struct{}, len(test.want))
			for _, w := range test.want {
				want[w] = struct{}{}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want +got)\n%s", diff)
			}
		})
	}
}

func TestHetznerInference_Verification(t *testing.T) {
	tests := []struct {
		name                string
		status              int
		body                string
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "valid token", status: http.StatusOK, body: `{"object":"list","data":[]}`, wantVerified: true},
		{name: "invalid or revoked token", status: http.StatusUnauthorized, body: `unauthorized`},
		{name: "forbidden", status: http.StatusForbidden, wantVerificationErr: true},
		{name: "rate limited or consumption cap", status: http.StatusTooManyRequests, body: `ResourceExhausted - rate limit exceeded`, wantVerificationErr: true},
		{name: "unexpected response", status: http.StatusInternalServerError, wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodGet || r.URL.String() != verifyURL {
						t.Errorf("request = %s %s, want GET %s", r.Method, r.URL, verifyURL)
					}
					if got, want := r.Header.Get("Authorization"), "Bearer "+inferenceToken; got != want {
						t.Errorf("Authorization = %q, want %q", got, want)
					}
					if got := r.Header.Get("Accept"); got != "application/json" {
						t.Errorf("Accept = %q, want application/json", got)
					}
					return &http.Response{
						Request:    r,
						StatusCode: test.status,
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				},
			}}}
			results, err := s.FromData(context.Background(), true, []byte(inferenceToken))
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
