package modal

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

// Synthetic tokens in the shape Modal issues. Not real credentials.
var (
	proxyToken = "wk-AbCdEfGhIjKlMnOpQr.ws-ZyXwVuTsRqPoNmLkJi"
	otherToken = "wk-0123456789abcdefgh.ws-fedcba9876543210zy"
)

func TestModal_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "environment variable",
			input: `MODAL_PROXY_TOKEN=` + proxyToken,
			want:  []string{proxyToken},
		},
		{
			name:  "issue example token",
			input: `MODAL_PROXY_TOKEN=wk-Qw7xNp2rTz9vKmL5eBc8d.ws-F3gJ4hR6tYu1Io5PaS2DfGh5jKlMn0`,
			want:  []string{"wk-Qw7xNp2rTz9vKmL5eBc8d.ws-F3gJ4hR6tYu1Io5PaS2DfGh5jKlMn0"},
		},
		{
			name:  "bearer header",
			input: `curl -H "Authorization: Bearer ` + proxyToken + `" https://inference.us-west.modal.direct/v1/models`,
			want:  []string{proxyToken},
		},
		{
			name:  "tokens separated by a comma",
			input: proxyToken + "," + otherToken,
			want:  []string{proxyToken, otherToken},
		},
		{
			name:  "short token id",
			input: `MODAL_PROXY_TOKEN=wk-AbCdEfGh.ws-ZyXwVuTsRqPoNmLkJi`,
		},
		{
			name:  "short token secret",
			input: `MODAL_PROXY_TOKEN=wk-AbCdEfGhIjKlMnOpQr.ws-ZyXwVuTs`,
		},
		{
			name:  "missing period",
			input: `MODAL_PROXY_TOKEN=wk-AbCdEfGhIjKlMnOpQrws-ZyXwVuTsRqPoNmLkJi`,
		},
		{
			name:  "api tokens out of scope",
			input: `MODAL_TOKEN_ID=ak-AbCdEfGhIjKlMnOpQr MODAL_TOKEN_SECRET=as-ZyXwVuTsRqPoNmLkJi`,
		},
		{
			name:  "separate key and secret headers",
			input: `Modal-Key: wk-AbCdEfGhIjKlMnOpQr` + "\n" + `Modal-Secret: ws-ZyXwVuTsRqPoNmLkJi`,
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

func TestModal_Verification(t *testing.T) {
	tests := []struct {
		name                string
		status              int
		body                string
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "valid token", status: http.StatusOK, body: `{"object":"list","data":[]}`, wantVerified: true},
		{name: "invalid or revoked token", status: http.StatusUnauthorized, body: `{"detail":"Invalid proxy token"}`},
		{name: "forbidden", status: http.StatusForbidden, body: `{"detail":"Forbidden"}`, wantVerificationErr: true},
		{name: "rate limited", status: http.StatusTooManyRequests, body: `{"detail":"Rate limited"}`, wantVerificationErr: true},
		{name: "unexpected response", status: http.StatusInternalServerError, wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodGet || r.URL.String() != verifyURL {
						t.Errorf("request = %s %s, want GET %s", r.Method, r.URL, verifyURL)
					}
					if got, want := r.Header.Get("Authorization"), "Bearer "+proxyToken; got != want {
						t.Errorf("Authorization = %q, want %q", got, want)
					}
					return &http.Response{
						Request:    r,
						StatusCode: test.status,
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				},
			}}}
			results, err := s.FromData(context.Background(), true, []byte(proxyToken))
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
