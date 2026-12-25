package chutes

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

// Synthetic sample keys in the documented cpk_ format. Not real credentials.
const (
	sampleKey    = "cpk_Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu1I"
	altSampleKey = "cpk_a1B2c3D4e5F6g7H8i9J0k1L2"
	maxSampleKey = "cpk_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4"
)

func TestChutes_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "env var assignment",
			input: `CHUTES_API_KEY=` + sampleKey,
			want:  []string{sampleKey},
		},
		{
			name:  "bearer header",
			input: `Authorization: Bearer ` + sampleKey,
			want:  []string{sampleKey},
		},
		{
			name:  "minimum body length (24 chars)",
			input: `chutes_key = "` + altSampleKey + `"`,
			want:  []string{altSampleKey},
		},
		{
			name:  "maximum body length (48 chars)",
			input: `key="` + maxSampleKey + `"`,
			want:  []string{maxSampleKey},
		},
		{
			name:  "duplicate key deduplicated",
			input: sampleKey + " " + sampleKey,
			want:  []string{sampleKey},
		},
		{
			name:  "too short (23 chars)",
			input: `CHUTES_API_KEY=` + altSampleKey[:len(altSampleKey)-1],
		},
		{
			name:  "too long (49 chars)",
			input: `CHUTES_API_KEY=` + maxSampleKey + `Z`,
		},
		{
			name:  "wrong prefix",
			input: `CHUTES_API_KEY=cpk-Qw7xNp2rTz9vKmL5eBc8dF3gJ4hR6tYu1I`,
		},
		{
			name:  "no match",
			input: `You cannot find a chutes secret here`,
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
			for _, v := range test.want {
				want[v] = struct{}{}
			}

			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want +got)\n%s", diff)
			}
		})
	}
}

func TestChutes_Verification(t *testing.T) {
	tests := []struct {
		name                string
		status              int
		body                string
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "valid key", status: http.StatusOK, body: `{"user_id":"test"}`, wantVerified: true},
		{name: "invalid or revoked key", status: http.StatusUnauthorized, body: `{"detail":"Invalid token"}`},
		{name: "rate limited", status: http.StatusTooManyRequests, body: `{"detail":"Rate limit exceeded"}`, wantVerificationErr: true},
		{name: "not found", status: http.StatusNotFound, wantVerificationErr: true},
		{name: "unexpected server error", status: http.StatusInternalServerError, wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodGet || r.URL.String() != verifyURL {
						t.Errorf("request = %s %s, want GET %s", r.Method, r.URL, verifyURL)
					}
					if got, want := r.Header.Get("Authorization"), "Bearer "+sampleKey; got != want {
						t.Errorf("Authorization = %q, want %q", got, want)
					}
					return &http.Response{
						Request:    r,
						StatusCode: test.status,
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				},
			}}}
			results, err := s.FromData(context.Background(), true, []byte(sampleKey))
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
