package rabbitsync

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Known vector from RabbitSync's key format. Not a live credential.
const fixtureKey = "rs_live_k7Hq2xY9pLmN_Xb3aaaaaaaaaaaaaaaaaaaaaaaaaaaaa3R7Rbw"

func TestRabbitSync_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	unsigned := "rs_live_AAAAAAAAAAAA_" + strings.Repeat("b", 32)
	second := unsigned + checksum(unsigned)

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"valid pattern - known vector", "RABBITSYNC_API_KEY=" + fixtureKey, []string{fixtureKey}},
		{"valid pattern - quoted", `token: "` + fixtureKey + `"`, []string{fixtureKey}},
		{"finds all matches", "first " + fixtureKey + " second " + second, []string{fixtureKey, second}},
		{"duplicate key is reported once", fixtureKey + "\n" + fixtureKey, []string{fixtureKey}},
		{"invalid pattern - checksum mismatch", fixtureKey[:len(fixtureKey)-1] + "x", nil},
		{"invalid pattern - too short", fixtureKey[:len(fixtureKey)-1], nil},
		{"invalid pattern - too long", fixtureKey + "a", nil},
		{"invalid pattern - another service's rs_live_ key", "rs_live_" + strings.Repeat("a", 32), nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if len(ahoCorasickCore.FindDetectorMatches([]byte(test.input))) == 0 {
				t.Fatalf("keywords %v not matched by: %s", d.Keywords(), test.input)
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData error = %v", err)
			}
			if len(results) != len(test.want) {
				t.Fatalf("expected %d results, received %d", len(test.want), len(results))
			}

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				if r.Verified {
					t.Error("result verified without verification")
				}
				if r.SecretParts["key"] != string(r.Raw) {
					t.Errorf("SecretParts[key] = %q, want %q", r.SecretParts["key"], r.Raw)
				}
				actual[string(r.Raw)] = struct{}{}
			}
			expected := make(map[string]struct{}, len(test.want))
			for _, v := range test.want {
				expected[v] = struct{}{}
			}
			if diff := cmp.Diff(expected, actual); diff != "" {
				t.Errorf("diff: (-want +got)\n%s", diff)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRabbitSync_Verify(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		transportErr error
		wantVerified bool
		wantErr      bool
	}{
		{name: "live key", status: http.StatusOK, wantVerified: true},
		{name: "unknown, revoked or expired key", status: http.StatusUnauthorized},
		{name: "rate limited", status: http.StatusTooManyRequests, wantErr: true},
		{name: "server error", status: http.StatusInternalServerError, wantErr: true},
		{name: "network error", transportErr: errors.New("connection reset"), wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.String() != verifyURL {
					t.Errorf("request = %s %s, want GET %s", r.Method, r.URL, verifyURL)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer "+fixtureKey {
					t.Errorf("Authorization = %q", got)
				}
				if test.transportErr != nil {
					return nil, test.transportErr
				}
				return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
			})}

			results, err := Scanner{client: client}.FromData(context.Background(), true, []byte(fixtureKey))
			if err != nil {
				t.Fatalf("FromData error = %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("expected 1 result, received %d", len(results))
			}
			if results[0].Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", results[0].Verified, test.wantVerified)
			}
			if got := results[0].VerificationError() != nil; got != test.wantErr {
				t.Errorf("verification error = %v, want error %v", results[0].VerificationError(), test.wantErr)
			}
		})
	}
}
