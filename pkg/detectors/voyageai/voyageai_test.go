package voyageai

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

const validKey = "pa-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_aBcDeF"
const dashEndKey = "pa-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_aBcDe-"

func TestVoyageAI_Pattern(t *testing.T) {
	d := Scanner{}
	core := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name, input string
		want        []string
	}{
		{name: "env var", input: "VOYAGE_API_KEY=" + validKey, want: []string{validKey}},
		{name: "quoted, deduplicated", input: `key = "` + validKey + `" # ` + validKey, want: []string{validKey}},
		{name: "key ending in dash", input: "VOYAGE_API_KEY='" + dashEndKey + "'", want: []string{dashEndKey}},
		{name: "adjacent keys", input: validKey + "\n" + dashEndKey + "," + validKey[:45] + "X", want: []string{dashEndKey, validKey, validKey[:45] + "X"}},
		{name: "too short or too long", input: validKey[:45] + " " + validKey + "X", want: nil},
		{name: "inside a longer token", input: "spa-" + validKey[3:], want: nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if len(core.FindDetectorMatches([]byte(test.input))) == 0 {
				t.Fatalf("keywords %v not matched by: %s", d.Keywords(), test.input)
			}
			results, _ := d.FromData(context.Background(), false, []byte(test.input))
			var got []string
			for _, r := range results {
				got = append(got, string(r.Raw))
				if r.SecretParts["key"] != string(r.Raw) {
					t.Errorf("SecretParts[key] = %q, want %q", r.SecretParts["key"], r.Raw)
				}
			}
			if slices.Sort(got); !slices.Equal(got, test.want) {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVoyageAI_Verify(t *testing.T) {
	tests := []struct {
		name                  string
		status                int
		transportErr          error
		wantVerified, wantErr bool
	}{
		{name: "valid key", status: http.StatusOK, wantVerified: true},
		{name: "invalid key", status: http.StatusUnauthorized},
		{name: "ip forbidden", status: http.StatusForbidden, wantErr: true},
		{name: "rate limited", status: http.StatusTooManyRequests, wantErr: true},
		{name: "server error", status: http.StatusInternalServerError, wantErr: true},
		{name: "network error", transportErr: errors.New("connection reset"), wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if auth := r.Header.Get("Authorization"); r.Method != http.MethodGet || r.URL.String() != verifyURL || auth != "Bearer "+validKey {
					t.Errorf("request = %s %s, Authorization = %q", r.Method, r.URL, auth)
				}
				if test.transportErr != nil {
					return nil, test.transportErr
				}
				return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			})}
			results, err := Scanner{client: client}.FromData(context.Background(), true, []byte(validKey))
			if err != nil || len(results) != 1 {
				t.Fatalf("got %d results, err = %v", len(results), err)
			}
			if r := results[0]; r.Verified != test.wantVerified || (r.VerificationError() != nil) != test.wantErr {
				t.Errorf("Verified = %v, VerificationError = %v; want %v, wantErr %v", r.Verified, r.VerificationError(), test.wantVerified, test.wantErr)
			}
		})
	}
}
