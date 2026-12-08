package e2b

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Synthetic keys in the exact shape E2B issues. Not real credentials.
var (
	apiKey  = "e2b_8c7eadea8ea7f925fa5ef72184ae6aedff4f170a"
	apiKey2 = "e2b_f2c05c6ca7f2d0fa75f62a091c054e6e330d2174"
)

func TestE2B_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  map[string]struct{}
	}{
		{
			name:  "env file",
			input: `E2B_API_KEY=` + apiKey,
			want:  map[string]struct{}{apiKey: {}},
		},
		{
			name:  "python sdk",
			input: `sandbox = Sandbox.create(api_key="` + apiKey + `")`,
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
			name:  "key too long",
			input: `E2B_API_KEY=` + apiKey + `0`,
		},
		{
			name:  "key too short",
			input: `E2B_API_KEY=` + apiKey[:len(apiKey)-1],
		},
		{
			name:  "uppercase hex is not issued",
			input: `E2B_API_KEY=e2b_` + strings.ToUpper(apiKey[4:]),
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

func TestE2B_Verify(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		wantVerified bool
		wantErr      bool
	}{
		{name: "valid key", status: http.StatusOK, wantVerified: true},
		{name: "invalid key", status: http.StatusUnauthorized},
		{name: "server error is indeterminate", status: http.StatusInternalServerError, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/sandboxes" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				if got := r.Header.Get("X-API-Key"); got != apiKey {
					t.Errorf("X-API-Key = %q, want %q", got, apiKey)
				}
				w.WriteHeader(test.status)
			}))
			defer srv.Close()

			s := Scanner{client: srv.Client(), endpoint: srv.URL}
			results, err := s.FromData(context.Background(), true, []byte(apiKey))
			if err != nil {
				t.Fatalf("FromData: %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("got %d results, want 1", len(results))
			}
			if results[0].Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", results[0].Verified, test.wantVerified)
			}
			if (results[0].VerificationError() != nil) != test.wantErr {
				t.Errorf("VerificationError = %v, wantErr %v", results[0].VerificationError(), test.wantErr)
			}
		})
	}
}

func TestE2B_IsFalsePositive(t *testing.T) {
	tests := []struct {
		name string
		key  string
		want bool
	}{
		{name: "random key containing a word", key: "e2b_3f1c9a7e2bfacade05d84c6b9e1a7f3d2c8b6e41", want: false},
		{name: "placeholder key", key: "e2b_0000000000000000000000000000000000000000", want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _ := Scanner{}.IsFalsePositive(detectors.Result{Raw: []byte(test.key)})
			if got != test.want {
				t.Errorf("IsFalsePositive = %v, want %v", got, test.want)
			}
		})
	}
}
