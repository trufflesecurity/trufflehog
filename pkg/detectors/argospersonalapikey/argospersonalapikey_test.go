package argospersonalapikey

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Synthetic keys in the exact shape Argos issues. Not real credentials.
const (
	validKey  = "arp_m4k8q2wz7x1n5v9b3h6j2t8r4y7c1p5d9f3g"
	validKey2 = "arp_z2x7c4v9b1n6m3q8w5e2r7t4y9u1i6o3p8a5"
)

func TestArgosPersonalApiKey_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "valid pattern - env file",
			input: `ARGOS_API_KEY=` + validKey,
			want:  []string{validKey},
		},
		{
			name:  "valid pattern - MCP client config",
			input: `{"mcpServers":{"argos":{"url":"https://mcp.argos-ci.com","headers":{"Authorization":"Bearer ` + validKey + `"}}}}`,
			want:  []string{validKey},
		},
		{
			name:  "valid pattern - keys separated by a single character",
			input: validKey + "," + validKey2,
			want:  []string{validKey, validKey2},
		},
		{
			name:  "valid pattern - ignore duplicate",
			input: `key = "` + validKey + `" | "` + validKey + `"`,
			want:  []string{validKey},
		},
		{
			name:  "invalid pattern - uppercase",
			input: `ARGOS_API_KEY=arp_M4K8Q2WZ7X1N5V9B3H6J2T8R4Y7C1P5D9F3G`,
		},
		{
			name:  "invalid pattern - prefix inside a word",
			input: `sharp_` + validKey[len("arp_"):],
		},
		{
			name:  "invalid pattern - too short",
			input: `ARGOS_API_KEY=` + validKey[:len(validKey)-1],
		},
		{
			name:  "invalid pattern - too long",
			input: `ARGOS_API_KEY=` + validKey + `a`,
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

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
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
				t.Errorf("%s diff: (-want +got)\n%s", test.name, diff)
			}
		})
	}
}

// meServer replies with status and body to every request and counts them.
// It fails the test unless each request is GET /v2/me carrying validKey as
// a bearer token.
func meServer(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/v2/me" {
			t.Errorf("unexpected request %s %s, want GET /v2/me", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+validKey {
			t.Errorf("Authorization = %q, want the bearer key", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	return ts, &hits
}

func TestArgosPersonalApiKey_Verification(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantVerified bool
		wantErr      bool
	}{
		{
			name:         "200 verifies",
			status:       http.StatusOK,
			body:         `{"id":"1","slug":"jane-doe","name":"Jane Doe","accounts":[]}`,
			wantVerified: true,
		},
		{
			name:   "401 determinately invalid",
			status: http.StatusUnauthorized,
			body:   `{"error":"API key not found."}`,
		},
		{name: "400 indeterminate", status: http.StatusBadRequest, wantErr: true},
		{name: "403 indeterminate", status: http.StatusForbidden, wantErr: true},
		{name: "429 indeterminate", status: http.StatusTooManyRequests, wantErr: true},
		{name: "500 indeterminate", status: http.StatusInternalServerError, wantErr: true},
		{name: "503 indeterminate", status: http.StatusServiceUnavailable, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ts, hits := meServer(t, test.status, test.body)
			defer ts.Close()

			d := Scanner{client: ts.Client(), verifyURL: ts.URL + "/v2/me"}
			results, err := d.FromData(context.Background(), true, []byte("ARGOS_API_KEY="+validKey))
			if err != nil {
				t.Fatalf("FromData: %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("expected 1 result, got %d", len(results))
			}
			r := results[0]
			if r.Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", r.Verified, test.wantVerified)
			}
			if (r.VerificationError() != nil) != test.wantErr {
				t.Errorf("VerificationError = %v, wantErr = %v", r.VerificationError(), test.wantErr)
			}
			if got := hits.Load(); got != 1 {
				t.Errorf("requests = %d, want 1", got)
			}
		})
	}
}

func TestArgosPersonalApiKey_NetworkErrorIsIndeterminate(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	verifyURL := ts.URL + "/v2/me"
	ts.Close()

	d := Scanner{client: ts.Client(), verifyURL: verifyURL}
	results, err := d.FromData(context.Background(), true, []byte("ARGOS_API_KEY="+validKey))
	if err != nil {
		t.Fatalf("FromData: %v", err)
	}
	if len(results) != 1 || results[0].Verified || results[0].VerificationError() == nil {
		t.Fatalf("want one unverified result with a verification error, got %+v", results)
	}
}

// With --filter-unverified, CleanResults keeps one verified result per
// Redacted value: two live keys in a chunk must both survive it.
func TestArgosPersonalApiKey_CleanResultsKeepsEveryVerifiedKey(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","slug":"jane"}`))
	}))
	defer ts.Close()

	d := Scanner{client: ts.Client(), verifyURL: ts.URL + "/v2/me"}
	results, err := d.FromData(context.Background(), true, []byte(validKey+"\n"+validKey2))
	if err != nil {
		t.Fatalf("FromData: %v", err)
	}

	var got []string
	for _, r := range detectors.CleanResults(results, true) {
		if !r.Verified {
			t.Errorf("result %q is not verified", r.Redacted)
		}
		got = append(got, r.Redacted)
	}
	slices.Sort(got)
	if diff := cmp.Diff([]string{"arp_...9f3g", "arp_...p8a5"}, got); diff != "" {
		t.Errorf("CleanResults (-want +got):\n%s", diff)
	}
}

func TestArgosPersonalApiKey_IsFalsePositive(t *testing.T) {
	// The engine drops unverified results that the default check flags, and
	// the random part of a real key can contain a word from its wordlist.
	keyWithWord := "arp_q7vh2changez9kp4rm8tn3jx6ld1fy5bc2tk"
	if isFP, _ := detectors.IsKnownFalsePositive(keyWithWord, detectors.DefaultFalsePositives, true); !isFP {
		t.Fatalf("fixture %q should contain a wordlist word", keyWithWord)
	}

	tests := []struct {
		name string
		key  string
		want bool
	}{
		{name: "random key", key: validKey, want: false},
		{name: "random key containing a word", key: keyWithWord, want: false},
		{name: "placeholder key", key: "arp_exampleexampleexampleexample12345678", want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _ := detectors.GetFalsePositiveCheck(Scanner{})(detectors.Result{Raw: []byte(test.key)})
			if got != test.want {
				t.Errorf("IsFalsePositive = %v, want %v", got, test.want)
			}
		})
	}
}
