package upstashqstash

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Synthetic tokens in the exact shape QStash issues: base64 of
// {"UserID":"<uuid>","Password":"<32 hex>"}. Not real credentials.
var (
	token  = "eyJVc2VySUQiOiJiMTI1ZjY4My02N2UxLTQyNWQtYTVhNS0yZGU4OGNlNjE2MmEiLCJQYXNzd29yZCI6IjQwOTcxOGY1MGVlYmNkZTk4YWIxODljNjMzNjVhODlkIn0="
	token2 = "eyJVc2VySUQiOiIzMGQxOWE1ZC01MTExLTRlMjctOTU4Mi0xYmE0OTFhZWYwNzIiLCJQYXNzd29yZCI6ImRkODQzMWJmMWNjMWE0MWFhNWU2MjU1Y2M3MTVhNTM1In0="

	// The fixed token of the local QStash development server, published in
	// https://upstash.com/docs/qstash/howto/local-development.
	localDevToken = "eyJVc2VySUQiOiJkZWZhdWx0VXNlciIsIlBhc3N3b3JkIjoiZGVmYXVsdFBhc3N3b3JkIn0="
)

func TestUpstashQStash_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  map[string]struct{}
	}{
		{
			name:  "env file",
			input: `QSTASH_TOKEN="` + token + `"`,
			want:  map[string]struct{}{token: {}},
		},
		{
			name:  "typescript client",
			input: `const client = new Client({ token: '` + token + `' });`,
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
			name:  "local development server token",
			input: `QSTASH_TOKEN="` + localDevToken + `"`,
		},
		{
			name:  "truncated token",
			input: `QSTASH_TOKEN="` + token[:len(token)-8] + `"`,
		},
		{
			// base64 of {"UserID":"alice@example.com","Role":"admin"}, a JWT-like
			// payload from another product that starts with the same field.
			name:  "other base64 JSON with a UserID field",
			input: `payload=eyJVc2VySUQiOiJhbGljZUBleGFtcGxlLmNvbSIsIlJvbGUiOiJhZG1pbiJ9`,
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

func TestUpstashQStash_Verify(t *testing.T) {
	tests := []struct {
		name         string
		eu, us       int
		wantVerified bool
		wantErr      bool
		wantUSCalled bool
	}{
		{name: "valid in the EU region", eu: http.StatusOK, wantVerified: true},
		{name: "valid in the US region", eu: http.StatusNotFound, us: http.StatusOK, wantVerified: true, wantUSCalled: true},
		{name: "user unknown in every region", eu: http.StatusNotFound, us: http.StatusNotFound, wantUSCalled: true},
		{name: "rejected token", eu: http.StatusUnauthorized},
		{name: "server error is indeterminate", eu: http.StatusInternalServerError, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			usCalled := false
			region := func(status int, us bool) *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if us {
						usCalled = true
					}
					if r.Method != http.MethodGet || r.URL.Path != "/v2/schedules" {
						t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					}
					if got := r.Header.Get("Authorization"); got != "Bearer "+token {
						t.Errorf("Authorization = %q, want %q", got, "Bearer "+token)
					}
					w.WriteHeader(status)
				}))
			}
			eu := region(test.eu, false)
			defer eu.Close()
			us := region(test.us, true)
			defer us.Close()

			s := Scanner{client: eu.Client(), endpoints: []string{eu.URL, us.URL}}
			results, err := s.FromData(context.Background(), true, []byte(token))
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
			if usCalled != test.wantUSCalled {
				t.Errorf("US region called = %v, want %v", usCalled, test.wantUSCalled)
			}
		})
	}
}

func TestUpstashQStash_IsFalsePositive(t *testing.T) {
	got, _ := Scanner{}.IsFalsePositive(detectors.Result{Raw: []byte(token)})
	if got {
		t.Errorf("IsFalsePositive(%q) = true, want false", token)
	}
}
