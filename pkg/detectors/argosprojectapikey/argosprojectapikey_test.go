package argosprojectapikey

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

// Synthetic keys in the exact shapes Argos issues. Not real credentials.
const (
	validKey  = "argos_k7m2xq9fh4nb8wz3rt6yc1vp5dj8sg2lua"
	validKey2 = "argos_p3r8tz1kq6wx2nm9vb4hj7fy5gc2ds8eua"
	// Keys created between December 2024 and April 2026 are lowercase hex.
	hexKey = "argos_3f9a1c2e7b5d4f6a8c9e2b4d6f8a1c3e5b"

	// Other Argos secrets share the argos_ prefix but are not project API keys.
	oauthAccessToken  = "argos_oat_q7v2h5lw9k3n8x1z4r6t2y8c5m1p7d3f9b6g4j2s"
	oauthRefreshToken = "argos_ort_q7v2h5lw9k3n8x1z4r6t2y8c5m1p7d3f9b6g4j2s"
	scimToken         = "argos_scim_q7v2h5lw9k3n8x1z4r6t2y8c5m1p7d3f9b6g4j2s"
)

// multiProjectBody is the exact body Argos answers with, status 400, to a live
// key linked to several projects. The message comes from resolveAuthProject in
// https://github.com/argos-ci/argos/blob/main/apps/backend/src/api/auth/project.ts
const multiProjectBody = "{\"error\":\"This project API key is linked to several projects. Pass `project` as `owner/project` (`ARGOS_PROJECT` in the SDK) to choose one.\"}"

func TestArgosProjectApiKey_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "valid pattern - env file",
			input: `ARGOS_TOKEN=` + validKey,
			want:  []string{validKey},
		},
		{
			name:  "valid pattern - hex key",
			input: `ARGOS_TOKEN=` + hexKey,
			want:  []string{hexKey},
		},
		{
			name:  "valid pattern - GitHub Actions workflow",
			input: "      - run: npm exec -- argos upload ./screenshots\n        env:\n          ARGOS_TOKEN: \"" + validKey + "\"",
			want:  []string{validKey},
		},
		{
			name:  "valid pattern - authorization header",
			input: `curl https://api.argos-ci.com/v2/project -H "Authorization: Bearer ` + validKey + `"`,
			want:  []string{validKey},
		},
		{
			name:  "valid pattern - keys separated by a single character",
			input: validKey + "," + validKey2,
			want:  []string{validKey, validKey2},
		},
		{
			name:  "valid pattern - ignore duplicate",
			input: `token = "` + validKey + `" | "` + validKey + `"`,
			want:  []string{validKey},
		},
		{
			name:  "invalid pattern - OAuth access token",
			input: `ARGOS_ACCESS_TOKEN=` + oauthAccessToken,
		},
		{
			name:  "invalid pattern - OAuth refresh token",
			input: `ARGOS_REFRESH_TOKEN=` + oauthRefreshToken,
		},
		{
			name:  "invalid pattern - SCIM token",
			input: `ARGOS_SCIM_TOKEN=` + scimToken,
		},
		{
			name:  "invalid pattern - uppercase",
			input: `ARGOS_TOKEN=argos_K7M2XQ9FH4NB8WZ3RT6YC1VP5DJ8SG2LUA`,
		},
		{
			name:  "invalid pattern - prefix inside a word",
			input: `ARGOS_TOKEN=my` + validKey,
		},
		{
			name:  "invalid pattern - too short",
			input: `ARGOS_TOKEN=` + validKey[:len(validKey)-1],
		},
		{
			name:  "invalid pattern - too long",
			input: `ARGOS_TOKEN=` + validKey + `a`,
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

// projectServer replies with status and body to every request and counts
// them. It fails the test unless each request is GET /v2/project carrying
// validKey as a bearer token.
func projectServer(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/v2/project" {
			t.Errorf("unexpected request %s %s, want GET /v2/project", r.Method, r.URL.Path)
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

func TestArgosProjectApiKey_Verification(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantVerified bool
		wantErr      bool
	}{
		{
			name:         "200 verifies a key linked to one project",
			status:       http.StatusOK,
			body:         `{"id":"1","name":"web","account":{"slug":"acme"}}`,
			wantVerified: true,
		},
		{
			name:         "400 naming ARGOS_PROJECT verifies a key linked to several projects",
			status:       http.StatusBadRequest,
			body:         multiProjectBody,
			wantVerified: true,
		},
		{
			name:   "401 determinately invalid",
			status: http.StatusUnauthorized,
			body:   `{"error":"Project not found in Argos. If the issue persists, verify your API key."}`,
		},
		{
			name:    "400 with another error is indeterminate",
			status:  http.StatusBadRequest,
			body:    `{"error":"Invalid parameters"}`,
			wantErr: true,
		},
		{
			name:    "400 without a JSON body is indeterminate",
			status:  http.StatusBadRequest,
			body:    `<html>Bad Request</html>`,
			wantErr: true,
		},
		{name: "403 indeterminate", status: http.StatusForbidden, wantErr: true},
		{name: "429 indeterminate", status: http.StatusTooManyRequests, wantErr: true},
		{name: "500 indeterminate", status: http.StatusInternalServerError, wantErr: true},
		{name: "503 indeterminate", status: http.StatusServiceUnavailable, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ts, hits := projectServer(t, test.status, test.body)
			defer ts.Close()

			d := Scanner{client: ts.Client(), verifyURL: ts.URL + "/v2/project"}
			results, err := d.FromData(context.Background(), true, []byte("ARGOS_TOKEN="+validKey))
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

func TestArgosProjectApiKey_NetworkErrorIsIndeterminate(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	verifyURL := ts.URL + "/v2/project"
	ts.Close()

	d := Scanner{client: ts.Client(), verifyURL: verifyURL}
	results, err := d.FromData(context.Background(), true, []byte("ARGOS_TOKEN="+validKey))
	if err != nil {
		t.Fatalf("FromData: %v", err)
	}
	if len(results) != 1 || results[0].Verified || results[0].VerificationError() == nil {
		t.Fatalf("want one unverified result with a verification error, got %+v", results)
	}
}

// With --filter-unverified, CleanResults keeps one verified result per
// Redacted value: two live keys in a chunk must both survive it.
func TestArgosProjectApiKey_CleanResultsKeepsEveryVerifiedKey(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","name":"web","account":{"slug":"acme"}}`))
	}))
	defer ts.Close()

	d := Scanner{client: ts.Client(), verifyURL: ts.URL + "/v2/project"}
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
	if diff := cmp.Diff([]string{"argos_...2lua", "argos_...8eua"}, got); diff != "" {
		t.Errorf("CleanResults (-want +got):\n%s", diff)
	}
}

func TestArgosProjectApiKey_IsFalsePositive(t *testing.T) {
	// The engine drops unverified results that the default check flags, and
	// the random part of a real key can contain a word from its wordlist.
	keyWithWord := "argos_q7vh2changez9kp4rm8tn3jx6ld1fy5bc2"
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
		{name: "placeholder key", key: "argos_exampleexampleexampleexample123456", want: true},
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
