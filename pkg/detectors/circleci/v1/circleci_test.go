package circleci

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

var (
	validPattern = `
		# Configuration File: config.yaml
		database:
			host: $DB_HOST
			port: $DB_PORT
			username: $DB_USERNAME
			password: $DB_PASS  # IMPORTANT: Do not share this password publicly

		api:
			auth_type: API-Key
			base_url: "https://api.example.com/v1/user"
			circleci_api_key: "4a4fFEA0Cb7760ee42Bb1Dc82b1E4E5eDCacB9E7"

		# Notes:
		# - Remember to rotate the secret every 90 days.
		# - The above credentials should only be used in a secure environment.
	`
	secret = "4a4fFEA0Cb7760ee42Bb1Dc82b1E4E5eDCacB9E7"
)

var _ detectors.EndpointCustomizer = (*Scanner)(nil)

func TestCircleCI_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	// SHA-256 of the public text "public non-secret CircleCI generated workflow fixture" (from the issue).
	sha256Digest := "afdeca15f83062e5e89fc23abad4fda786235f563fc0c7102c48b000c07bfd30"
	lowerHexToken := "0123456789abcdef0123456789abcdef01234567"
	mixedHexToken := "a4B5c6D7e8F90123456789aBCdEf0123456789Ab"
	secondHexToken := "fedcba9876543210fedcba9876543210fedcba98"

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "valid pattern",
			input: validPattern,
			want:  []string{secret},
		},
		{
			name:  "64 character lowercase digest",
			input: `circleci sha256 = "` + sha256Digest + `"`,
			want:  nil,
		},
		{
			name:  "64 character uppercase digest",
			input: "circleci sha256 = " + strings.ToUpper(sha256Digest),
			want:  nil,
		},
		{
			name:  "first 40 characters of the digest",
			input: `circleci api_token = "` + sha256Digest[:40] + `"`,
			want:  []string{sha256Digest[:40]},
		},
		{
			name:  "41 character hex run",
			input: "circleci token = " + strings.Repeat("b", 41),
			want:  nil,
		},
		{
			name:  "40 character token followed by more hex",
			input: "circleci token = " + lowerHexToken + "deadbeef",
			want:  nil,
		},
		{
			name:  "40 character token preceded by hex",
			input: "circleci token = ab" + lowerHexToken,
			want:  nil,
		},
		{
			name:  "mixed case token",
			input: "circleci token = " + mixedHexToken,
			want:  []string{mixedHexToken},
		},
		{
			name:  "token at end of input",
			input: "circleci token = " + lowerHexToken,
			want:  []string{lowerHexToken},
		},
		{
			name:  "token in quotes",
			input: `circleci token = "` + lowerHexToken + `"`,
			want:  []string{lowerHexToken},
		},
		{
			name:  "token joined to a variable name by an underscore",
			input: "export CIRCLE_TOKEN_PROD_" + lowerHexToken,
			want:  []string{lowerHexToken},
		},
		{
			name:  "token right after a letter that is not hex",
			input: "circletoken" + mixedHexToken + "_prod",
			want:  []string{mixedHexToken},
		},
		{
			name:  "token 40 characters after the keyword",
			input: "circle" + strings.Repeat("x", 40) + lowerHexToken,
			want:  []string{lowerHexToken},
		},
		{
			name:  "token 41 characters after the keyword",
			input: "circle" + strings.Repeat("x", 41) + lowerHexToken,
			want:  nil,
		},
		{
			name:  "two distinct tokens",
			input: "circleci token = " + lowerHexToken + "\ncircleci token = " + secondHexToken,
			want:  []string{lowerHexToken, secondHexToken},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Errorf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
				return
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Errorf("error = %v", err)
				return
			}

			if len(results) != len(test.want) {
				if len(results) == 0 {
					t.Errorf("did not receive result")
				} else {
					t.Errorf("expected %d results, only received %d", len(test.want), len(results))
				}
				return
			}

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				if len(r.RawV2) > 0 {
					actual[string(r.RawV2)] = struct{}{}
				} else {
					actual[string(r.Raw)] = struct{}{}
				}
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

func TestCircleCI_VerifiesAgainstConfiguredEndpoint(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/me" {
			t.Errorf("path = %q, want /api/v2/me", r.URL.Path)
		}
		if got := r.Header.Get("Circle-Token"); got != secret {
			t.Errorf("Circle-Token = %q, want %q", got, secret)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	d := Scanner{client: server.Client()}
	if err := d.SetConfiguredEndpoints(server.URL); err != nil {
		t.Fatalf("SetConfiguredEndpoints() error = %v", err)
	}
	d.UseCloudEndpoint(false)

	results, err := d.FromData(context.Background(), true, []byte(validPattern))
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(results))
	}
	if !results[0].Verified {
		t.Fatalf("Verified = false, want true")
	}
	if err := results[0].VerificationError(); err != nil {
		t.Fatalf("VerificationError() = %v, want nil", err)
	}
}

func TestCircleCI_Unauthorized(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	d := Scanner{client: server.Client()}
	if err := d.SetConfiguredEndpoints(server.URL); err != nil {
		t.Fatalf("SetConfiguredEndpoints() error = %v", err)
	}
	d.UseCloudEndpoint(false)

	results, err := d.FromData(context.Background(), true, []byte(validPattern))
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(results))
	}
	if results[0].Verified {
		t.Fatalf("Verified = true, want false")
	}
	if err := results[0].VerificationError(); err != nil {
		t.Fatalf("VerificationError() = %v, want nil", err)
	}
}

func TestCircleCI_VerifiesAgainstLaterConfiguredEndpoint(t *testing.T) {
	errorServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errorServer.Close()

	verifiedServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer verifiedServer.Close()

	d := Scanner{client: verifiedServer.Client()}
	if err := d.SetConfiguredEndpoints(errorServer.URL, verifiedServer.URL); err != nil {
		t.Fatalf("SetConfiguredEndpoints() error = %v", err)
	}
	d.UseCloudEndpoint(false)

	results, err := d.FromData(context.Background(), true, []byte(validPattern))
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(results))
	}
	if !results[0].Verified {
		t.Fatalf("Verified = false, want true")
	}
	if err := results[0].VerificationError(); err != nil {
		t.Fatalf("VerificationError() = %v, want nil", err)
	}
}

func TestCircleCI_PreservesEndpointErrorWhenLaterEndpointUnauthorized(t *testing.T) {
	errorServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errorServer.Close()

	unauthorizedServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer unauthorizedServer.Close()

	d := Scanner{client: unauthorizedServer.Client()}
	if err := d.SetConfiguredEndpoints(errorServer.URL, unauthorizedServer.URL); err != nil {
		t.Fatalf("SetConfiguredEndpoints() error = %v", err)
	}
	d.UseCloudEndpoint(false)

	results, err := d.FromData(context.Background(), true, []byte(validPattern))
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(results))
	}
	if results[0].Verified {
		t.Fatalf("Verified = true, want false")
	}
	verificationErr := results[0].VerificationError()
	if verificationErr == nil {
		t.Fatalf("VerificationError() = nil, want endpoint error")
	}
	if !strings.Contains(verificationErr.Error(), "unexpected status code: 500") {
		t.Fatalf("VerificationError() = %v, want status code 500 error", verificationErr)
	}
}

func TestCircleCI_DefaultsToCloudEndpoint(t *testing.T) {
	if got := (Scanner{}).CloudEndpoint(); got != "https://circleci.com" {
		t.Fatalf("CloudEndpoint() = %q, want https://circleci.com", got)
	}
}

func TestCircleCI_ConfiguredEndpointIsAdditiveToCloudEndpoint(t *testing.T) {
	var (
		mu   sync.Mutex
		hits []string
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/configured/api/v2/me":
			w.WriteHeader(http.StatusUnauthorized)
		case "/cloud/api/v2/me":
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
		}
	}))
	defer server.Close()

	// Mirror the engine defaults: the cloud endpoint stays enabled when --verifier adds a configured endpoint.
	d := Scanner{client: server.Client()}
	d.SetCloudEndpoint(server.URL + "/cloud")
	d.UseCloudEndpoint(true)
	if err := d.SetConfiguredEndpoints(server.URL + "/configured"); err != nil {
		t.Fatalf("SetConfiguredEndpoints() error = %v", err)
	}

	results, err := d.FromData(context.Background(), true, []byte(validPattern))
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(results))
	}
	if !results[0].Verified {
		t.Fatalf("Verified = false, want true (the cloud endpoint should still be tried)")
	}
	if err := results[0].VerificationError(); err != nil {
		t.Fatalf("VerificationError() = %v, want nil", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if diff := cmp.Diff([]string{"/configured/api/v2/me", "/cloud/api/v2/me"}, hits); diff != "" {
		t.Fatalf("requests (-want +got):\n%s", diff)
	}
}
