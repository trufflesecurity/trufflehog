package axiom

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

// Synthetic tokens in the exact shape Axiom issues. Not real credentials.
var (
	apiToken      = "xaat-aa7579e4-b97e-49da-9606-be53c0a44ff1"
	apiToken2     = "xaat-4d1c950e-58c5-4796-a2d0-643eafc31b00"
	personalToken = "xapt-4ad6f2b7-874a-47fd-a272-191ea72688ce"
)

func TestAxiom_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  map[string]struct{}
	}{
		{
			name:  "API token in env file",
			input: `AXIOM_TOKEN=` + apiToken,
			want:  map[string]struct{}{apiToken: {}},
		},
		{
			name:  "personal token in go code",
			input: `client, err := axiom.NewClient(axiom.SetToken("` + personalToken + `"), axiom.SetOrganizationID("my-org"))`,
			want:  map[string]struct{}{personalToken: {}},
		},
		{
			name:  "tokens separated by a single character",
			input: apiToken + "," + apiToken2 + "," + personalToken,
			want: map[string]struct{}{
				apiToken:      {},
				apiToken2:     {},
				personalToken: {},
			},
		},
		{
			name:  "token too long",
			input: `AXIOM_TOKEN=` + apiToken + `0`,
		},
		{
			name:  "token too short",
			input: `AXIOM_TOKEN=` + apiToken[:len(apiToken)-1],
		},
		{
			name:  "uppercase UUID is not issued",
			input: `AXIOM_TOKEN=xaat-` + strings.ToUpper(apiToken[5:]),
		},
		{
			name:  "documentation placeholder",
			input: `AXIOM_TOKEN=xaat-your-api-token`,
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

func TestAxiom_Verify(t *testing.T) {
	tests := []struct {
		name         string
		token        string
		wantPath     string
		status       int
		wantVerified bool
		wantErr      bool
	}{
		{name: "valid API token", token: apiToken, wantPath: "/v2/datasets", status: http.StatusOK, wantVerified: true},
		{name: "invalid API token", token: apiToken, wantPath: "/v2/datasets", status: http.StatusUnauthorized},
		{name: "API token without dataset permission is indeterminate", token: apiToken, wantPath: "/v2/datasets", status: http.StatusForbidden, wantErr: true},
		{name: "valid personal token", token: personalToken, wantPath: "/v2/user", status: http.StatusOK, wantVerified: true},
		{name: "invalid personal token", token: personalToken, wantPath: "/v2/user", status: http.StatusUnauthorized},
		{name: "server error is indeterminate", token: personalToken, wantPath: "/v2/user", status: http.StatusInternalServerError, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != test.wantPath {
					t.Errorf("unexpected request %s %s, want GET %s", r.Method, r.URL.Path, test.wantPath)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer "+test.token {
					t.Errorf("Authorization = %q, want %q", got, "Bearer "+test.token)
				}
				w.WriteHeader(test.status)
			}))
			defer srv.Close()

			s := Scanner{client: srv.Client(), endpoint: srv.URL}
			results, err := s.FromData(context.Background(), true, []byte(test.token))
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

func TestAxiom_IsFalsePositive(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "random token containing a word", token: "xaat-3f1cface-b97e-49da-9606-be53c0a44ff1", want: false},
		{name: "placeholder token", token: "xaat-00000000-0000-0000-0000-000000000000", want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _ := Scanner{}.IsFalsePositive(detectors.Result{Raw: []byte(test.token)})
			if got != test.want {
				t.Errorf("IsFalsePositive = %v, want %v", got, test.want)
			}
		})
	}
}
