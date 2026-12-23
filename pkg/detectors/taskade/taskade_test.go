package taskade

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Synthetic tokens in the shape Taskade issues. Not real credentials.
var (
	token  = "tskdp_3hQ7vN2kR8xW4mZ9pB6tC1yF5jL8sD2gH4"
	token2 = "tskdp_Vb7Nq2Wx9Kp4Rm8Tn3Jz6Ld1Fy5Bc8Gs2M"
)

func TestTaskade_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  map[string]struct{}
	}{
		{
			name:  "personal access token",
			input: `TASKADE_API_KEY=` + token,
			want:  map[string]struct{}{token: {}},
		},
		{
			name:  "bearer header",
			input: `curl -H "Authorization: Bearer ` + token + `" https://www.taskade.com/api/v1/workspaces`,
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
			name:  "token too long",
			input: `TASKADE_API_KEY=` + token + `abcdefg`,
		},
		{
			name:  "token too short",
			input: `TASKADE_API_KEY=` + token[:len(token)-5],
		},
		{
			name:  "prefix inside a longer word",
			input: `KEY=i` + token,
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

func TestTaskade_Verification(t *testing.T) {
	tests := []struct {
		name                string
		status              int
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "200 is verified", status: http.StatusOK, wantVerified: true},
		{name: "401 is invalid", status: http.StatusUnauthorized},
		{name: "403 is indeterminate", status: http.StatusForbidden, wantVerificationErr: true},
		{name: "429 is indeterminate", status: http.StatusTooManyRequests, wantVerificationErr: true},
		{name: "500 is indeterminate", status: http.StatusInternalServerError, wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/v1/workspaces" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer "+token {
					t.Errorf("Authorization = %q", got)
				}
				w.WriteHeader(test.status)
			}))
			defer ts.Close()

			s := Scanner{client: ts.Client(), endpoint: ts.URL}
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
			if (results[0].VerificationError() != nil) != test.wantVerificationErr {
				t.Errorf("VerificationError = %v, wantVerificationErr %v", results[0].VerificationError(), test.wantVerificationErr)
			}
		})
	}
}

func TestTaskade_NetworkErrorIsIndeterminate(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	endpoint := ts.URL
	ts.Close()

	s := Scanner{client: http.DefaultClient, endpoint: endpoint}
	results, err := s.FromData(context.Background(), true, []byte(token))
	if err != nil {
		t.Fatalf("FromData: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if results[0].Verified {
		t.Error("Verified = true, want false")
	}
	if results[0].VerificationError() == nil {
		t.Error("VerificationError = nil, want an error")
	}
}

func TestTaskade_IsFalsePositive(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "random token containing a word", token: "tskdp_q7Vh2HelloWz9Kp4Rm8Tn3Jx6Ld1Fy5Bc8", want: false},
		{name: "placeholder token", token: "tskdp_exampleExampleExampleExampleEx", want: true},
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
