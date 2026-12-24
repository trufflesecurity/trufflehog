package vercel

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Example token body from https://vercel.com/docs/sign-in-with-vercel/tokens
const body = "BQuu9ChDu3n6Pfh6YQnCshpoYkWDSFKogLqmBtQ0tC8NAA5rXt340sjz"

func TestVercel_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "personal access, integration and app access tokens",
			input: fmt.Sprintf("A=vcp_%s\nB=vci_%s\nC=vca_%s", body, body, body),
			want:  []string{"vcp_" + body, "vci_" + body, "vca_" + body},
		},
		{
			name:  "environment variable",
			input: "VERCEL_TOKEN=vcp_" + body,
			want:  []string{"vcp_" + body},
		},
		{
			name:  "quoted token, duplicate ignored",
			input: fmt.Sprintf(`{"token":"vcp_%s","again":"vcp_%s"}`, body, body),
			want:  []string{"vcp_" + body},
		},
		{
			name:  "documentation placeholder",
			input: "Authorization: Bearer vcp_xxxxxxxxxxxxxxxxxxxxxxxx",
			want:  []string{},
		},
		{
			name:  "too long",
			input: fmt.Sprintf("TOKEN=vcp_%sA", body),
			want:  []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if len(ahoCorasickCore.FindDetectorMatches([]byte(test.input))) == 0 {
				t.Fatalf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Fatal(err)
			}

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				actual[string(r.Raw)] = struct{}{}
			}
			expected := make(map[string]struct{}, len(test.want))
			for _, v := range test.want {
				expected[v] = struct{}{}
			}
			if diff := cmp.Diff(expected, actual); diff != "" || len(results) != len(test.want) {
				t.Errorf("%d results, diff: (-want +got)\n%s", len(results), diff)
			}
		})
	}
}

func TestVercel_Verification(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		response     string
		wantVerified bool
		wantErr      bool
	}{
		{name: "valid", status: http.StatusOK, response: `{"user":{}}`, wantVerified: true},
		{name: "invalid", status: http.StatusForbidden, response: `{"error":{"code":"forbidden","message":"Not authorized","invalidToken":true}}`},
		{name: "forbidden for another reason", status: http.StatusForbidden, response: `{"error":{"code":"forbidden"}}`, wantErr: true},
		{name: "server error", status: http.StatusInternalServerError, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := Scanner{client: common.ConstantResponseHttpClient(test.status, test.response)}
			results, err := s.FromData(context.Background(), true, []byte("TOKEN=vcp_"+body))
			if err != nil {
				t.Fatal(err)
			}
			if len(results) != 1 {
				t.Fatalf("expected 1 result, got %d", len(results))
			}
			if results[0].Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", results[0].Verified, test.wantVerified)
			}
			if gotErr := results[0].VerificationError() != nil; gotErr != test.wantErr {
				t.Errorf("verification error = %v, wantErr %v", results[0].VerificationError(), test.wantErr)
			}
		})
	}
}
