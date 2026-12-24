package gitbook

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Synthetic tokens in the exact shape GitBook issues. Not real credentials.
var (
	apiToken  = "gb_api_0123456789ABCDEFGHIJabcdefghijKLMNOPQRST"
	apiToken2 = "gb_api_9876543210ZYXWVUTSRQzyxwvutsrqPONMLKJIHG"
)

func TestGitBook_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  map[string]struct{}
	}{
		{
			name:  "personal API token",
			input: `GITBOOK_API_TOKEN=` + apiToken,
			want:  map[string]struct{}{apiToken: {}},
		},
		{
			name:  "tokens separated by a single character",
			input: apiToken + "," + apiToken2,
			want: map[string]struct{}{
				apiToken:  {},
				apiToken2: {},
			},
		},
		{
			name:  "API token too long",
			input: `GITBOOK_API_TOKEN=` + apiToken + `X`,
		},
		{
			name:  "API token too short",
			input: `GITBOOK_API_TOKEN=` + apiToken[:len(apiToken)-1],
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Fatalf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
			}

			results, err := detectors.DetectAndVerify(context.Background(), d, false, []byte(test.input))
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

func TestGitBook_IsFalsePositive(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "random token containing a word", token: "gb_api_q7Vh2HelloWz9Kp4Rm8Tn3Jx6Ld1Fy5Bc0Gs2Nq7P", want: false},
		{name: "placeholder token", token: "gb_api_exampleExampleExampleExampleExample0", want: true},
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
