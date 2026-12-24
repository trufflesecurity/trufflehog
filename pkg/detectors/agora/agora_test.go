package agora

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestAgora_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name: "valid pattern",
			input: `
				[INFO] Sending request to the agora API
				[DEBUG] Using Token=6p77f9gjhxx9mwdj86of7y7820bh49vw
				[DEBUG] Using Secret=qi6txx6vd0qzn6j01xj9rr6clyejvjw5
				[INFO] Response received: 200 OK
			`,
			want: []string{"6p77f9gjhxx9mwdj86of7y7820bh49vwqi6txx6vd0qzn6j01xj9rr6clyejvjw5"},
		},
		{
			name: "valid pattern - xml",
			input: `
				<com.cloudbees.plugins.credentials.impl.StringCredentialsImpl>
  					<scope>GLOBAL</scope>
  					<id>{agora 3devtbiys8b282kidr9u78kjq8xdtlo1}</id>
  					<secret>{AQAAABAAA bc7c6tag5jfuhz4y7v6v05dx2wq2z1ua}</secret>
  					<description>configuration for production</description>
					<creationDate>2023-05-18T14:32:10Z</creationDate>
  					<owner>jenkins-admin</owner>
				</com.cloudbees.plugins.credentials.impl.StringCredentialsImpl>
			`,
			want: []string{"3devtbiys8b282kidr9u78kjq8xdtlo1bc7c6tag5jfuhz4y7v6v05dx2wq2z1ua"},
		},
		{
			name: "valid pattern - out of prefix range",
			input: `
				[INFO] Sending request to the agora API
				[DEBUG] Using 6p77f9gjhxx9mwdj86of7y7820bh49vw
				[DEBUG] Using qi6txx6vd0qzn6j01xj9rr6clyejvjw5
				[INFO] Response received: 200 OK
			`,
			want: nil,
		},
		{
			name: "valid pattern - only key",
			input: `
				[INFO] Sending request to the agora API
				[DEBUG] Using Key=6p77f9gjhxx9mwdj86of7y7820bh49vw
				[INFO] Response received: 200 OK
			`,
			want: nil,
		},
		{
			name: "valid pattern - only secret",
			input: `
				[INFO] Sending request to the agora API
				[DEBUG] Using Secret=qi6txx6vd0qzn6j01xj9rr6clyejvjw5
				[INFO] Response received: 200 OK
			`,
			want: nil,
		},
		{
			name: "invalid pattern",
			input: `
				[INFO] Sending request to the agora API
				[DEBUG] Using KEY=qi6txx6vd0qzn6j01xj9rr6clyejvjw
				[DEBUG] Using ID=qi6txx6vd0qzn6j01xj9rr6clyejvjw5yt
				[ERROR] Response received: 400 BadRequest
			`,
			want: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Errorf("test %q failed: expected keywords %v to be found in the input", test.name, d.Keywords())
				return
			}

			results, err := detectors.DetectAndVerify(context.Background(), d, false, []byte(test.input))
			require.NoError(t, err)

			if len(results) != len(test.want) {
				t.Errorf("mismatch in result count: expected %d, got %d", len(test.want), len(results))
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
