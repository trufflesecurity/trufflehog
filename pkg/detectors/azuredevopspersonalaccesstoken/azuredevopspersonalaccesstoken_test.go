package azuredevopspersonalaccesstoken

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestAzureDevopsPersonalAccessToken_Pattern(t *testing.T) {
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
					azure:
						azure_key: uie5tff7m5h5lqnqjhaltetqli90a08p6dhv9rn59uo30jgzw8un
						azure_org_id: WOkQXnjSxCyioEJRa8R6J39cN4Xfyy8CWl1BZksHYsevxVBFzG
					`,
			want: []string{"uie5tff7m5h5lqnqjhaltetqli90a08p6dhv9rn59uo30jgzw8unWOkQXnjSxCyioEJRa8R6J39cN4Xfyy8CWl1BZksHYsevxVBFzG"},
		},
		{
			name: "valid pattern - xml",
			input: `
				<com.cloudbees.plugins.credentials.impl.StringCredentialsImpl>
  					<scope>GLOBAL</scope>
  					<id>{azure dlMR9GIBfqCgAPr8qfkBa072OfaP6NbBhCwkPBX0cuHd}</id>
  					<secret>{azure AQAAABAAA h0wpgbusyba8acyaec1uxxcbxlucgr490c6nvrvd8rylfocwkpg5}</secret>
  					<description>configuration for production</description>
					<creationDate>2023-05-18T14:32:10Z</creationDate>
  					<owner>jenkins-admin</owner>
				</com.cloudbees.plugins.credentials.impl.StringCredentialsImpl>
			`,
			want: []string{
				"h0wpgbusyba8acyaec1uxxcbxlucgr490c6nvrvd8rylfocwkpg5dlMR9GIBfqCgAPr8qfkBa072OfaP6NbBhCwkPBX0cuHd",
				"h0wpgbusyba8acyaec1uxxcbxlucgr490c6nvrvd8rylfocwkpg5AQAAABAAA",
			},
		},
		{
			name: "valid pattern - 84 character token",
			input: `
					azure:
						azure_key: w3ma91es9wAtI5M4QCZd5LxQ3h3ArTG81CZKyipkvuGSfsaR3aWcJQQJ99ztAb7Tc9u6YwD6o1hfAZDOy6JR
						azure_org_id: WOkQXnjSxCyioEJRa8R6J39cN4Xfyy8CWl1BZksHYsevxVBFzG
					`,
			want: []string{"w3ma91es9wAtI5M4QCZd5LxQ3h3ArTG81CZKyipkvuGSfsaR3aWcJQQJ99ztAb7Tc9u6YwD6o1hfAZDOy6JRWOkQXnjSxCyioEJRa8R6J39cN4Xfyy8CWl1BZksHYsevxVBFzG"},
		},
		{
			name: "valid pattern - 84 character token far from keyword",
			input: `
					AZURE_DEVOPS_ORG=trufflesecurity-test
					PERSONAL_ACCESS_TOKEN_FOR_PIPELINE_DEPLOYMENTS=sEH5Ak31MSGQyzUZG1j7BYznOLMtssXKsscrv5LXnPN0wJAn108AJQQJ99UyfQlVxE5jR02YVRbgAZDOdp1X
					`,
			want: []string{"sEH5Ak31MSGQyzUZG1j7BYznOLMtssXKsscrv5LXnPN0wJAn108AJQQJ99UyfQlVxE5jR02YVRbgAZDOdp1Xtrufflesecurity-test"},
		},
		{
			name: "invalid pattern",
			input: `
					azure:
						azure_key: uie5tff7m5H5lqnqjhaltetqli90a08p6dhv9rn59uo30jgzw8un
						azure_org_id: LOKi
					`,
			want: nil,
		},
		{
			name: "invalid pattern - 84 character token with wrong signature",
			input: `
					azure:
						azure_key: w3ma91es9wAtI5M4QCZd5LxQ3h3ArTG81CZKyipkvuGSfsaR3aWcJQQJ98ztAb7Tc9u6YwD6o1hfAZDOy6JR
						azure_key_2: w3ma91es9wAtI5M4QCZd5LxQ3h3ArTG81CZKyipkvuGSfsaR3aWcJQQJ99ztAb7Tc9u6YwD6o1hfAZDXy6JR
						azure_org_id: WOkQXnjSxCyioEJRa8R6J39cN4Xfyy8CWl1BZksHYsevxVBFzG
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

			results, err := d.FromData(context.Background(), false, []byte(test.input))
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
