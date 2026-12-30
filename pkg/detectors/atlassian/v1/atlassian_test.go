package atlassian

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"
	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestAtlassian_Pattern(t *testing.T) {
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
				[INFO] Sending request to the atlassian API
				[DEBUG] Using Key=aB1cD2eF3gH4iJ5kL6mN7oP8
				[INFO] Response received: 200 OK
			`,
			want: []string{"aB1cD2eF3gH4iJ5kL6mN7oP8"},
		},
		{
			name: "valid pattern - xml",
			input: `
				<com.cloudbees.plugins.credentials.impl.StringCredentialsImpl>
  					<scope>GLOBAL</scope>
  					<id>{atlassian}</id>
  					<secret>{AQAAABAAA r6RkiQao3PgqY9MOKtonpJdU}</secret>
  					<description>configuration for production</description>
					<creationDate>2023-05-18T14:32:10Z</creationDate>
  					<owner>jenkins-admin</owner>
				</com.cloudbees.plugins.credentials.impl.StringCredentialsImpl>
			`,
			want: []string{"r6RkiQao3PgqY9MOKtonpJdU"},
		},
		{
			name: "confluence macro-id near atlassian url - no match",
			input: `
				<a href="https://example.atlassian.net/wiki/spaces/X">link</a>
				<ac:structured-macro ac:name="jira" ac:schema-version="1" ac:macro-id="11112222-3333-4444-5555-666677778888">
				<ac:structured-macro ac:name="roadmap" ac:schema-version="1" ac:macro-id="aaaabbbb-cccc-dddd-eeee-ffff00001111">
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

func TestAtlassian_FromData_Verify(t *testing.T) {
	input := `
		[INFO] Sending request to the atlassian API
		[DEBUG] Using Key=aB1cD2eF3gH4iJ5kL6mN7oP8
		[INFO] Response received: 200 OK
	`

	tests := []struct {
		name         string
		statusCode   int
		body         string
		wantVerified bool
		wantOrg      string
	}{
		{
			name:         "200 with an organization records its name",
			statusCode:   200,
			body:         `{"data":[{"attributes":{"name":"Example Org"}}]}`,
			wantVerified: true,
			wantOrg:      "Example Org",
		},
		{
			name:         "200 with no organizations does not panic",
			statusCode:   200,
			body:         `{"data":[]}`,
			wantVerified: true,
		},
		{
			name:         "401 is unverified",
			statusCode:   401,
			body:         "",
			wantVerified: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Scanner{client: common.ConstantResponseHttpClient(tt.statusCode, tt.body)}
			results, err := s.FromData(context.Background(), true, []byte(input))
			require.NoError(t, err)
			require.Len(t, results, 1)

			r := results[0]
			if r.Verified != tt.wantVerified {
				t.Errorf("verified = %v, want %v", r.Verified, tt.wantVerified)
			}
			if got := r.ExtraData["Organization"]; got != tt.wantOrg {
				t.Errorf("Organization = %q, want %q", got, tt.wantOrg)
			}
		})
	}
}
