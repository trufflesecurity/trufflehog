package box

import (
	"context"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestBox_Pattern(t *testing.T) {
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
				[INFO] request received to fetch box data
				[INFO] sending API request to box API
				[DEBUG] using Key=Ogowv5cj5AJJjO5F3daNHbKJDdPud0CZ
				[DEBUG] request sent successfully
				[INFO] response received: 200 OK
				[DEBUG] fetch data from the database for ID Qje1HjJmgrNzOQpQZROEeYjmHbD2qdFF
				[INFO] data returned
			`,
			want: []string{"Ogowv5cj5AJJjO5F3daNHbKJDdPud0CZ"},
		},
		{
			name: "valid pattern - xml",
			input: `
				<com.cloudbees.plugins.credentials.impl.StringCredentialsImpl>
  					<scope>GLOBAL</scope>
  					<id>{box}</id>
  					<secret>{box AQAAABAAA Dxb2zNdFF2QTSMwrZJnoeD54Dc4zZAIW}</secret>
  					<description>configuration for production</description>
					<creationDate>2023-05-18T14:32:10Z</creationDate>
  					<owner>jenkins-admin</owner>
				</com.cloudbees.plugins.credentials.impl.StringCredentialsImpl>
			`,
			want: []string{"Dxb2zNdFF2QTSMwrZJnoeD54Dc4zZAIW"},
		},
		{
			name: "invalid pattern",
			input: `
				[INFO] request received to fetch box data
				[INFO] sending API request to box API
				[DEBUG] using Key=Ogow-v5cj-5AJJ-jO5F-3daN-HbKJ-DdPu-d0CZ
				[DEBUG] request sent successfully
				[ERROR] response received: 401 UnAuthorized
				[INFO] nothing to return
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

func TestBox_FromDataWithIgnorePattern(t *testing.T) {
	const token = "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z"
	const other = "Zz9yXx8wVv7uTt6sRr5qPp4oNn3mLl2k"

	tests := []struct {
		name           string
		data           string
		ignorePatterns []string
		want           []string
	}{
		{
			name: "no patterns",
			data: `box_token = "` + token + `"`,
			want: []string{token},
		},
		{
			name:           "token ignored",
			data:           `box_token = "` + token + `"`,
			ignorePatterns: []string{`^Ab3dEf`},
		},
		{
			name:           "line ignored by text before the keyword",
			data:           `checkbox_hash = "` + token + `"`,
			ignorePatterns: []string{`(?i)checkbox`},
		},
		{
			name:           "non-matching pattern still reports",
			data:           `box_token = "` + token + `"`,
			ignorePatterns: []string{`^zzz`, `(?i)checkbox`},
			want:           []string{token},
		},
		{
			name:           "pattern on the previous line does not ignore the token",
			data:           "box_widget_hash: none\nbox_api_token: " + token + "\n",
			ignorePatterns: []string{`box_widget_hash`},
			want:           []string{token},
		},
		{
			name:           "only the token on the ignored line is dropped",
			data:           "box_api_token: " + token + "\ncheckbox_hash: " + other + "\n",
			ignorePatterns: []string{`checkbox`},
			want:           []string{token},
		},
		{
			name:           "token seen on an ignored and an unignored line still reports",
			data:           "checkbox_hash: " + token + "\nbox_api_token: " + token + "\n",
			ignorePatterns: []string{`checkbox`},
			want:           []string{token},
		},
		{
			name:           "anchored line pattern matches with CRLF line endings",
			data:           "box_api_token: " + other + "\r\ncheckbox_hash: " + token + "\r\n",
			ignorePatterns: []string{`^checkbox_hash: \w+$`},
			want:           []string{other},
		},
		{
			name:           "any pattern in the list can ignore a token",
			data:           `box_token = "` + token + `"`,
			ignorePatterns: []string{`^zzz`, `^Ab3dEf`},
		},
		{
			name:           "a line pattern drops every token on that line",
			data:           `{"checkbox_hash":"` + other + `","box_api_token":"` + token + `"}`,
			ignorePatterns: []string{`checkbox`},
		},
		{
			name:           "empty and whitespace-only patterns are skipped",
			data:           `box_token = "` + token + `"`,
			ignorePatterns: []string{"", " ", "\t"},
			want:           []string{token},
		},
		{
			name:           "a pattern after a skipped empty one still applies",
			data:           `box_token = "` + token + `"`,
			ignorePatterns: []string{"", `^Ab3dEf`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := New(WithIgnorePattern(tt.ignorePatterns))
			results, err := s.FromData(context.Background(), false, []byte(tt.data))
			require.NoError(t, err)
			var got []string
			for _, r := range results {
				got = append(got, string(r.Raw))
			}
			require.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestBox_WithIgnorePatternReplacesEarlierPatterns(t *testing.T) {
	const token = "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z"
	s := New(WithIgnorePattern([]string{`^Ab3dEf`}), WithIgnorePattern([]string{`^zzz`}))
	results, err := s.FromData(context.Background(), false, []byte(`box_token = "`+token+`"`))
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, token, string(results[0].Raw))
}

func TestBox_WithIgnorePatternPanicsOnInvalidRegex(t *testing.T) {
	require.Panics(t, func() { New(WithIgnorePattern([]string{`box_[token`})) })
}

func TestLineAt(t *testing.T) {
	data := "first\r\nbox: TOKEN here\nlast"
	start := strings.Index(data, "TOKEN")
	require.Equal(t, "box: TOKEN here", lineAt(data, start, start+len("TOKEN")))
	require.Equal(t, "first", lineAt(data, 0, len("first")))
	require.Equal(t, "last", lineAt(data, len(data)-len("last"), len(data)))
	require.Equal(t, "TOKEN", lineAt("TOKEN\nnext", 0, len("TOKEN")))
}
