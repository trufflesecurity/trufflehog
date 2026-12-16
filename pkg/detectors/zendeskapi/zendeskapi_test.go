package zendeskapi

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

var (
	validToken    = "9kXe6PUOsazCNF48SK8pzNluINpVQzuuqTArJC9X"
	invalidToken  = "9kXe6PUOsa?CNF48SK8pzNluINpVQzuuqTArJC9X"
	validEmail    = "qT0pYx@yV8H7EmhFDbvH4j.com"
	invalidEmail  = "qT0pYx@yV8H7Em?FDbvH4j.com"
	validDomain   = "yF5j0x7.zendesk.com"
	invalidDomain = "yF5j0x7.z?ndesk.com"
	keyword       = "zendeskapi"
)

func TestZendeskApi_Pattern(t *testing.T) {
	const secondToken = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN"
	const secondEmail = "agent@example.test"

	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []map[string]string
	}{
		{
			name:  "valid pattern - with keyword zendeskapi",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n", keyword, validToken, keyword, validEmail, keyword, validDomain),
			want:  []map[string]string{{"key": validToken, "email": validEmail, "domain": validDomain}},
		},
		{
			name:  "two tokens and two emails",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n%s\n%s\n%s\n", keyword, validToken, keyword, secondToken, validEmail, secondEmail, validDomain),
			want: []map[string]string{
				{"key": validToken, "email": validEmail, "domain": validDomain},
				{"key": validToken, "email": secondEmail, "domain": validDomain},
				{"key": secondToken, "email": validEmail, "domain": validDomain},
				{"key": secondToken, "email": secondEmail, "domain": validDomain},
			},
		},
		{
			name:  "invalid pattern",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n", keyword, invalidToken, keyword, invalidEmail, keyword, invalidDomain),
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

			actual := make([]map[string]string, 0, len(results))
			for _, result := range results {
				require.Equal(t, result.SecretParts["key"], string(result.Raw))
				require.Equal(t, result.SecretParts["key"]+result.SecretParts["email"]+result.SecretParts["domain"], string(result.RawV2))
				actual = append(actual, result.SecretParts)
			}
			require.ElementsMatch(t, test.want, actual)
		})
	}
}
