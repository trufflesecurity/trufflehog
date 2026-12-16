package zendeskapi

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

var (
	validToken    = "9kXe6PUOsazCNF48SK8pzNluINpVQzuuqTArJC9X"
	invalidToken  = "9kXe6PUOsa?CNF48SK8pzNluINpVQzuuqTArJC9X"
	validEmail    = "abcdefghijklmnop@example123456789.test"
	invalidEmail  = "qT0pYx@yV8H7Em?FDbvH4j.com"
	validDomain   = "yF5j0x7.zendesk.com"
	invalidDomain = "yF5j0x7.z?ndesk.com"
	keyword       = "zendeskapi"
)

func TestZendeskApi_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []detectors.Result
	}{
		{
			name:  "valid pattern - with keyword zendeskapi",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n", keyword, validToken, keyword, validEmail, keyword, validDomain),
			want: []detectors.Result{{
				Raw: []byte(validToken),
				SecretParts: map[string]string{
					"key":    validToken,
					"email":  validEmail,
					"domain": validDomain,
				},
			}},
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

			if len(results) != len(test.want) {
				if len(results) == 0 {
					t.Errorf("did not receive result")
				} else {
					t.Errorf("expected %d results, only received %d", len(test.want), len(results))
				}
				return
			}

			for i, result := range results {
				if diff := cmp.Diff(test.want[i].Raw, result.Raw); diff != "" {
					t.Errorf("Raw diff (-want +got):\n%s", diff)
				}
				if diff := cmp.Diff(test.want[i].SecretParts, result.SecretParts); diff != "" {
					t.Errorf("SecretParts diff (-want +got):\n%s", diff)
				}
			}
		})
	}
}
