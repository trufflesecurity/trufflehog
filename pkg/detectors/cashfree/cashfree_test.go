package cashfree

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

var (
	validSecret   = "cfsk_ma_test_0123456789abcdef0123456789abcdef_12345678"
	invalidSecret = "cfsk_ma_test_0123456789abcdef0123456789abcde_1234567"
	validClientID = "TEST0123456789abcdef0123456789abcdef" // TEST + 32 hex = 36 chars total
	keyword       = "cfsk_ma_"
)

func TestCashfree_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "valid pattern - patient TEST prefix (32 hex)",
			input: fmt.Sprintf("%s token - '%s'\nclient id - '%s'\n", keyword, validSecret, validClientID),
			want:  []string{validClientID + validSecret},
		},
		{
			name:  "valid pattern - prod secret with CF prefix",
			input: fmt.Sprintf("key - '%s'\nclient id - '%s'\n", validSecret, "CF0123456789abcdef0123456789"),
			want:  []string{"CF0123456789abcdef0123456789" + validSecret},
		},
		{
			name:  "valid pattern - secret without client ID is reported unverified",
			input: fmt.Sprintf("key - '%s'\n", validSecret),
			want:  []string{validSecret},
		},
		{
			name:  "invalid pattern - wrong hex length",
			input: fmt.Sprintf("key - '%s'\nclient id - '%s'\n", invalidSecret, validClientID),
			want:  []string{},
		},
		{
			name:  "valid secret with TEST_KEY client ID is reported unverified",
			input: fmt.Sprintf("key - '%s'\nclient id - '%s'\n", validSecret, "TESTKey12345678901234567890123456789012"),
			want:  []string{validSecret},
		},
		{
			name:  "valid secret with bare hex MD5 is reported unverified",
			input: fmt.Sprintf("key - '%s'\nclient id - '%s'\n", validSecret, "d41d8cd98f00b204e9800998ecf8427e"),
			want:  []string{validSecret},
		},
		{
			name:  "valid secret with bare hex dashless UUID is reported unverified",
			input: fmt.Sprintf("key - '%s'\nclient id - '%s'\n", validSecret, "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"),
			want:  []string{validSecret},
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

func TestCashfree_MaskSecret(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "short secret",
			input: "abcd",
			want:  "****",
		},
		{
			name:  "normal secret",
			input: "cfsk_ma_test_0123456789abcdef0123456789abcdef_12345678",
			want:  "cfsk**********************************************5678",
		},
		{
			name:  "prod secret",
			input: "cfsk_ma_prod_0123456789abcdef0123456789abcdef_87654321",
			want:  "cfsk**********************************************4321",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := maskSecret(tt.input)
			if got != tt.want {
				t.Errorf("maskSecret(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
