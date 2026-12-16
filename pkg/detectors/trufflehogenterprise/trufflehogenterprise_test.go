package trufflehogenterprise

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

var (
	validKey        = "thog-key-946c7e0fbee2baff"
	invalidKey      = "thog-key-946?7e0fbee2baff"
	validSecret     = "thog-secret-8fbfc135085421e62d8f1982af17bbf6"
	invalidSecret   = "thog-secret-8fbfc13?085421e62d8f1982af17bbf6"
	validHostname   = "uryfanaextzftqnwkordjwtrascqbihyctwttsntssxgbmgtnghmaiossoiablwqntsnudfdz-grthynfwdntsfdyuvk-tqfecqndhkmebecezcyzptxnsgprzkdcwzwnzdxpm.v6.zfjkrzjmutvvwwqftipvtkdwg.trufflehog.org"
	invalidHostname = "?ryfanaextzftqnwkordjwtrascqbihyctwttsntssxgbmgtnghmaiossoiablwqntsnudfdz-grthynfwdntsfdyuvk-tqfecqndhkmebecezcyzptxnsgprzkdcwzwnzdxpm.v6.zfjkrzjmutvvwwqftipvtkdwg.trufflehog.org"
	keyword         = "trufflehogenterprise"
)

func TestTrufflehogenterprise_Pattern(t *testing.T) {
	const secondHostname = "alpha-beta-gamma.a1.example.trufflehog.org"

	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []detectors.Result
	}{
		{
			name:  "valid pattern - with keyword trufflehogenterprise",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n", keyword, validKey, keyword, validSecret, keyword, validHostname),
			want: []detectors.Result{{
				DetectorType: d.Type(),
				Raw:          []byte(validKey),
				RawV2:        []byte(validKey + validSecret + validHostname),
				SecretParts: map[string]string{
					"key":    validKey,
					"secret": validSecret,
					"host":   validHostname,
				},
			}},
		},
		{
			name:  "two hostnames",
			input: fmt.Sprintf("%s\n%s\n%s\n%s", validKey, validSecret, validHostname, secondHostname),
			want: []detectors.Result{
				{
					DetectorType: d.Type(),
					Raw:          []byte(validKey),
					RawV2:        []byte(validKey + validSecret + validHostname),
					SecretParts:  map[string]string{"key": validKey, "secret": validSecret, "host": validHostname},
				},
				{
					DetectorType: d.Type(),
					Raw:          []byte(validKey),
					RawV2:        []byte(validKey + validSecret + secondHostname),
					SecretParts:  map[string]string{"key": validKey, "secret": validSecret, "host": secondHostname},
				},
			},
		},
		{
			name:  "invalid pattern",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n", keyword, invalidKey, keyword, invalidSecret, keyword, invalidHostname),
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

			if diff := cmp.Diff(test.want, results, cmpopts.IgnoreUnexported(detectors.Result{})); diff != "" {
				t.Errorf("%s diff: (-want +got)\n%s", test.name, diff)
			}
		})
	}
}
