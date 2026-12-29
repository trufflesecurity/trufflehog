package datadogtoken

import (
	"context"
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestDataDogToken_Abbreviations(t *testing.T) {
	d := Scanner{}
	aho := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	apiKey := "4f8a2c6e1b9d7035" + "a6c8e0f2b4d6a8c0"
	appKey := "7b3d9f1a5c8e2b6d" + "0a4c7e9f3b1d5a8c" + "2e6f0b4d"
	for _, input := range []string{
		"datadog_api=" + apiKey + "\ndatadog_app=" + appKey,
		"DD_API_KEY=" + apiKey + "\nDD_APP_KEY=" + appKey,
		"dd-api-key: " + apiKey + "\ndd-application-key: " + appKey,
	} {
		t.Run(input, func(t *testing.T) {
			if len(aho.FindDetectorMatches([]byte(input))) == 0 {
				t.Fatalf("prefilter did not match keywords %v in %q", d.Keywords(), input)
			}
			results, err := d.FromData(context.Background(), false, []byte(input))
			if err != nil {
				t.Fatal(err)
			}
			if len(results) != 1 {
				t.Fatalf("expected one matching credential pair, got %d results", len(results))
			}
		})
	}
}
