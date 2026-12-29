package datadogapikey

import (
	"context"
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestDataDogApiKey_Abbreviations(t *testing.T) {
	d := Scanner{}
	aho := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	key := "4f8a2c6e1b9d7035" + "a6c8e0f2b4d6a8c0"
	for _, input := range []string{
		"datadog_api_key=" + key,
		"DD_API_KEY=" + key,
		"dd_api_key: " + key,
		"DD-API-KEY: " + key,
	} {
		t.Run(input, func(t *testing.T) {
			if len(aho.FindDetectorMatches([]byte(input))) == 0 {
				t.Fatalf("prefilter did not match keywords %v in %q", d.Keywords(), input)
			}
			results, err := d.FromData(context.Background(), false, []byte(input))
			if err != nil {
				t.Fatal(err)
			}
			if len(results) != 1 || string(results[0].Raw) != key {
				t.Fatalf("expected one matching API key, got %d results", len(results))
			}
		})
	}
}
