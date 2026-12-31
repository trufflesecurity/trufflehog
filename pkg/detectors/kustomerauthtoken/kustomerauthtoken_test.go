package kustomerauthtoken

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestScanner_KeywordPrefilter(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	token := signTestToken(t, validAuthTokenClaims(), nil)
	input := "export kustomer_api_key=" + token

	matches := ahoCorasickCore.FindDetectorMatches([]byte(input))
	require.NotEmpty(t, matches, "keywords %v should match input", d.Keywords())

	results, err := d.FromData(context.Background(), false, []byte(input))
	require.NoError(t, err)
	require.Len(t, results, 1)
}