package azure_openai

import (
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/paritytest"
)

// TestRoundTrip checks, without verification, that FromData's results hold every part Verify reads and that Raw
// rebuilds their Raw and RawV2 from those parts, so their stored secrets can be verified again.
func TestRoundTrip(t *testing.T) {
	// Without verification, FromData names the URL only when it found just one.
	paritytest.CheckRoundTrip(t, &Scanner{}, "url")
}
