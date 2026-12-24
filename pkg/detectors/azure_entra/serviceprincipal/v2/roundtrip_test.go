package v2

import (
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/paritytest"
)

// TestRoundTrip checks, without verification, that FromData's results hold every part Verify reads and that Raw
// rebuilds their Raw and RawV2 from those parts, so their stored secrets can be verified again.
func TestRoundTrip(t *testing.T) {
	// FromData reports a secret without a client and tenant when it finds no pair it is sure of.
	paritytest.CheckRoundTrip(t, &Scanner{}, "client_id", "tenant_id")
}
