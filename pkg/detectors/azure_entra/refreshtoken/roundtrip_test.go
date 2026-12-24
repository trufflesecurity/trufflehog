package refreshtoken

import (
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/paritytest"
)

// TestRoundTrip checks, without verification, that FromData's results hold every part Verify reads and that Raw
// rebuilds their Raw and RawV2 from those parts, so their stored secrets can be verified again.
func TestRoundTrip(t *testing.T) {
	// FromData leaves out a default client or tenant, and Verify falls back to it.
	paritytest.CheckRoundTrip(t, &Scanner{}, "client_id", "tenant_id")
}
