package azureapimanagementsubscriptionkey

import (
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/paritytest"
)

// TestParity checks that DetectAndVerify finds the same results, without verification, as this detector's FromData did
// before it switched to Detect and Verify. The results were recorded from FromData in testdata/parity.json.
func TestParity(t *testing.T) {
	paritytest.Check(t, &Scanner{})
}
