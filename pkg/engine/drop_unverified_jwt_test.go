package engine

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

func TestDropUnverifiedJWTResults(t *testing.T) {
	newResults := func() []detectors.Result {
		verified := detectors.Result{Raw: []byte("verified"), Verified: true}
		invalid := detectors.Result{Raw: []byte("invalid")}
		unknown := detectors.Result{Raw: []byte("unknown")}
		unknown.SetVerificationError(errors.New("timeout"))
		return []detectors.Result{verified, invalid, unknown}
	}
	raws := func(results []detectors.Result) []string {
		out := make([]string, 0, len(results))
		for _, r := range results {
			out = append(out, string(r.Raw))
		}
		return out
	}
	all := []string{"verified", "invalid", "unknown"}

	tests := []struct {
		name         string
		flag         bool
		detectorType detector_typepb.DetectorType
		verify       bool
		want         []string
	}{
		{name: "flag on drops invalid JWTs", flag: true, detectorType: detector_typepb.DetectorType_JWT, verify: true, want: []string{"verified", "unknown"}},
		{name: "flag off keeps everything", flag: false, detectorType: detector_typepb.DetectorType_JWT, verify: true, want: all},
		{name: "not verifying keeps everything", flag: true, detectorType: detector_typepb.DetectorType_JWT, verify: false, want: all},
		{name: "other detectors keep everything", flag: true, detectorType: detector_typepb.DetectorType_AWS, verify: true, want: all},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			feature.DropUnverifiedJWTResults.Store(tt.flag)
			t.Cleanup(func() { feature.DropUnverifiedJWTResults.Store(false) })

			got := dropUnverifiedJWTResults(tt.detectorType, tt.verify, newResults())
			assert.Equal(t, tt.want, raws(got))
		})
	}
}
