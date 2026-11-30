//go:build detectors
// +build detectors

package voyageai

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

func TestVoyageAI_FromChunk(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()
	testSecrets, err := common.GetSecret(ctx, "trufflehog-testing", "detectors5")
	if err != nil {
		t.Fatalf("could not get test secrets from GCP: %s", err)
	}
	secret := testSecrets.MustGetField(t, "VOYAGEAI")
	inactiveSecret := testSecrets.MustGetField(t, "VOYAGEAI_INACTIVE")

	tests := []struct {
		name                string
		s                   Scanner
		data                string
		want                []detectors.Result
		wantVerificationErr bool
	}{
		{
			name: "found, verified",
			data: fmt.Sprintf("VOYAGE_API_KEY=%s", secret),
			want: []detectors.Result{{DetectorType: detector_typepb.DetectorType_VoyageAI, Verified: true}},
		},
		{
			name: "found, unverified",
			data: fmt.Sprintf("VOYAGE_API_KEY=%s", inactiveSecret),
			want: []detectors.Result{{DetectorType: detector_typepb.DetectorType_VoyageAI, Verified: false}},
		},
		{
			name:                "found, would be verified if not for timeout",
			s:                   Scanner{client: common.SaneHttpClientTimeOut(1 * time.Microsecond)},
			data:                fmt.Sprintf("VOYAGE_API_KEY=%s", secret),
			want:                []detectors.Result{{DetectorType: detector_typepb.DetectorType_VoyageAI, Verified: false}},
			wantVerificationErr: true,
		},
		{
			name:                "found, verified but unexpected api surface",
			s:                   Scanner{client: common.ConstantResponseHttpClient(500, "")},
			data:                fmt.Sprintf("VOYAGE_API_KEY=%s", secret),
			want:                []detectors.Result{{DetectorType: detector_typepb.DetectorType_VoyageAI, Verified: false}},
			wantVerificationErr: true,
		},
		{
			name: "not found",
			data: "You cannot find the secret within",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.s.FromData(context.Background(), true, []byte(tt.data))
			if err != nil {
				t.Fatalf("VoyageAI.FromData() error = %v", err)
			}
			for i := range got {
				if len(got[i].Raw) == 0 || got[i].SecretParts["key"] != string(got[i].Raw) {
					t.Fatalf("missing raw secret or SecretParts: %+v", got[i])
				}
				if (got[i].VerificationError() != nil) != tt.wantVerificationErr {
					t.Fatalf("wantVerificationError = %v, verification error = %v", tt.wantVerificationErr, got[i].VerificationError())
				}
			}
			ignoreOpts := cmpopts.IgnoreFields(detectors.Result{}, "Raw", "SecretParts")
			if diff := cmp.Diff(got, tt.want, ignoreOpts, cmpopts.IgnoreUnexported(detectors.Result{})); diff != "" {
				t.Errorf("VoyageAI.FromData() %s diff: (-got +want)\n%s", tt.name, diff)
			}
		})
	}
}

func BenchmarkFromData(benchmark *testing.B) {
	ctx := context.Background()
	s := Scanner{}
	for name, data := range detectors.MustGetBenchmarkData() {
		benchmark.Run(name, func(b *testing.B) {
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				if _, err := s.FromData(ctx, false, data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
