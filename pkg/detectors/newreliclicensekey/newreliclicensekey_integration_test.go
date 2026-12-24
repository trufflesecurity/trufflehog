//go:build detectors
// +build detectors

package newreliclicensekey

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/kylelemons/godebug/pretty"
	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

func TestNewRelicLicenseKey_FromChunk(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()
	testSecrets, err := common.GetSecret(ctx, "trufflehog-testing", "detectors6")
	if err != nil {
		t.Fatalf("could not get test secrets from GCP: %s", err)
	}

	key := testSecrets.MustGetField(t, "NEW_RELIC_LICENSE_KEY")
	keyEU := testSecrets.MustGetField(t, "NEW_RELIC_LICENSE_KEY_EU")
	keyInactive := "72322bc2443d330cf29cde9f24fca105FFFFNRAL"

	type args struct {
		ctx    context.Context
		data   []byte
		verify bool
	}
	tests := []struct {
		name    string
		s       Scanner
		args    args
		want    []detectors.Result
		wantErr bool
	}{
		{
			name: "found, verified",
			s:    Scanner{},
			args: args{
				ctx:    context.Background(),
				data:   []byte(fmt.Sprintf("You can find a new relic license key %s within", key)),
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_NewRelicLicenseKey,
					Verified:     true,
					ExtraData: map[string]string{
						"region": "us",
					},
					SecretParts: map[string]string{
						"key":    key,
						"region": "us",
					},
				},
			},
			wantErr: false,
		},
		{
			name: "found eu, verified",
			s:    Scanner{},
			args: args{
				ctx:    context.Background(),
				data:   []byte(fmt.Sprintf("You can find a new EU relic license key %s within", keyEU)),
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_NewRelicLicenseKey,
					Verified:     true,
					ExtraData: map[string]string{
						"region": "eu",
					},
					SecretParts: map[string]string{
						"key":    keyEU,
						"region": "eu",
					},
				},
			},
			wantErr: false,
		},
		{
			name: "found, unverified",
			s:    Scanner{},
			args: args{
				ctx:    context.Background(),
				data:   []byte(fmt.Sprintf("You can find a new relic license key %s within", keyInactive)), // the secret would satisfy the regex but not pass validation
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_NewRelicLicenseKey,
					Verified:     false,
					ExtraData: map[string]string{
						"region": "us",
					},
					SecretParts: map[string]string{
						"key":    keyInactive,
						"region": "us",
					},
				},
			},
			wantErr: false,
		},
		{
			name: "not found",
			s:    Scanner{},
			args: args{
				ctx:    context.Background(),
				data:   []byte("You cannot find the secret within"),
				verify: true,
			},
			want:    nil,
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Scanner{}
			got, err := detectors.DetectAndVerify(tt.args.ctx, s, tt.args.verify, tt.args.data)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewRelicLicenseKey.FromData() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			for i := range got {
				if len(got[i].Raw) == 0 {
					t.Fatalf("no raw secret present: \n %+v", got[i])
				}
				got[i].Raw = nil
				if len(got[i].Redacted) == 0 {
					t.Fatalf("no redacted secret present: \n %+v", got[i])
				}
				got[i].Redacted = ""
			}
			if diff := pretty.Compare(got, tt.want); diff != "" {
				t.Errorf("NewRelicLicenseKey.FromData() %s diff: (-got +want)\n%s", tt.name, diff)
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
				_, err := detectors.DetectAndVerify(ctx, s, false, data)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
