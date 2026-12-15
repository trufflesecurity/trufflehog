//go:build detectors
// +build detectors

package boxoauth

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

func TestBoxOauth_FromChunk(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()
	testSecrets, err := common.GetSecret(ctx, "trufflehog-testing", "detectors5")
	if err != nil {
		t.Fatalf("could not get test secrets from GCP: %s", err)
	}

	id := testSecrets.MustGetField(t, "BOXOAUTH_ID")
	secret := testSecrets.MustGetField(t, "BOXOAUTH_SECRET")
	invalidSecret := testSecrets.MustGetField(t, "BOXOAUTH_INVALID_SECRET")

	// The analyzer test app shares the Box test tenant and comes with a subject
	// ID it is authorized for, which is the only input Box will issue a token
	// for. The detectors5 pair has no subject ID, so it can only ever be unknown.
	analyzerSecrets, err := common.GetSecret(ctx, "trufflehog-testing", "analyzers1")
	if err != nil {
		t.Fatalf("could not get analyzer test secrets from GCP: %s", err)
	}
	subjectClientID := analyzerSecrets.MustGetField(t, "BOX_CLIENT_ID")
	subjectClientSecret := analyzerSecrets.MustGetField(t, "BOX_CLIENT_SECRET")
	subjectID := analyzerSecrets.MustGetField(t, "BOX_SUBJECT_ID")

	unknownResult := detectors.Result{
		DetectorType: detector_typepb.DetectorType_BoxOauth,
		Verified:     false,
		Raw:          []byte(id),
		RawV2:        []byte(id + secret),
		SecretParts: map[string]string{
			"client_id":     id,
			"client_secret": secret,
		},
	}
	unknownResult.SetVerificationError(errUnauthorizedClient)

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
			name: "found, verified with nearby subject ID",
			s:    Scanner{},
			args: args{
				ctx:    context.Background(),
				data:   []byte(fmt.Sprintf("You can find a box id %s with secret %s and enterprise_id %s", subjectClientID, subjectClientSecret, subjectID)),
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_BoxOauth,
					Verified:     true,
					Raw:          []byte(subjectClientID),
					RawV2:        []byte(subjectClientID + subjectClientSecret),
					SecretParts: map[string]string{
						"client_id":     subjectClientID,
						"client_secret": subjectClientSecret,
						"subject_id":    subjectID,
					},
				},
			},
			wantErr: false,
		},
		{
			name: "found, real credentials without subject ID are unknown",
			s:    Scanner{},
			args: args{
				ctx:    context.Background(),
				data:   []byte(fmt.Sprintf("You can find a box id %s with secret %s", id, secret)),
				verify: true,
			},
			want:    []detectors.Result{unknownResult},
			wantErr: false,
		},
		{
			name: "found, unverified",
			s:    Scanner{},
			args: args{
				ctx:    context.Background(),
				data:   []byte(fmt.Sprintf("You can find a box id %s with secret %s", id, invalidSecret)),
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_BoxOauth,
					Verified:     false,
					Raw:          []byte(id),
					RawV2:        []byte(id + invalidSecret),
					SecretParts: map[string]string{
						"client_id":     id,
						"client_secret": invalidSecret,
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
				t.Errorf("BoxOauth.FromData() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			for i := range got {
				if len(got[i].Raw) == 0 {
					t.Fatalf("no raw secret present: \n %+v", got[i])
				}

				if len(got[i].RawV2) == 0 {
					t.Fatalf("no rawV2 secret present: \n %+v", got[i])
				}
			}
			if diff := pretty.Compare(got, tt.want); diff != "" {
				t.Errorf("BoxOauth.FromData() %s diff: (-got +want)\n%s", tt.name, diff)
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
