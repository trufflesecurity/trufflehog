//go:build detectors
// +build detectors

package duo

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

func TestDuo_FromChunk(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	testSecrets, err := common.GetSecret(ctx, "trufflehog-testing", "detectors6")
	if err != nil {
		t.Fatalf("could not get test secrets from GCP: %s", err)
	}

	host := testSecrets.MustGetField(t, "DUO_APIHOST")
	ikey := testSecrets.MustGetField(t, "DUO_AUTH_IKEY")
	skey := testSecrets.MustGetField(t, "DUO_AUTH_SKEY")
	inactiveSKey := "CWZZCIOF2aEHdx2PfexiNC3Bedai2axLMC3C2IFe"

	type args struct {
		ctx    context.Context
		data   []byte
		verify bool
	}

	tests := []struct {
		name                string
		s                   Scanner
		args                args
		want                []detectors.Result
		wantErr             bool
		wantVerificationErr bool
	}{
		{
			name: "found, verified",
			s:    Scanner{},
			args: args{
				ctx: context.Background(),
				data: fmt.Appendf(
					[]byte{},
					"Using DUO_APIHOST=%s DUO_IKEY=%s DUO_SKEY=%s",
					host, ikey, skey,
				),
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_Duo,
					Verified:     true,
					Raw:          []byte(ikey),
					RawV2:        []byte(fmt.Sprintf("%s:%s:%s", host, ikey, skey)),
				},
			},
		},
		{
			name: "found, real secrets, verification error due to timeout",
			s:    Scanner{client: common.SaneHttpClientTimeOut(1 * time.Microsecond)},
			args: args{
				ctx: context.Background(),
				data: fmt.Appendf(
					[]byte{},
					"DUO_APIHOST=%s DUO_IKEY=%s DUO_SKEY=%s",
					host, ikey, skey,
				),
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_Duo,
					Verified:     false,
					Raw:          []byte(ikey),
					RawV2:        []byte(fmt.Sprintf("%s:%s:%s", host, ikey, skey)),
				},
			},
			wantVerificationErr: true,
		},
		{
			name: "found, real secrets, verification error due to unexpected api surface",
			s:    Scanner{client: common.ConstantResponseHttpClient(500, "{}")},
			args: args{
				ctx: context.Background(),
				data: fmt.Appendf(
					[]byte{},
					"DUO_APIHOST=%s DUO_IKEY=%s DUO_SKEY=%s",
					host, ikey, skey,
				),
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_Duo,
					Verified:     false,
					Raw:          []byte(ikey),
					RawV2:        []byte(fmt.Sprintf("%s:%s:%s", host, ikey, skey)),
				},
			},
			wantVerificationErr: true,
		},
		{
			name: "found, unverified (inactive secret)",
			s:    Scanner{},
			args: args{
				ctx: context.Background(),
				data: fmt.Appendf(
					[]byte{},
					"DUO_APIHOST=%s DUO_IKEY=%s DUO_SKEY=%s",
					host, ikey, inactiveSKey,
				),
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_Duo,
					Verified:     false,
					Raw:          []byte(ikey),
					RawV2:        []byte(fmt.Sprintf("%s:%s:%s", host, ikey, inactiveSKey)),
				},
			},
		},
		{
			name: "not found",
			s:    Scanner{},
			args: args{
				ctx:    context.Background(),
				data:   []byte("no duo credentials here"),
				verify: true,
			},
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := detectors.DetectAndVerify(tt.args.ctx, tt.s, tt.args.verify, tt.args.data)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Duo.FromData() error = %v, wantErr %v", err, tt.wantErr)
			}

			for i := range got {
				if len(got[i].Raw) == 0 {
					t.Fatal("no raw secret present")
				}
				if (got[i].VerificationError() != nil) != tt.wantVerificationErr {
					t.Fatalf(
						"wantVerificationError=%v, verificationError=%v",
						tt.wantVerificationErr,
						got[i].VerificationError(),
					)
				}
			}

			ignoreOpts := cmpopts.IgnoreFields(
				detectors.Result{},
				"ExtraData",
				"SecretParts",
				"verificationError",
				"primarySecret",
				"chunkOffset",
				"chunkOffsetSet",
			)

			if diff := cmp.Diff(got, tt.want, ignoreOpts, cmpopts.IgnoreUnexported(detectors.Result{})); diff != "" {
				t.Errorf("Duo.FromData() %s diff: (-got +want)\n%s", tt.name, diff)
			}
		})
	}
}

func TestDuo_FromChunk_AdminAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	testSecrets, err := common.GetSecret(ctx, "trufflehog-testing", "detectors6")
	if err != nil {
		t.Fatalf("could not get test secrets from GCP: %s", err)
	}

	// Auth API credentials
	host := testSecrets.MustGetField(t, "DUO_APIHOST")
	inactiveSKey := "CWZZCIOF2aEHdx2PfexiNC3Bedai2axLMC3C2IFe"
	inactiveIKey := "DIBJ9FGFZDD8BQKF6PN1"

	// Admin API credentials
	adminIKey := testSecrets.MustGetField(t, "DUO_ADMIN_IKEY")
	adminSKey := testSecrets.MustGetField(t, "DUO_ADMIN_SKEY")

	type args struct {
		ctx    context.Context
		data   []byte
		verify bool
	}

	tests := []struct {
		name                string
		s                   Scanner
		args                args
		want                []detectors.Result
		wantErr             bool
		wantVerificationErr bool
	}{
		{
			// Duo answers this integration with 403 from both APIs, the same responses it
			// gives for a bogus secret key, so the credentials cannot be confirmed either way.
			name: "admin key, indeterminate (403 from both APIs)",
			s:    Scanner{},
			args: args{
				ctx: context.Background(),
				data: fmt.Appendf(
					[]byte{},
					"Using DUO_APIHOST=%s DUO_IKEY=%s DUO_SKEY=%s",
					host, adminIKey, adminSKey,
				),
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_Duo,
					Verified:     false,
					Raw:          []byte(adminIKey),
					RawV2:        []byte(fmt.Sprintf("%s:%s:%s", host, adminIKey, adminSKey)),
					ExtraData: map[string]string{
						"application": "Admin API",
					},
				},
			},
			wantVerificationErr: true,
		},
		{
			name: "admin key, unverified (invalid secret)",
			s:    Scanner{},
			args: args{
				ctx: context.Background(),
				data: fmt.Appendf(
					[]byte{},
					"Using DUO_APIHOST=%s DUO_IKEY=%s DUO_SKEY=%s",
					host, inactiveIKey, inactiveSKey,
				),
				verify: true,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_Duo,
					Verified:     false,
					Raw:          []byte(inactiveIKey),
					RawV2:        []byte(fmt.Sprintf("%s:%s:%s", host, inactiveIKey, inactiveSKey)),
					ExtraData: map[string]string{
						"application": "Admin API",
					},
				},
			},
			wantVerificationErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := detectors.DetectAndVerify(tt.args.ctx, tt.s, tt.args.verify, tt.args.data)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Duo.FromData() error = %v, wantErr %v", err, tt.wantErr)
			}

			for i := range got {
				if len(got[i].Raw) == 0 {
					t.Fatal("no raw secret present")
				}
				if (got[i].VerificationError() != nil) != tt.wantVerificationErr {
					t.Fatalf(
						"wantVerificationError=%v, verificationError=%v",
						tt.wantVerificationErr,
						got[i].VerificationError(),
					)
				}
			}

			ignoreOpts := cmpopts.IgnoreFields(
				detectors.Result{},
				"SecretParts",
				"verificationError",
				"primarySecret",
				"chunkOffset",
				"chunkOffsetSet",
			)

			if diff := cmp.Diff(got, tt.want, ignoreOpts, cmpopts.IgnoreUnexported(detectors.Result{})); diff != "" {
				t.Errorf("Duo.FromData() %s diff: (-got +want)\n%s", tt.name, diff)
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
