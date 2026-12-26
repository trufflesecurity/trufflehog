package iyzico

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Synthetic values. Not real credentials.
const (
	liveAPIKey       = "q7Vh2KdLoWz9Kp4Rm8Tn3Jx6Ld1Fy5Bc"
	liveSecretKey    = "Z3nT8yRw5Qe1Uj6Hs9Gb4Xk7Mc2Pv0Da"
	sandboxAPIKey    = "sandbox-b5Nf8WqYt2Zr7Gc4Jm1Vx9Ks6Hd3PuTa"
	sandboxSecretKey = "sandbox-M4sR9gLp2Tw6Ye1Cb8Kj5Fn7Xh3Qz0Vd"
)

func TestIyzico_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	live := map[string]string{liveAPIKey + liveSecretKey: "live"}
	sandbox := map[string]string{sandboxAPIKey + sandboxSecretKey: "sandbox"}

	tests := []struct {
		name  string
		input string
		want  map[string]string
	}{
		{
			name:  "environment variables",
			input: "IYZIPAY_API_KEY=" + liveAPIKey + "\nIYZIPAY_SECRET_KEY=" + liveSecretKey,
			want:  live,
		},
		{
			name:  "node client",
			input: `const iyzipay = new Iyzipay({ apiKey: '` + sandboxAPIKey + `', secretKey: '` + sandboxSecretKey + `', uri: 'https://sandbox-api.iyzipay.com' });`,
			want:  sandbox,
		},
		{
			name:  "php client",
			input: `$options = new \Iyzipay\Options(); $options->setApiKey("` + liveAPIKey + `"); $options->setSecretKey("` + liveSecretKey + `");`,
			want:  live,
		},
		{
			name:  "json",
			input: `{"iyzico": {"api_key": "` + liveAPIKey + `", "secret_key": "` + liveSecretKey + `"}}`,
			want:  live,
		},
		{
			name: "live and sandbox credentials are not mixed",
			input: "# iyzico\nAPI_KEY=" + liveAPIKey + "\nSECRET_KEY=" + liveSecretKey +
				"\nTEST_API_KEY=" + sandboxAPIKey + "\nTEST_SECRET_KEY=" + sandboxSecretKey,
			want: map[string]string{
				liveAPIKey + liveSecretKey:       "live",
				sandboxAPIKey + sandboxSecretKey: "sandbox",
			},
		},
		{
			name:  "repeated credentials are reported once",
			input: strings.Repeat("IYZICO_API_KEY="+liveAPIKey+"\nIYZICO_SECRET_KEY="+liveSecretKey+"\n", 2),
			want:  live,
		},
		{
			name:  "no provider name",
			input: "API_KEY=" + liveAPIKey + "\nSECRET_KEY=" + liveSecretKey,
		},
		{
			name:  "no secret key",
			input: "IYZICO_API_KEY=" + liveAPIKey,
		},
		{
			name:  "unlabelled values",
			input: "iyzico checksums: " + liveAPIKey + " " + liveSecretKey,
		},
		{
			name:  "keys too short",
			input: "IYZICO_API_KEY=" + liveAPIKey[1:] + "\nIYZICO_SECRET_KEY=" + liveSecretKey[1:],
		},
		{
			name:  "keys too long",
			input: "IYZICO_API_KEY=" + liveAPIKey + "x\nIYZICO_SECRET_KEY=" + liveSecretKey + "x",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				if test.want == nil {
					return
				}
				t.Fatalf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData: %v", err)
			}

			got := make(map[string]string, len(results))
			for _, r := range results {
				if parts := r.SecretParts["api_key"] + r.SecretParts["secret_key"]; parts != string(r.RawV2) {
					t.Errorf("SecretParts = %q, want %q", parts, r.RawV2)
				}
				got[string(r.RawV2)] = r.ExtraData["environment"]
			}
			if len(got) != len(results) {
				t.Errorf("got %d results, %d of them unique", len(results), len(got))
			}
			want := test.want
			if want == nil {
				want = map[string]string{}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want +got)\n%s", diff)
			}
		})
	}
}

func TestIyzico_Verification(t *testing.T) {
	const (
		liveInput    = "IYZICO_API_KEY=" + liveAPIKey + "\nIYZICO_SECRET_KEY=" + liveSecretKey
		sandboxInput = "IYZICO_API_KEY=" + sandboxAPIKey + "\nIYZICO_SECRET_KEY=" + sandboxSecretKey
	)

	tests := []struct {
		name                string
		input               string
		wantURL             string
		status              int
		body                string
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "valid live credentials", input: liveInput, wantURL: liveHost + binCheckPath, status: http.StatusOK, body: `{"status":"success","binNumber":"535805"}`, wantVerified: true},
		{name: "valid sandbox credentials", input: sandboxInput, wantURL: sandboxHost + binCheckPath, status: http.StatusOK, body: `{"status":"success","binNumber":"535805"}`, wantVerified: true},
		{name: "wrong secret key", input: liveInput, wantURL: liveHost + binCheckPath, status: http.StatusOK, body: `{"status":"failure","errorCode":"1000"}`},
		{name: "unknown API key", input: liveInput, wantURL: liveHost + binCheckPath, status: http.StatusOK, body: `{"status":"failure","errorCode":"1001","errorMessage":"api credentials are not found"}`},
		{name: "unknown merchant", input: liveInput, wantURL: liveHost + binCheckPath, status: http.StatusOK, body: `{"status":"failure","errorCode":"1002"}`},
		{name: "rate limited with a numeric code", input: liveInput, wantURL: liveHost + binCheckPath, status: http.StatusOK, body: `{"status":"failure","errorCode":50000}`, wantVerificationErr: true},
		{name: "success body with an error status", input: liveInput, wantURL: liveHost + binCheckPath, status: http.StatusBadGateway, body: `{"status":"success"}`, wantVerificationErr: true},
		{name: "unexpected JSON", input: liveInput, wantURL: liveHost + binCheckPath, status: http.StatusOK, body: `{}`, wantVerificationErr: true},
		{name: "not JSON", input: liveInput, wantURL: liveHost + binCheckPath, status: http.StatusForbidden, body: `<html>Forbidden</html>`, wantVerificationErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodPost || r.URL.String() != test.wantURL {
						t.Errorf("request = %s %s, want POST %s", r.Method, r.URL, test.wantURL)
					}
					return &http.Response{
						Request:    r,
						StatusCode: test.status,
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				},
			}}}
			results, err := s.FromData(context.Background(), true, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData: %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("got %d results, want 1", len(results))
			}
			if results[0].Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", results[0].Verified, test.wantVerified)
			}
			if gotErr := results[0].VerificationError() != nil; gotErr != test.wantVerificationErr {
				t.Errorf("verification error = %v, wantVerificationErr %v", results[0].VerificationError(), test.wantVerificationErr)
			}
		})
	}
}

func TestIyzico_Authorization(t *testing.T) {
	want := "IYZWSv2 YXBpS2V5OmFwaSZyYW5kb21LZXk6MTIzNDU2Nzg5JnNpZ25hdHVyZTpiZjQ5NWY4MGE4ZGQ2NWYwY2Y1NmYzM2QyZDAyZDkxZjM5ODgzMmM3MjJhMWI5MDUxYzUwYWUxYjIwNmM1MWJk"
	if got := authorization("api", "secret", "123456789"); got != want {
		t.Errorf("authorization = %q, want %q", got, want)
	}
}

func TestIyzico_IsFalsePositive(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "live key", token: liveAPIKey, want: false},
		{name: "sandbox key", token: sandboxAPIKey, want: false},
		{name: "placeholder key", token: "sandbox-exampleExampleExampleExample7391", want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _ := Scanner{}.IsFalsePositive(detectors.Result{Raw: []byte(test.token)})
			if got != test.want {
				t.Errorf("IsFalsePositive = %v, want %v", got, test.want)
			}
		})
	}
}
