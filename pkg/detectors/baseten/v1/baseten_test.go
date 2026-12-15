package baseten

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestBaseten_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "typical pattern",
			input: "BASETEN_API_KEY='AbCd1234.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2'",
			want:  []string{"AbCd1234.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2"},
		},
		{
			name:  "pattern inside json",
			input: `{"baseten_api_key": "Zy98Xw76.Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6" }`,
			want:  []string{"Zy98Xw76.Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6"},
		},
		{
			name:  "python client",
			input: `client = baseten.Client(api_key="AbCd1234.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2")`,
			want:  []string{"AbCd1234.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2"},
		},
		{
			name:  "invalid pattern - keyword only after the key",
			input: `curl -H "Authorization: Api-Key AbCd1234.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2" https://api.baseten.co/v1/models`,
			want:  nil,
		},
		{
			name:  "invalid pattern - b10_ prefixed key belongs to v2",
			input: "BASETEN_API_KEY='b10_AbCd1234.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2'",
			want:  nil,
		},
		{
			name:  "invalid pattern - short secret",
			input: "BASETEN_API_KEY='AbCd1234.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0'",
			want:  nil,
		},
		{
			name:  "invalid pattern - short prefix",
			input: "BASETEN_API_KEY='AbCd123.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2'",
			want:  nil,
		},
		{
			name:  "invalid pattern - secret too long",
			input: "BASETEN_API_KEY='AbCd1234.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2H'",
			want:  nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			detectorMatches := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(detectorMatches) == 0 {
				t.Errorf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
				return
			}

			results, err := detectors.DetectAndVerify(context.Background(), d, false, []byte(test.input))
			if err != nil {
				t.Errorf("error = %v", err)
				return
			}

			if len(results) != len(test.want) {
				if len(results) == 0 {
					t.Errorf("did not receive result")
				} else {
					t.Errorf("expected %d results, only received %d", len(test.want), len(results))
				}
				return
			}

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				if len(r.RawV2) > 0 {
					actual[string(r.RawV2)] = struct{}{}
				} else {
					actual[string(r.Raw)] = struct{}{}
				}
			}
			expected := make(map[string]struct{}, len(test.want))
			for _, v := range test.want {
				expected[v] = struct{}{}
			}

			if diff := cmp.Diff(expected, actual); diff != "" {
				t.Errorf("%s diff: (-want +got)\n%s", test.name, diff)
			}
		})
	}
}

func TestBaseten_VerifyMatch(t *testing.T) {
	const token = "AbCd1234.k9Xq2Lm7Np4Rs8Tv1Wy5Za3Bc6De0Fg2"
	const userBody = `{"user_id": "abc123", "email": "dev@example.com", "name": "Dev", "workspace_name": "acme"}`
	errTransport := errors.New("transport failure")

	tests := []struct {
		name          string
		responseCode  int
		responseBody  string
		transportErr  error
		wantVerified  bool
		wantErr       string
		wantExtraData map[string]string
	}{
		{
			name:         "200 OK - verified",
			responseCode: http.StatusOK,
			responseBody: userBody,
			wantVerified: true,
			wantExtraData: map[string]string{
				"user_id":        "abc123",
				"email":          "dev@example.com",
				"name":           "Dev",
				"workspace_name": "acme",
			},
		},
		{name: "200 OK with unparseable body - verified", responseCode: http.StatusOK, responseBody: "not json", wantVerified: true},
		{name: "401 Unauthorized - unverified", responseCode: http.StatusUnauthorized},
		{name: "403 Forbidden - verified", responseCode: http.StatusForbidden, wantVerified: true},
		{name: "429 Too Many Requests - verification error", responseCode: http.StatusTooManyRequests, wantErr: "unexpected HTTP response status 429"},
		{name: "500 Internal Server Error - verification error", responseCode: http.StatusInternalServerError, wantErr: "unexpected HTTP response status 500"},
		{name: "transport failure - verification error", transportErr: errTransport, wantErr: errTransport.Error()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					if req.Method != http.MethodGet {
						t.Errorf("method = %s, want GET", req.Method)
					}
					if got := req.URL.String(); got != "https://api.baseten.co/v1/users/me" {
						t.Errorf("url = %s", got)
					}
					if got := req.Header.Get("Authorization"); got != "Bearer "+token {
						t.Errorf("Authorization = %q", got)
					}
					if tt.transportErr != nil {
						return nil, tt.transportErr
					}
					body := tt.responseBody
					if body == "" {
						body = "{}"
					}
					return &http.Response{
						Request:    req,
						StatusCode: tt.responseCode,
						Body:       io.NopCloser(strings.NewReader(body)),
					}, nil
				},
			}}}

			results, err := detectors.DetectAndVerify(context.Background(), s, true, []byte("BASETEN_API_KEY="+token))
			if err != nil {
				t.Fatalf("FromData error = %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("got %d results, want 1", len(results))
			}
			r := results[0]

			if r.Verified != tt.wantVerified {
				t.Errorf("Verified = %v, want %v", r.Verified, tt.wantVerified)
			}
			verificationErr := r.VerificationError()
			if tt.wantErr == "" {
				if verificationErr != nil {
					t.Errorf("unexpected verification error: %v", verificationErr)
				}
			} else if verificationErr == nil || !strings.Contains(verificationErr.Error(), tt.wantErr) {
				t.Errorf("verification error = %v, want it to contain %q", verificationErr, tt.wantErr)
			}
			if got := r.ExtraData["rotation_guide"]; got != "https://docs.baseten.co/reference/management-api/api-keys/delete-an-api-key" {
				t.Errorf("rotation_guide = %q", got)
			}
			if got := r.ExtraData["version"]; got != "1" {
				t.Errorf("version = %q, want 1", got)
			}
			for k, want := range tt.wantExtraData {
				if got := r.ExtraData[k]; got != want {
					t.Errorf("ExtraData[%s] = %q, want %q", k, got, want)
				}
			}
			if got := r.SecretParts["key"]; got != token {
				t.Errorf("SecretParts[key] = %q, want %q", got, token)
			}
		})
	}
}
