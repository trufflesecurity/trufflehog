package gitlab

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestGitLabV4_Pattern(t *testing.T) {
	d := Scanner{}
	d.SetCloudEndpoint("https://gitlab.com")
	d.UseCloudEndpoint(true)
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "deploy token",
			input: `deploy_token = "gldt-Ab3dEf6hIj9kLm2nOp5q"`,
			want:  []string{"gldt-Ab3dEf6hIj9kLm2nOp5qhttps://gitlab.com"},
		},
		{
			name:  "runner token",
			input: `token = "glrt-Ab3dEf6hIj9kLm2nOp5q"`,
			want:  []string{"glrt-Ab3dEf6hIj9kLm2nOp5qhttps://gitlab.com"},
		},
		{
			name:  "runner token created via registration token",
			input: `token = "glrtr-Ab3dEf6hIj9kLm2nOp5q"`,
			want:  []string{"glrtr-Ab3dEf6hIj9kLm2nOp5qhttps://gitlab.com"},
		},
		{
			name:  "routable runner token",
			input: `token = "glrt-t1_Ab3dEf6hIj9kLm2nOp5qRs7tUvWxYz0123456789.01.1203abcde"`,
			want:  []string{"glrt-t1_Ab3dEf6hIj9kLm2nOp5qRs7tUvWxYz0123456789.01.1203abcdehttps://gitlab.com"},
		},
		{
			name:  "CI job token",
			input: `CI_JOB_TOKEN=glcbt-Qw2eRt5yUi8oP1aSd4fG`,
			want:  []string{"glcbt-Qw2eRt5yUi8oP1aSd4fGhttps://gitlab.com"},
		},
		{
			name:  "CI job token with partition id",
			input: `CI_JOB_TOKEN=` + "glcbt-" + "a1b2c" + "_" + "Qw2eRt5yUi8oP1aSd4fG",
			want:  []string{"glcbt-" + "a1b2c" + "_" + "Qw2eRt5yUi8oP1aSd4fG" + "https://gitlab.com"},
		},
		{
			name:  "personal access token is not a v4 secret",
			input: `gitlab_secret = "glpat-W6fYSu70dPEo5w_SwbHWgQ"`,
			want:  nil,
		},
		{
			name:  "low-entropy placeholder",
			input: `deploy_token = "gldt-xxxxxxxxxxxxxxxxxxxx"`,
			want:  nil,
		},
		{
			name:  "short body is not a token",
			input: `deploy_token = "gldt-Ab3dEf6hIj9k"`,
			want:  nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(test.want) > 0 && len(matchedDetectors) == 0 {
				t.Errorf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
				return
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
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

func TestGitLabV4_Verify(t *testing.T) {
	runnerToken := "glrt-Ab3dEf6hIj9kLm2nOp5q"
	deployToken := "gldt-Ab3dEf6hIj9kLm2nOp5q"
	jobToken := "glcbt-Qw2eRt5yUi8oP1aSd4fG"

	tests := []struct {
		name          string
		token         string
		status        int
		body          string
		wantVerified  bool
		wantVerifErr  bool
		wantTokenType string
	}{
		{
			name:          "runner token verified",
			token:         runnerToken,
			status:        http.StatusOK,
			body:          `{"id":12345,"token":"glrt-Ab3dEf6hIj9kLm2nOp5q","token_expires_at":"2027-01-15T10:00:00.000Z"}`,
			wantVerified:  true,
			wantTokenType: "runner_token",
		},
		{
			name:          "runner token invalid",
			token:         runnerToken,
			status:        http.StatusForbidden,
			body:          `{"message":"403 Forbidden"}`,
			wantVerified:  false,
			wantTokenType: "runner_token",
		},
		{
			name:          "runner token unexpected status",
			token:         runnerToken,
			status:        http.StatusInternalServerError,
			body:          ``,
			wantVerified:  false,
			wantVerifErr:  true,
			wantTokenType: "runner_token",
		},
		{
			name:          "deploy token has no verification path",
			token:         deployToken,
			status:        http.StatusOK,
			body:          `{}`,
			wantVerified:  false,
			wantTokenType: "deploy_token",
		},
		{
			name:          "CI job token has no verification path",
			token:         jobToken,
			status:        http.StatusOK,
			body:          `{}`,
			wantVerified:  false,
			wantTokenType: "ci_job_token",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var gotMethod, gotPath, gotContentType, gotBody string
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.RequestURI()
				gotContentType = r.Header.Get("Content-Type")
				bodyBytes, _ := io.ReadAll(r.Body)
				gotBody = string(bodyBytes)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer ts.Close()

			s := Scanner{}
			s.SetCloudEndpoint(ts.URL)
			s.UseCloudEndpoint(true)

			results, err := s.FromData(context.Background(), true, []byte("token = \""+test.token+"\""))
			if err != nil {
				t.Fatalf("FromData error: %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("expected 1 result, got %d", len(results))
			}
			got := results[0]
			if got.Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", got.Verified, test.wantVerified)
			}
			if (got.VerificationError() != nil) != test.wantVerifErr {
				t.Errorf("verification error = %v, want error %v", got.VerificationError(), test.wantVerifErr)
			}
			if got.ExtraData["token_type"] != test.wantTokenType {
				t.Errorf("token_type = %q, want %q", got.ExtraData["token_type"], test.wantTokenType)
			}
			if got.ExtraData["version"] != "4" {
				t.Errorf("version = %q, want \"4\"", got.ExtraData["version"])
			}

			if test.wantTokenType == "runner_token" {
				if gotMethod != http.MethodPost {
					t.Errorf("verify method = %s, want POST", gotMethod)
				}
				if gotPath != "/api/v4/runners/verify" {
					t.Errorf("verify path = %s, want /api/v4/runners/verify", gotPath)
				}
				if !strings.Contains(gotContentType, "application/x-www-form-urlencoded") {
					t.Errorf("verify content type = %s", gotContentType)
				}
				if !strings.Contains(gotBody, "token="+test.token) {
					t.Errorf("verify body = %s, want token field", gotBody)
				}
				if !strings.Contains(gotBody, "system_id=") {
					t.Errorf("verify body = %s, want system_id field", gotBody)
				}
			}

			if test.wantVerified && got.ExtraData["token_expires_at"] != "2027-01-15T10:00:00.000Z" {
				t.Errorf("token_expires_at = %q", got.ExtraData["token_expires_at"])
			}
		})
	}
}

func TestGitLabV4_TokenTypes(t *testing.T) {
	for token, want := range map[string]string{
		"gldt-Ab3dEf6hIj9kLm2nOp5q":                                     "deploy_token",
		"glrt-Ab3dEf6hIj9kLm2nOp5q":                                     "runner_token",
		"glrtr-Ab3dEf6hIj9kLm2nOp5q":                                    "runner_token",
		"glrt-t1_Ab3dEf6hIj9kLm2nOp5qRs7tUvWxYz0123456789.01.1203abcde": "runner_token",
		"glcbt-Qw2eRt5yUi8oP1aSd4fG":                                    "ci_job_token",
		"glcbt-" + "a1b2c" + "_" + "Qw2eRt5yUi8oP1aSd4fG":               "ci_job_token",
	} {
		if got := tokenType(token); got != want {
			t.Errorf("tokenType(%s) = %q, want %q", token, got, want)
		}
	}
}
