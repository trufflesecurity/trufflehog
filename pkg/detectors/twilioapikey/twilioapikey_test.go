package twilioapikey

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

var (
	validAPIKey   = "SKbddcfb88fake8f7c4d9aefake7de1fc5"
	invalidAPIKey = "SK_bddcfb88fake8f7c4d9aefake7de1fc"
	validSecret   = "k7JXtY3WBtUqthisisfakeZDqVcjZxYI"
	invalidSecret = "k6JXtY3WBtU$thisisfakeZDqVcjZxYI"
	keyword       = "twilio"
)

func newTestScanner(client *http.Client) Scanner {
	s := Scanner{client: client}
	s.SetCloudEndpoint(s.CloudEndpoint())
	s.UseCloudEndpoint(true)
	return s
}

func TestTwilioAPIKey_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "valid pattern - with keyword twilio",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n", keyword, validAPIKey, keyword, validSecret),
			want:  []string{validAPIKey + validSecret},
		},
		{
			name:  "invalid pattern",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n", keyword, invalidAPIKey, keyword, invalidSecret),
			want:  []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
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

func TestTwilioAPIKey_SecretRedacted(t *testing.T) {
	d := Scanner{}

	results, err := detectors.DetectAndVerify(
		context.Background(),
		d,
		false,
		[]byte(fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n", keyword, validAPIKey, keyword, validSecret)))
	if err != nil {
		t.Errorf("error = %v", err)
		return
	}

	if len(results) == 0 {
		t.Errorf("did not receive result")
	}

	if results[0].Redacted != validSecret[:5]+"..." {
		t.Errorf("expected redacted secret to be '%s', got '%s'", validSecret[:5]+"...", results[0].Redacted)
	}
}

type errorTransport struct{ err error }

func (t errorTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, t.err }

func TestTwilioAPIKey_VerificationDeterminacy(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))

	tests := []struct {
		name                string
		client              *http.Client
		wantVerified        bool
		wantVerificationErr bool
	}{
		{
			name:                "authenticated rejection is determinate",
			client:              common.ConstantResponseHttpClient(http.StatusUnauthorized, ""),
			wantVerified:        false,
			wantVerificationErr: false,
		},
		{
			name:                "forbidden_rejection_is_determinate",
			client:              common.ConstantResponseHttpClient(http.StatusForbidden, ""),
			wantVerified:        false,
			wantVerificationErr: false,
		},
		{
			name:                "success is determinate",
			client:              common.ConstantResponseHttpClient(http.StatusOK, `{"services":[{"friendly_name":"n","sid":"s","account_sid":"a"}]}`),
			wantVerified:        true,
			wantVerificationErr: false,
		},
		{
			name:                "rate limit is indeterminate",
			client:              common.ConstantResponseHttpClient(http.StatusTooManyRequests, ""),
			wantVerified:        false,
			wantVerificationErr: true,
		},
		{
			name:                "connection reset is indeterminate",
			client:              &http.Client{Transport: errorTransport{err: errors.New("read: connection reset by peer")}},
			wantVerified:        false,
			wantVerificationErr: true,
		},
		{
			name:                "timeout is indeterminate",
			client:              &http.Client{Transport: errorTransport{err: context.DeadlineExceeded}},
			wantVerified:        false,
			wantVerificationErr: true,
		},
		{
			name:                "server error is indeterminate",
			client:              common.ConstantResponseHttpClient(http.StatusInternalServerError, "{}"),
			wantVerified:        false,
			wantVerificationErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			results, err := detectors.DetectAndVerify(context.Background(), newTestScanner(test.client), true, data)
			if err != nil {
				t.Fatalf("FromData() error = %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("expected 1 result, got %d", len(results))
			}

			got := results[0]
			if got.Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", got.Verified, test.wantVerified)
			}
			if (got.VerificationError() != nil) != test.wantVerificationErr {
				t.Errorf("VerificationError() = %v, want error presence %v",
					got.VerificationError(), test.wantVerificationErr)
			}
			if e := got.VerificationError(); e != nil && strings.Contains(e.Error(), validSecret) {
				t.Errorf("verification error leaks the credential: %v", e)
			}
		})
	}
}

func TestTwilioAPIKey_Verification_HappyPath(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))
	mockBody := `{"services":[{"friendly_name":"Production Service","sid":"VA123","account_sid":"AC123"}]}`

	client := common.ConstantResponseHttpClient(http.StatusOK, mockBody)
	results, err := detectors.DetectAndVerify(context.Background(), newTestScanner(client), true, data)
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	got := results[0]
	if !got.Verified {
		t.Errorf("Verified = %v, want true", got.Verified)
	}
	if got.VerificationError() != nil {
		t.Errorf("VerificationError() = %v, want nil", got.VerificationError())
	}
	if got.ExtraData["account_sid"] != "AC123" {
		t.Errorf("ExtraData[account_sid] = %q, want 'AC123'", got.ExtraData["account_sid"])
	}
	if got.ExtraData["friendly_name"] != "Production Service" {
		t.Errorf("ExtraData[friendly_name] = %q, want 'Production Service'", got.ExtraData["friendly_name"])
	}
}

func TestTwilioAPIKey_CloudEndpoint_ReturnsFullURI(t *testing.T) {
	want := "https://verify.twilio.com/v2/Services"
	got := Scanner{}.CloudEndpoint()
	if got != want {
		t.Errorf("Scanner{}.CloudEndpoint() = %q, want %q", got, want)
	}
}

func TestTwilioAPIKey_DefaultVerification_HitsFullURI(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))
	var requestedURL string
	client := &http.Client{
		Transport: common.FakeTransport{
			CreateResponse: func(req *http.Request) (*http.Response, error) {
				requestedURL = req.URL.String()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"services":[]}`)),
				}, nil
			},
		},
	}

	s := newTestScanner(client)
	results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 || !results[0].Verified {
		t.Fatalf("expected verified result, got %+v", results)
	}

	wantURL := "https://verify.twilio.com/v2/Services"
	if requestedURL != wantURL {
		t.Errorf("requestedURL = %q, want %q", requestedURL, wantURL)
	}
}

func TestTwilioAPIKey_CustomEndpoint_ExactURIPreserved(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))
	var requestedURL string
	client := &http.Client{
		Transport: common.FakeTransport{
			CreateResponse: func(req *http.Request) (*http.Response, error) {
				requestedURL = req.URL.String()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"services":[]}`)),
				}, nil
			},
		},
	}

	s := Scanner{client: client}
	err := s.SetConfiguredEndpoints("https://authproxy.corp.internal/v2/Services")
	if err != nil {
		t.Fatalf("SetConfiguredEndpoints error = %v", err)
	}

	results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 || !results[0].Verified {
		t.Fatalf("expected verified result, got %+v", results)
	}

	wantURL := "https://authproxy.corp.internal/v2/Services"
	if requestedURL != wantURL {
		t.Errorf("requestedURL = %q, want %q", requestedURL, wantURL)
	}
}

func TestTwilioAPIKey_CustomEndpoint_CustomPathPreserved(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))
	var requestedURL string
	client := &http.Client{
		Transport: common.FakeTransport{
			CreateResponse: func(req *http.Request) (*http.Response, error) {
				requestedURL = req.URL.String()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"services":[]}`)),
				}, nil
			},
		},
	}

	s := Scanner{client: client}
	err := s.SetConfiguredEndpoints("https://mock-verifier.internal/api/verify")
	if err != nil {
		t.Fatalf("SetConfiguredEndpoints error = %v", err)
	}

	results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 || !results[0].Verified {
		t.Fatalf("expected verified result, got %+v", results)
	}

	wantURL := "https://mock-verifier.internal/api/verify"
	if requestedURL != wantURL {
		t.Errorf("requestedURL = %q, want %q", requestedURL, wantURL)
	}
}

func TestTwilioAPIKey_CustomEndpoint_MissingPathHitsRoot(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))

	var requestedURL string
	client := &http.Client{
		Transport: common.FakeTransport{
			CreateResponse: func(req *http.Request) (*http.Response, error) {
				requestedURL = req.URL.String()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"services":[]}`)),
				}, nil
			},
		},
	}

	s := Scanner{client: client}
	err := s.SetConfiguredEndpoints("https://authproxy.corp.internal")
	if err != nil {
		t.Fatalf("SetConfiguredEndpoints error = %v", err)
	}

	results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 || !results[0].Verified {
		t.Fatalf("expected verified result, got %+v", results)
	}

	if requestedURL != "https://authproxy.corp.internal" && requestedURL != "https://authproxy.corp.internal/" {
		t.Errorf("requestedURL = %q, want https://authproxy.corp.internal or https://authproxy.corp.internal/", requestedURL)
	}
}

func TestTwilioAPIKey_EndpointCustomization(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))

	t.Run("default_cloud_endpoint", func(t *testing.T) {
		var requestedURL string
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					requestedURL = req.URL.String()
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"services":[]}`)),
					}, nil
				},
			},
		}

		s := newTestScanner(client)
		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 || !results[0].Verified {
			t.Fatalf("expected verified result, got %+v", results)
		}

		wantURL := "https://verify.twilio.com/v2/Services"
		if requestedURL != wantURL {
			t.Errorf("requestedURL = %q, want %q", requestedURL, wantURL)
		}
	})

	t.Run("configured_custom_endpoint_exact_uri_preserved", func(t *testing.T) {
		var requestedURL string
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					requestedURL = req.URL.String()
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"services":[]}`)),
					}, nil
				},
			},
		}

		s := Scanner{client: client}
		err := s.SetConfiguredEndpoints("https://authproxy.corp.internal/v2/Services")
		if err != nil {
			t.Fatalf("SetConfiguredEndpoints error = %v", err)
		}

		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 || !results[0].Verified {
			t.Fatalf("expected verified result, got %+v", results)
		}

		wantURL := "https://authproxy.corp.internal/v2/Services"
		if requestedURL != wantURL {
			t.Errorf("requestedURL = %q, want %q", requestedURL, wantURL)
		}
	})

	t.Run("multi_endpoint_first_fails_then_succeeds_clears_error", func(t *testing.T) {
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					if strings.Contains(req.URL.Host, "fail-proxy") {
						return &http.Response{
							StatusCode: http.StatusInternalServerError,
							Body:       io.NopCloser(strings.NewReader("server error")),
						}, nil
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"services":[]}`)),
					}, nil
				},
			},
		}

		s := Scanner{client: client}
		err := s.SetConfiguredEndpoints("https://fail-proxy.internal.net/v2/Services", "https://success-proxy.internal.net/v2/Services")
		if err != nil {
			t.Fatalf("SetConfiguredEndpoints error = %v", err)
		}

		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 || !results[0].Verified {
			t.Fatalf("expected verified result, got %+v", results)
		}
		if results[0].VerificationError() != nil {
			t.Errorf("VerificationError() = %v, want nil on successful subsequent endpoint", results[0].VerificationError())
		}
	})

	t.Run("configured_custom_endpoint_with_custom_path_preserved", func(t *testing.T) {
		var requestedURL string
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					requestedURL = req.URL.String()
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"services":[]}`)),
					}, nil
				},
			},
		}

		s := Scanner{client: client}
		err := s.SetConfiguredEndpoints("https://mock-verifier.internal/api/verify")
		if err != nil {
			t.Fatalf("SetConfiguredEndpoints error = %v", err)
		}

		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 || !results[0].Verified {
			t.Fatalf("expected verified result, got %+v", results)
		}

		wantURL := "https://mock-verifier.internal/api/verify"
		if requestedURL != wantURL {
			t.Errorf("requestedURL = %q, want %q", requestedURL, wantURL)
		}
	})

	t.Run("configured_custom_endpoint_targeting_core_accounts_json_api", func(t *testing.T) {
		var requestedURL string
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					requestedURL = req.URL.String()
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"accounts":[{"sid":"AC12345678901234567890123456789012","friendly_name":"Main Account","status":"active","type":"Full"}]}`)),
					}, nil
				},
			},
		}

		s := Scanner{client: client}
		err := s.SetConfiguredEndpoints("https://api.twilio.com/2010-04-01/Accounts.json")
		if err != nil {
			t.Fatalf("SetConfiguredEndpoints error = %v", err)
		}

		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 || !results[0].Verified {
			t.Fatalf("expected verified result, got %+v", results)
		}

		wantURL := "https://api.twilio.com/2010-04-01/Accounts.json"
		if requestedURL != wantURL {
			t.Errorf("requestedURL = %q, want %q", requestedURL, wantURL)
		}

		if results[0].ExtraData["account_sid"] != "AC12345678901234567890123456789012" {
			t.Errorf("account_sid = %q, want AC12345678901234567890123456789012", results[0].ExtraData["account_sid"])
		}
		if results[0].ExtraData["friendly_name"] != "Main Account" {
			t.Errorf("friendly_name = %q, want Main Account", results[0].ExtraData["friendly_name"])
		}
		if results[0].ExtraData["status"] != "active" {
			t.Errorf("status = %q, want active", results[0].ExtraData["status"])
		}
		if results[0].ExtraData["type"] != "Full" {
			t.Errorf("type = %q, want Full", results[0].ExtraData["type"])
		}
	})

	t.Run("configured_custom_endpoint_targeting_accounts_json_prefers_main_active_account_over_closed_subaccount", func(t *testing.T) {
		mockAccountsJSON := `{
			"accounts": [
				{
					"sid": "ACsubaccount000000000000000000000",
					"owner_account_sid": "ACmainaccount00000000000000000000",
					"friendly_name": "Closed Subaccount",
					"status": "closed",
					"type": "Full"
				},
				{
					"sid": "ACmainaccount00000000000000000000",
					"owner_account_sid": "ACmainaccount00000000000000000000",
					"friendly_name": "Primary Active Account",
					"status": "active",
					"type": "Full"
				}
			]
		}`
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(mockAccountsJSON)),
					}, nil
				},
			},
		}

		s := Scanner{client: client}
		err := s.SetConfiguredEndpoints("https://api.twilio.com/2010-04-01/Accounts.json")
		if err != nil {
			t.Fatalf("SetConfiguredEndpoints error = %v", err)
		}

		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 || !results[0].Verified {
			t.Fatalf("expected verified result for active main account, got %+v", results)
		}
		if results[0].ExtraData["account_sid"] != "ACmainaccount00000000000000000000" {
			t.Errorf("account_sid = %q, want ACmainaccount00000000000000000000", results[0].ExtraData["account_sid"])
		}
		if results[0].ExtraData["friendly_name"] != "Primary Active Account" {
			t.Errorf("friendly_name = %q, want Primary Active Account", results[0].ExtraData["friendly_name"])
		}
		if results[0].ExtraData["status"] != "active" {
			t.Errorf("status = %q, want active", results[0].ExtraData["status"])
		}
	})

	t.Run("configured_custom_endpoint_with_trailing_slash_on_custom_path", func(t *testing.T) {
		var requestedURL string
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					requestedURL = req.URL.String()
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"services":[]}`)),
					}, nil
				},
			},
		}

		s := Scanner{client: client}
		err := s.SetConfiguredEndpoints("https://mock-verifier.internal/api/verify/")
		if err != nil {
			t.Fatalf("SetConfiguredEndpoints error = %v", err)
		}

		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 || !results[0].Verified {
			t.Fatalf("expected verified result, got %+v", results)
		}

		if !strings.HasPrefix(requestedURL, "https://mock-verifier.internal/api/verify") {
			t.Errorf("requestedURL = %q, want prefix https://mock-verifier.internal/api/verify", requestedURL)
		}
	})

	t.Run("response_body_read_error_returns_verification_error", func(t *testing.T) {
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(&errReader{err: errors.New("read error: connection reset")}),
					}, nil
				},
			},
		}

		s := newTestScanner(client)
		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 {
			t.Fatalf("expected 1 result, got %d", len(results))
		}
		if results[0].Verified {
			t.Errorf("Verified = true, want false when response body read fails")
		}
		if results[0].VerificationError() == nil {
			t.Errorf("VerificationError() = nil, want non-nil on read error")
		}
	})

	t.Run("generic_200_ok_without_twilio_payload_returns_unverified", func(t *testing.T) {
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"status":"ok","message":"Welcome to Auth Proxy Portal"}`)),
					}, nil
				},
			},
		}

		s := Scanner{client: client}
		err := s.SetConfiguredEndpoints("https://proxy.internal/")
		if err != nil {
			t.Fatalf("SetConfiguredEndpoints error = %v", err)
		}

		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 {
			t.Fatalf("expected 1 result, got %d", len(results))
		}
		if results[0].Verified {
			t.Errorf("Verified = true, want false on generic non-Twilio 200 OK response")
		}
	})

	t.Run("custom_endpoint_with_userinfo_verifies_without_error", func(t *testing.T) {
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"services":[{"friendly_name":"Test","account_sid":"AC12345"}]}`)),
					}, nil
				},
			},
		}

		s := Scanner{client: client}
		err := s.SetConfiguredEndpoints("https://user:secret123@authproxy.corp.internal")
		if err != nil {
			t.Fatalf("SetConfiguredEndpoints error = %v", err)
		}

		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 || !results[0].Verified {
			t.Fatalf("expected verified result, got %+v", results)
		}
	})

	t.Run("use_cloud_endpoint_false_skips_verification_without_outbound_network_requests", func(t *testing.T) {
		var requestCount int
		client := &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					requestCount++
					return nil, errors.New("outbound network call made when cloud disabled")
				},
			},
		}

		s := Scanner{client: client}
		s.SetCloudEndpoint(s.CloudEndpoint())
		s.UseCloudEndpoint(false)

		results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
		if err != nil {
			t.Fatalf("FromData() error = %v", err)
		}
		if len(results) != 1 {
			t.Fatalf("expected 1 result, got %d", len(results))
		}
		if results[0].Verified {
			t.Errorf("Verified = true, want false when cloud endpoint is disabled")
		}
		if requestCount != 0 {
			t.Errorf("requestCount = %d, want 0 network calls when cloud endpoint is disabled", requestCount)
		}
	})
}

func TestTwilioAPIKey_Verification_ClosedAccount_AccountsList(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))
	mockBody := `{"accounts":[{"sid":"AC12345678901234567890123456789012","friendly_name":"Old Account","status":"closed","type":"Full"}]}`

	client := common.ConstantResponseHttpClient(http.StatusOK, mockBody)
	s := Scanner{client: client}
	err := s.SetConfiguredEndpoints("https://api.twilio.com/2010-04-01/Accounts.json")
	if err != nil {
		t.Fatalf("SetConfiguredEndpoints error = %v", err)
	}

	results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	got := results[0]
	if got.Verified {
		t.Errorf("Verified = %v, want false for closed account", got.Verified)
	}
	if got.VerificationError() != nil {
		t.Errorf("VerificationError() = %v, want nil", got.VerificationError())
	}
	if got.ExtraData["account_sid"] != "AC12345678901234567890123456789012" {
		t.Errorf("account_sid = %q, want 'AC12345678901234567890123456789012'", got.ExtraData["account_sid"])
	}
	if got.ExtraData["status"] != "closed" {
		t.Errorf("status = %q, want 'closed'", got.ExtraData["status"])
	}
	if got.ExtraData["friendly_name"] != "Old Account" {
		t.Errorf("friendly_name = %q, want 'Old Account'", got.ExtraData["friendly_name"])
	}
}

func TestTwilioAPIKey_Verification_ClosedAccount_SingleAccount(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))
	mockBody := `{"sid":"AC12345678901234567890123456789012","friendly_name":"Closed Single Account","status":"closed","type":"Full"}`

	client := common.ConstantResponseHttpClient(http.StatusOK, mockBody)
	s := Scanner{client: client}
	err := s.SetConfiguredEndpoints("https://api.twilio.com/2010-04-01/Accounts/AC12345678901234567890123456789012.json")
	if err != nil {
		t.Fatalf("SetConfiguredEndpoints error = %v", err)
	}

	results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	got := results[0]
	if got.Verified {
		t.Errorf("Verified = %v, want false for closed single account", got.Verified)
	}
	if got.VerificationError() != nil {
		t.Errorf("VerificationError() = %v, want nil", got.VerificationError())
	}
	if got.ExtraData["account_sid"] != "AC12345678901234567890123456789012" {
		t.Errorf("account_sid = %q, want 'AC12345678901234567890123456789012'", got.ExtraData["account_sid"])
	}
	if got.ExtraData["status"] != "closed" {
		t.Errorf("status = %q, want 'closed'", got.ExtraData["status"])
	}
}

func TestTwilioAPIKey_Verification_SuspendedAccount(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))
	mockBody := `{"accounts":[{"sid":"AC12345678901234567890123456789012","friendly_name":"Suspended Account","status":"suspended","type":"Full"}]}`

	client := common.ConstantResponseHttpClient(http.StatusOK, mockBody)
	s := Scanner{client: client}
	err := s.SetConfiguredEndpoints("https://api.twilio.com/2010-04-01/Accounts.json")
	if err != nil {
		t.Fatalf("SetConfiguredEndpoints error = %v", err)
	}

	results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	got := results[0]
	if !got.Verified {
		t.Errorf("Verified = %v, want true for suspended account", got.Verified)
	}
	if got.VerificationError() != nil {
		t.Errorf("VerificationError() = %v, want nil", got.VerificationError())
	}
	if got.ExtraData["status"] != "suspended" {
		t.Errorf("status = %q, want 'suspended'", got.ExtraData["status"])
	}
}

func TestTwilioAPIKey_Verification_ClosedAccount_CaseInsensitive(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))
	mockBody := `{"sid":"AC12345678901234567890123456789012","status":"CLOSED"}`

	client := common.ConstantResponseHttpClient(http.StatusOK, mockBody)
	s := Scanner{client: client}
	err := s.SetConfiguredEndpoints("https://api.twilio.com/2010-04-01/Accounts/AC12345678901234567890123456789012.json")
	if err != nil {
		t.Fatalf("SetConfiguredEndpoints error = %v", err)
	}

	results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Verified {
		t.Errorf("Verified = %v, want false for status 'CLOSED'", results[0].Verified)
	}
	if results[0].VerificationError() != nil {
		t.Errorf("VerificationError() = %v, want nil", results[0].VerificationError())
	}
}

func TestTwilioAPIKey_ClosedAccount_StopsProbingAndClearsPriorError(t *testing.T) {
	data := []byte(fmt.Sprintf("twilio %s %s", validAPIKey, validSecret))
	var verifyCalls int
	client := &http.Client{
		Transport: common.FakeTransport{
			CreateResponse: func(req *http.Request) (*http.Response, error) {
				switch {
				case strings.Contains(req.URL.Host, "failing"):
					return &http.Response{
						StatusCode: http.StatusInternalServerError,
						Body:       io.NopCloser(strings.NewReader(`{"message":"internal error"}`)),
					}, nil
				case strings.Contains(req.URL.Host, "closed"):
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"accounts":[{"sid":"AC12345678901234567890123456789012","status":"closed"}]}`)),
					}, nil
				case strings.Contains(req.URL.Host, "verify"):
					verifyCalls++
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"services":[{"friendly_name":"TestService","sid":"VA123"}]}`)),
					}, nil
				default:
					return nil, fmt.Errorf("unexpected request to %s", req.URL.String())
				}
			},
		},
	}

	s := Scanner{client: client}
	if err := s.SetConfiguredEndpoints(
		"https://failing.internal",
		"https://closed.internal",
		"https://verify.internal",
	); err != nil {
		t.Fatalf("SetConfiguredEndpoints error = %v", err)
	}

	results, err := detectors.DetectAndVerify(context.Background(), s, true, data)
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	if verifyCalls != 0 {
		t.Errorf("verifyCalls = %d, want 0 (probing should stop at closed account)", verifyCalls)
	}
	if results[0].Verified {
		t.Errorf("Verified = true, want false for closed account")
	}
	if results[0].VerificationError() != nil {
		t.Errorf("VerificationError() = %v, want nil (prior endpoint error should be cleared)", results[0].VerificationError())
	}
	if results[0].ExtraData["status"] != "closed" {
		t.Errorf("status = %q, want 'closed'", results[0].ExtraData["status"])
	}
}

type errReader struct {
	err error
}

func (e *errReader) Read(p []byte) (n int, err error) {
	return 0, e.err
}
