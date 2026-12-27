package mistral

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

// Synthetic keys in the documented shape. They are not real credentials.
const (
	syntheticKey1 = "7fXk2Mq9TzP1Rv4Bc8Nd3Wj6Hy0Ls5Ea"
	syntheticKey2 = "aB12cD34eF56gH78iJ90kL12mN34oP56"
)

func TestMistral_FromDataDetection(t *testing.T) {
	d := Scanner{}
	ahoCorasick := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  map[string]int
	}{
		{
			name:  "environment variable",
			input: "MISTRAL_API_KEY=" + syntheticKey1,
			want:  map[string]int{syntheticKey1: 1},
		},
		{
			name:  "quoted lowercase config",
			input: "mistral_api_key = '" + syntheticKey2 + "'",
			want:  map[string]int{syntheticKey2: 1},
		},
		{
			name:  "yaml config",
			input: "mistral:\n  api_key: \"" + syntheticKey1 + "\"\n",
			want:  map[string]int{syntheticKey1: 1},
		},
		{
			name:  "authorization header after api host",
			input: "curl https://api.mistral.ai/v1/models -H \"Authorization: Bearer " + syntheticKey1 + "\"",
			want:  map[string]int{syntheticKey1: 1},
		},
		{
			name:  "authorization header after longer api path",
			input: "curl https://api.mistral.ai/v1/chat/completions -H \"Authorization: Bearer " + syntheticKey1 + "\"",
			want:  map[string]int{syntheticKey1: 1},
		},
		{
			name:  "lowercase authorization header after multiline api request",
			input: "curl https://api.mistral.ai/v1/chat/completions \\\n  -H \"authorization: bearer " + syntheticKey2 + "\"",
			want:  map[string]int{syntheticKey2: 1},
		},
		{
			name:  "uppercase authorization header and api host",
			input: "curl https://API.MISTRAL.AI/v1/chat/completions -H \"AUTHORIZATION: BEARER " + syntheticKey1 + "\"",
			want:  map[string]int{syntheticKey1: 1},
		},
		{
			name:  "unrelated value after longer api path",
			input: "curl https://api.mistral.ai/v1/chat/completions -H \"X-Client-Request-Identifier: " + syntheticKey1 + "\"",
		},
		{
			name:  "authorization header before api host",
			input: "curl -H \"Authorization: Bearer " + syntheticKey2 + "\" https://api.mistral.ai/v1/models",
			want:  map[string]int{syntheticKey2: 1},
		},
		{
			name:  "authorization header before api host across crlf",
			input: "Authorization: Bearer " + syntheticKey2 + "\r\nGET https://api.mistral.ai/v1/models",
			want:  map[string]int{syntheticKey2: 1},
		},
		{
			name:  "duplicate key is reported once",
			input: "MISTRAL_API_KEY=" + syntheticKey1 + "\nMISTRAL_API_KEY=" + syntheticKey1,
			want:  map[string]int{syntheticKey1: 1},
		},
		{
			name:  "distinct keys are both reported",
			input: "MISTRAL_API_KEY=" + syntheticKey1 + "\nMISTRAL_API_KEY=" + syntheticKey2,
			want: map[string]int{
				syntheticKey1: 1,
				syntheticKey2: 1,
			},
		},
		{
			name:  "keyword exactly forty characters before key",
			input: "mistral" + strings.Repeat(" ", 40) + syntheticKey1,
			want:  map[string]int{syntheticKey1: 1},
		},
		{
			name:  "keyword forty-one characters before key",
			input: "mistral" + strings.Repeat(" ", 41) + syntheticKey1,
		},
		{
			name:  "keyword forty multibyte characters before key",
			input: "mistral" + strings.Repeat("🙂", 40) + syntheticKey1,
			want:  map[string]int{syntheticKey1: 1},
		},
		{
			name:  "keyword forty-one multibyte characters before key",
			input: "mistral" + strings.Repeat("🙂", 41) + syntheticKey1,
		},
		{
			name:  "api host after forty multibyte characters",
			input: syntheticKey2 + strings.Repeat("🙂", 39) + " api.mistral.ai",
			want:  map[string]int{syntheticKey2: 1},
		},
		{
			name:  "api host after forty-one multibyte characters",
			input: syntheticKey2 + strings.Repeat("🙂", 40) + " api.mistral.ai",
		},
		{
			name:  "key followed only by unrelated mistral text",
			input: syntheticKey2 + " is mentioned near the word mistral",
		},
		{
			name:  "key without context",
			input: "secret=" + syntheticKey1,
		},
		{
			name:  "thirty-one character value",
			input: "MISTRAL_API_KEY=" + syntheticKey1[:len(syntheticKey1)-1],
		},
		{
			name:  "thirty-three character value",
			input: "MISTRAL_API_KEY=" + syntheticKey1 + "A",
		},
		{
			name:  "underscore adjacent to value",
			input: "MISTRAL_API_KEY=_" + syntheticKey1,
		},
		{
			name:  "hyphen inside value",
			input: "MISTRAL_API_KEY=" + syntheticKey1[:16] + "-" + syntheticKey1[16:],
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matches := ahoCorasick.FindDetectorMatches([]byte(test.input))
			if len(test.want) > 0 && len(matches) == 0 {
				t.Fatalf("keywords %v did not match input", d.Keywords())
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData() error = %v", err)
			}

			got := make(map[string]int, len(results))
			for _, result := range results {
				if result.DetectorType != detector_typepb.DetectorType_MistralAI {
					t.Errorf("DetectorType = %v, want %v", result.DetectorType, detector_typepb.DetectorType_MistralAI)
				}
				if result.Verified {
					t.Errorf("Verified = true when verification is disabled")
				}
				if err := result.VerificationError(); err != nil {
					t.Errorf("VerificationError() = %v when verification is disabled", err)
				}

				key := string(result.Raw)
				if gotSecret := result.SecretParts["key"]; gotSecret != key {
					t.Errorf("SecretParts[key] = %q, want %q", gotSecret, key)
				}
				got[key]++
			}

			want := test.want
			if want == nil {
				want = map[string]int{}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("detected keys mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestMistral_VerifyDisabledDoesNotCallClient(t *testing.T) {
	called := false
	s := Scanner{client: &http.Client{Transport: common.FakeTransport{
		CreateResponse: func(*http.Request) (*http.Response, error) {
			called = true
			return nil, errors.New("unexpected verification request")
		},
	}}}

	results, err := s.FromData(context.Background(), false, []byte("MISTRAL_API_KEY="+syntheticKey1))
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if called {
		t.Fatal("verification client was called with verify=false")
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
}

type testContextKey struct{}

func TestMistral_Verification(t *testing.T) {
	const (
		verifyURL = "https://api.mistral.ai/v1/models"
		ctxValue  = "sentinel"
	)
	ctx := context.WithValue(context.Background(), testContextKey{}, ctxValue)

	tests := []struct {
		name                string
		status              int
		body                string
		networkErr          bool
		wantVerified        bool
		wantVerificationErr bool
	}{
		{
			name:         "valid key",
			status:       http.StatusOK,
			body:         `{"data":[]}`,
			wantVerified: true,
		},
		{
			name:   "invalid key",
			status: http.StatusUnauthorized,
			body:   `{"detail":"Invalid API Key"}`,
		},
		{
			name:                "forbidden",
			status:              http.StatusForbidden,
			wantVerificationErr: true,
		},
		{
			name:                "rate limited",
			status:              http.StatusTooManyRequests,
			wantVerificationErr: true,
		},
		{
			name:                "server error",
			status:              http.StatusInternalServerError,
			wantVerificationErr: true,
		},
		{
			name:                "unexpected success status",
			status:              http.StatusNoContent,
			wantVerificationErr: true,
		},
		{
			name:                "transport error",
			networkErr:          true,
			wantVerificationErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requestCount int
			var gotMethod, gotURL, gotAuth, gotContextValue string
			client := &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					requestCount++
					gotMethod = req.Method
					gotURL = req.URL.String()
					gotAuth = req.Header.Get("Authorization")
					gotContextValue, _ = req.Context().Value(testContextKey{}).(string)

					if test.networkErr {
						return nil, errors.New("network unavailable for " + syntheticKey1)
					}
					return &http.Response{
						Request:    req,
						StatusCode: test.status,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(test.body)),
					}, nil
				},
			}}
			s := Scanner{client: client}

			results, err := s.FromData(ctx, true, []byte("MISTRAL_API_KEY="+syntheticKey1))
			if err != nil {
				t.Fatalf("FromData() error = %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("got %d results, want 1", len(results))
			}
			result := results[0]
			if result.DetectorType != detector_typepb.DetectorType_MistralAI {
				t.Errorf("DetectorType = %v, want %v", result.DetectorType, detector_typepb.DetectorType_MistralAI)
			}
			if got := string(result.Raw); got != syntheticKey1 {
				t.Errorf("Raw = %q, want %q", got, syntheticKey1)
			}
			if got := result.SecretParts["key"]; got != syntheticKey1 {
				t.Errorf("SecretParts[key] = %q, want %q", got, syntheticKey1)
			}
			if result.Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", result.Verified, test.wantVerified)
			}
			if gotErr := result.VerificationError() != nil; gotErr != test.wantVerificationErr {
				t.Errorf("VerificationError() = %v, want non-nil = %v", result.VerificationError(), test.wantVerificationErr)
			}
			if result.VerificationError() != nil && strings.Contains(result.VerificationError().Error(), syntheticKey1) {
				t.Errorf("VerificationError() leaked the candidate key: %v", result.VerificationError())
			}

			if requestCount != 1 {
				t.Fatalf("verification request count = %d, want 1", requestCount)
			}
			if gotMethod != http.MethodGet {
				t.Errorf("request method = %q, want GET", gotMethod)
			}
			if gotURL != verifyURL {
				t.Errorf("request URL = %q, want %q", gotURL, verifyURL)
			}
			if gotAuth != "Bearer "+syntheticKey1 {
				t.Errorf("Authorization header = %q, want %q", gotAuth, "Bearer "+syntheticKey1)
			}
			if gotContextValue != ctxValue {
				t.Errorf("request context value = %q, want %q", gotContextValue, ctxValue)
			}
		})
	}
}

func TestMistral_Metadata(t *testing.T) {
	var d detectors.Detector = Scanner{}

	if got := d.Type(); got != detector_typepb.DetectorType_MistralAI {
		t.Errorf("Type() = %v, want %v", got, detector_typepb.DetectorType_MistralAI)
	}
	keywords := d.Keywords()
	if diff := cmp.Diff([]string{"mistral"}, keywords); diff != "" {
		t.Errorf("Keywords() mismatch (-want +got):\n%s", diff)
	}
	if strings.TrimSpace(d.Description()) == "" {
		t.Error("Description() is empty")
	}
}

func TestMistral_DefaultClientRejectsRedirects(t *testing.T) {
	if defaultClient.CheckRedirect == nil {
		t.Fatal("default client has no redirect policy")
	}
	req, err := http.NewRequest(http.MethodGet, verifyURL, nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error = %v", err)
	}
	if err := defaultClient.CheckRedirect(req, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("CheckRedirect() = %v, want %v", err, http.ErrUseLastResponse)
	}
}

func TestMistral_VerificationClientUsesCurrentDetectorTimeout(t *testing.T) {
	base := detectors.DetectorHttpClientWithNoLocalAddresses
	original := base.Timeout
	defer func() { base.Timeout = original }()

	base.Timeout = original + 3*time.Second
	client := Scanner{}.verificationClient()
	if client.Timeout != base.Timeout {
		t.Errorf("verification client timeout = %v, want current detector timeout %v", client.Timeout, base.Timeout)
	}
	if client.Transport != defaultClient.Transport {
		t.Error("verification client did not retain the shared deduplication transport")
	}
}

func TestMistral_RedactedDistinguishesVerifiedResults(t *testing.T) {
	client := &http.Client{Transport: common.FakeTransport{
		CreateResponse: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				Request:    req,
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"data":[]}`)),
			}, nil
		},
	}}
	s := Scanner{client: client}
	input := "MISTRAL_API_KEY=" + syntheticKey1 + "\nMISTRAL_API_KEY=" + syntheticKey2

	results, err := s.FromData(context.Background(), true, []byte(input))
	if err != nil {
		t.Fatalf("FromData() error = %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	for _, result := range results {
		want := string(result.Raw)[:8] + "..."
		if result.Redacted != want {
			t.Errorf("Redacted = %q, want %q", result.Redacted, want)
		}
	}
	if cleaned := detectors.CleanResults(results, true); len(cleaned) != 2 {
		t.Fatalf("CleanResults() returned %d verified results, want 2", len(cleaned))
	}
}
