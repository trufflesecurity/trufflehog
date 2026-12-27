package ollama

import (
	"context"
	"errors"
	"fmt"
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

// Synthetic keys: the finder key and the alternative key are not credentials.
const (
	fixturePrefix = "a3f9c24b81e04d57b6c2f8a1d94e37c0"
	fixtureSuffix = "Qw7xNp2rTz9vKmL5eBc8dF3g"
	fixtureKey    = fixturePrefix + "." + fixtureSuffix
	otherKey      = "7c1e9a4b3d8f2065c4b7a1e9d3f6028a.Z9x8Y7w6V5u4T3s2R1q0P9o8"
	wantRotation  = "https://ollama.com/settings/keys"
)

func fixtureWithSuffix(suffix string) string {
	return fixturePrefix + "." + suffix
}

func TestOllama_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "issue example - environment variable",
			input: "OLLAMA_API_KEY=" + fixtureKey,
			want:  []string{fixtureKey},
		},
		{
			name:  "context keyword immediately before key after newline",
			input: "ollama\n" + fixtureKey,
			want:  []string{fixtureKey},
		},
		{
			name:  "issue example - YAML config",
			input: "ollama:\n    baseUrl: https://ollama.com/v1\n    auth: apiKey\n    apiKey: " + fixtureKey,
			want:  []string{fixtureKey},
		},
		{
			name:  "apiKey before lowercase ollama context",
			input: "apiKey: " + fixtureKey + "\nprovider: ollama",
			want:  []string{fixtureKey},
		},
		{
			name:  "Authorization header after ollama.com URL",
			input: "curl https://ollama.com/api/usage -H \"Authorization: Bearer " + fixtureKey + "\"",
			want:  []string{fixtureKey},
		},
		{
			name:  "Authorization header before ollama.com URL",
			input: "curl -H \"Authorization: Bearer " + fixtureKey + "\" https://ollama.com/api/usage",
			want:  []string{fixtureKey},
		},
		{
			name:  "mixed-case context",
			input: "Ollama API key: " + fixtureKey,
			want:  []string{fixtureKey},
		},
		{
			name:  "key at start of input with context after it",
			input: fixtureKey + "\nollama",
			want:  []string{fixtureKey},
		},
		{
			name:  "quoted key",
			input: "ollama apiKey=\"" + fixtureKey + "\"",
			want:  []string{fixtureKey},
		},
		{
			name:  "valid key with internal hyphen and underscore",
			input: "ollama apiKey=" + fixtureWithSuffix("Qw7xNp-rTz9vKmL5eBc8dF_g"),
			want:  []string{fixtureWithSuffix("Qw7xNp-rTz9vKmL5eBc8dF_g")},
		},
		{
			name:  "valid key ending in hyphen",
			input: "ollama apiKey=" + fixtureWithSuffix("Qw7xNp2rTz9vKmL5eBc8dF3-"),
			want:  []string{fixtureWithSuffix("Qw7xNp2rTz9vKmL5eBc8dF3-")},
		},
		{
			name:  "valid key ending in underscore",
			input: "ollama apiKey=" + fixtureWithSuffix("Qw7xNp2rTz9vKmL5eBc8dF3_"),
			want:  []string{fixtureWithSuffix("Qw7xNp2rTz9vKmL5eBc8dF3_")},
		},
		{
			name:  "valid key ending in digit",
			input: "ollama apiKey=" + fixtureWithSuffix("Qw7xNp2rTz9vKmL5eBc8dF37"),
			want:  []string{fixtureWithSuffix("Qw7xNp2rTz9vKmL5eBc8dF37")},
		},
		{
			name:  "valid key ending in letter",
			input: "ollama apiKey=" + fixtureKey,
			want:  []string{fixtureKey},
		},
		{
			name:  "finds all matches",
			input: "OLLAMA_API_KEY=" + fixtureKey + "\nOLLAMA_API_KEY=" + otherKey,
			want:  []string{fixtureKey, otherKey},
		},
		{
			name:  "adjacent keys separated by one character",
			input: "OLLAMA_API_KEY=" + fixtureKey + "," + otherKey,
			want:  []string{fixtureKey, otherKey},
		},
		{
			name:  "duplicate key is reported once",
			input: "ollama " + fixtureKey + "\nollama " + fixtureKey,
			want:  []string{fixtureKey},
		},
		{
			name:  "invalid pattern - 56 characters",
			input: "OLLAMA_API_KEY=" + fixtureWithSuffix("Qw7xNp2rTz9vKmL5eBc8dF3"),
		},
		{
			name:  "invalid pattern - 58 characters with extra letter",
			input: "OLLAMA_API_KEY=" + fixtureKey + "A",
		},
		{
			name:  "invalid pattern - extra allowed digit after key",
			input: "OLLAMA_API_KEY=" + fixtureKey + "7",
		},
		{
			name:  "invalid pattern - extra allowed underscore after key",
			input: "OLLAMA_API_KEY=" + fixtureKey + "_",
		},
		{
			name:  "invalid pattern - extra allowed hyphen after key",
			input: "OLLAMA_API_KEY=" + fixtureKey + "-",
		},
		{
			name:  "invalid pattern - extra allowed character before key",
			input: "OLLAMA_API_KEY=x" + fixtureKey,
		},
		{
			name:  "invalid pattern - extra allowed hyphen before key",
			input: "OLLAMA_API_KEY=-" + fixtureKey,
		},
		{
			name:  "invalid pattern - uppercase hex in first segment",
			input: "OLLAMA_API_KEY=" + "A3F9C24B81E04D57B6C2F8A1D94E37C0.Qw7xNp2rTz9vKmL5eBc8dF3g",
		},
		{
			name:  "invalid pattern - 33-character first segment",
			input: "OLLAMA_API_KEY=" + fixturePrefix + "a." + fixtureSuffix,
		},
		{
			name:  "invalid pattern - missing separator",
			input: "OLLAMA_API_KEY=" + fixturePrefix + fixtureSuffix,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Errorf("keywords %v not matched by: %s", d.Keywords(), test.input)
				return
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData error = %v", err)
			}
			if len(results) != len(test.want) {
				t.Fatalf("expected %d results, received %d", len(test.want), len(results))
			}

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				if r.DetectorType != detector_typepb.DetectorType_Ollama {
					t.Errorf("DetectorType = %v, want Ollama", r.DetectorType)
				}
				if r.Verified {
					t.Errorf("result verified = true, want false")
				}
				if err := r.VerificationError(); err != nil {
					t.Errorf("verification error = %v, want nil", err)
				}
				if r.SecretParts["key"] != string(r.Raw) {
					t.Errorf("SecretParts[key] = %q, want %q", r.SecretParts["key"], r.Raw)
				}
				if got := r.ExtraData["rotation_guide"]; got != wantRotation {
					t.Errorf("rotation_guide = %q, want %q", got, wantRotation)
				}
				actual[string(r.Raw)] = struct{}{}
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

func TestOllama_RequiresContextOutsideCandidate(t *testing.T) {
	d := Scanner{}
	keyWithOllamaInside := fixturePrefix + "." + strings.Repeat("a", 6) + "ollama" + strings.Repeat("a", 12)
	if len(keyWithOllamaInside) != 57 {
		t.Fatalf("test key length = %d, want 57", len(keyWithOllamaInside))
	}

	tests := []struct {
		name  string
		input string
	}{
		{name: "bare key", input: fixtureKey},
		{name: "ollama only inside the candidate token", input: keyWithOllamaInside},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData error = %v", err)
			}
			if len(results) != 0 {
				t.Fatalf("got %d results without ollama context, want 0", len(results))
			}
		})
	}
}

func TestOllama_DetectorMetadata(t *testing.T) {
	d := Scanner{}
	if diff := cmp.Diff([]string{"ollama"}, d.Keywords()); diff != "" {
		t.Errorf("Keywords() diff: (-want +got)\n%s", diff)
	}
	if got := d.Type(); got != detector_typepb.DetectorType_Ollama {
		t.Errorf("Type() = %v, want Ollama", got)
	}
	if got := d.Description(); !strings.Contains(got, "Ollama") {
		t.Errorf("Description() = %q, want it to mention Ollama", got)
	}
}

type trackingBody struct {
	r          io.Reader
	closed     bool
	reachedEOF bool
}

func (b *trackingBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if errors.Is(err, io.EOF) {
		b.reachedEOF = true
	}
	return n, err
}

func (b *trackingBody) Close() error {
	b.closed = true
	return nil
}

func TestOllama_VerifyKey(t *testing.T) {
	transportErr := errors.New("transport failure")
	tests := []struct {
		name          string
		status        int
		transportErr  error
		wantVerified  bool
		wantErrSubstr string
		wantErrIs     error
	}{
		{name: "200 OK - verified", status: http.StatusOK, wantVerified: true},
		{name: "401 Unauthorized - determinate invalid", status: http.StatusUnauthorized},
		{
			name:          "403 Forbidden - verification error",
			status:        http.StatusForbidden,
			wantErrSubstr: "unexpected HTTP response status 403",
		},
		{
			name:          "404 Not Found - verification error",
			status:        http.StatusNotFound,
			wantErrSubstr: "unexpected HTTP response status 404",
		},
		{
			name:          "429 Too Many Requests - verification error",
			status:        http.StatusTooManyRequests,
			wantErrSubstr: "unexpected HTTP response status 429",
		},
		{
			name:          "500 Internal Server Error - verification error",
			status:        http.StatusInternalServerError,
			wantErrSubstr: "unexpected HTTP response status 500",
		},
		{
			name:          "503 Service Unavailable - verification error",
			status:        http.StatusServiceUnavailable,
			wantErrSubstr: "unexpected HTTP response status 503",
		},
		{
			name:          "204 No Content - verification error",
			status:        http.StatusNoContent,
			wantErrSubstr: "unexpected HTTP response status 204",
		},
		{
			name:         "transport failure - verification error",
			transportErr: transportErr,
			wantErrIs:    transportErr,
		},
		{
			name:         "network timeout - verification error",
			transportErr: context.DeadlineExceeded,
			wantErrIs:    context.DeadlineExceeded,
		},
		{
			name:         "context canceled - verification error",
			transportErr: context.Canceled,
			wantErrIs:    context.Canceled,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var gotMethod, gotURL, gotAuth, gotAccept string
			body := &trackingBody{r: strings.NewReader(`{"usage":{}}`)}
			client := &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					gotMethod = req.Method
					gotURL = req.URL.String()
					gotAuth = req.Header.Get("Authorization")
					gotAccept = req.Header.Get("Accept")
					if test.transportErr != nil {
						return nil, test.transportErr
					}
					return &http.Response{
						Request:    req,
						StatusCode: test.status,
						Header:     make(http.Header),
						Body:       body,
					}, nil
				},
			}}

			verified, err := verifyKey(context.Background(), client, fixtureKey)
			if verified != test.wantVerified {
				t.Errorf("verified = %v, want %v", verified, test.wantVerified)
			}
			switch {
			case test.wantErrSubstr != "":
				if err == nil || !strings.Contains(err.Error(), test.wantErrSubstr) {
					t.Errorf("error = %v, want it to contain %q", err, test.wantErrSubstr)
				}
			case test.wantErrIs != nil:
				if !errors.Is(err, test.wantErrIs) {
					t.Errorf("error = %v, want errors.Is(%v)", err, test.wantErrIs)
				}
			case err != nil:
				t.Errorf("unexpected verification error: %v", err)
			}

			if gotMethod != http.MethodGet {
				t.Errorf("method = %q, want GET", gotMethod)
			}
			if gotURL != "https://ollama.com/api/usage?range=24h" {
				t.Errorf("URL = %q, want https://ollama.com/api/usage?range=24h", gotURL)
			}
			if gotAuth != "Bearer "+fixtureKey {
				t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer "+fixtureKey)
			}
			if gotAccept != "application/json" {
				t.Errorf("Accept = %q, want application/json", gotAccept)
			}
			if test.transportErr == nil {
				if !body.closed {
					t.Error("response body was not closed")
				}
				if !body.reachedEOF {
					t.Error("response body was not drained to EOF")
				}
			}
		})
	}
}

func TestOllama_VerifyKeyPassesContext(t *testing.T) {
	type contextKey struct{}
	ctx := context.WithValue(context.Background(), contextKey{}, "request marker")
	var gotContextValue any
	client := &http.Client{Transport: common.FakeTransport{
		CreateResponse: func(req *http.Request) (*http.Response, error) {
			gotContextValue = req.Context().Value(contextKey{})
			return &http.Response{
				Request:    req,
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("{}")),
			}, nil
		},
	}}

	verified, err := verifyKey(ctx, client, fixtureKey)
	if err != nil {
		t.Fatalf("verifyKey error = %v", err)
	}
	if !verified {
		t.Fatal("verified = false, want true")
	}
	if gotContextValue != "request marker" {
		t.Errorf("request context value = %v, want request marker", gotContextValue)
	}
}

func TestOllama_VerifyKeyStopsOnContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	client := &http.Client{Transport: common.FakeTransport{
		CreateResponse: func(req *http.Request) (*http.Response, error) {
			close(started)
			<-req.Context().Done()
			return nil, req.Context().Err()
		},
	}}

	type outcome struct {
		verified bool
		err      error
	}
	done := make(chan outcome, 1)
	go func() {
		verified, err := verifyKey(ctx, client, fixtureKey)
		done <- outcome{verified: verified, err: err}
	}()

	select {
	case <-started:
		cancel()
	case <-time.After(5 * time.Second):
		t.Fatal("verification request did not start")
	}

	select {
	case got := <-done:
		if got.verified {
			t.Error("verified = true, want false")
		}
		if !errors.Is(got.err, context.Canceled) {
			t.Errorf("error = %v, want context.Canceled", got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("verifyKey did not return after context cancellation")
	}
}

func TestOllama_FromDataVerification(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		wantVerified bool
		wantErr      bool
	}{
		{name: "200 OK", status: http.StatusOK, wantVerified: true},
		{name: "401 Unauthorized", status: http.StatusUnauthorized},
		{name: "403 Forbidden", status: http.StatusForbidden, wantErr: true},
		{name: "429 Too Many Requests", status: http.StatusTooManyRequests, wantErr: true},
		{name: "500 Internal Server Error", status: http.StatusInternalServerError, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			var gotAuth string
			s := Scanner{client: &http.Client{Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					calls++
					gotAuth = req.Header.Get("Authorization")
					return &http.Response{
						Request:    req,
						StatusCode: test.status,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("{}")),
					}, nil
				},
			}}}

			// The duplicate key must be reported once and verified once.
			input := "OLLAMA_API_KEY=" + fixtureKey + "\nOLLAMA_API_KEY=" + fixtureKey
			results, err := s.FromData(context.Background(), true, []byte(input))
			if err != nil {
				t.Fatalf("FromData error = %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("got %d results, want 1", len(results))
			}
			if calls != 1 {
				t.Errorf("verification calls = %d, want 1", calls)
			}
			if gotAuth != "Bearer "+fixtureKey {
				t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer "+fixtureKey)
			}

			r := results[0]
			if r.Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", r.Verified, test.wantVerified)
			}
			verificationErr := r.VerificationError()
			if test.wantErr {
				wantSubstr := fmt.Sprintf("unexpected HTTP response status %d", test.status)
				if verificationErr == nil || !strings.Contains(verificationErr.Error(), wantSubstr) {
					t.Errorf("verification error = %v, want it to contain %q", verificationErr, wantSubstr)
				}
			} else if verificationErr != nil {
				t.Errorf("unexpected verification error: %v", verificationErr)
			}
			if r.DetectorType != detector_typepb.DetectorType_Ollama {
				t.Errorf("DetectorType = %v, want Ollama", r.DetectorType)
			}
			if string(r.Raw) != fixtureKey {
				t.Errorf("Raw = %q, want %q", r.Raw, fixtureKey)
			}
			if got := r.SecretParts["key"]; got != fixtureKey {
				t.Errorf("SecretParts[key] = %q, want %q", got, fixtureKey)
			}
			if got := r.ExtraData["rotation_guide"]; got != wantRotation {
				t.Errorf("rotation_guide = %q, want %q", got, wantRotation)
			}
		})
	}
}

func TestOllama_FromDataDoesNotVerifyWhenDisabled(t *testing.T) {
	calls := 0
	s := Scanner{client: &http.Client{Transport: common.FakeTransport{
		CreateResponse: func(req *http.Request) (*http.Response, error) {
			calls++
			return nil, errors.New("unexpected verification request")
		},
	}}}

	results, err := s.FromData(context.Background(), false, []byte("ollama apiKey="+fixtureKey))
	if err != nil {
		t.Fatalf("FromData error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if calls != 0 {
		t.Errorf("verification calls = %d, want 0", calls)
	}
	if results[0].Verified {
		t.Error("Verified = true, want false")
	}
	if err := results[0].VerificationError(); err != nil {
		t.Errorf("unexpected verification error: %v", err)
	}
}

func TestOllama_FixtureIsNotDefaultFalsePositive(t *testing.T) {
	d := Scanner{}
	results, err := d.FromData(context.Background(), false, []byte("ollama apiKey="+fixtureKey))
	if err != nil || len(results) != 1 {
		t.Fatalf("FromData = %d results, err %v", len(results), err)
	}
	if isFP, reason := detectors.GetFalsePositiveCheck(d)(results[0]); isFP {
		t.Fatalf("fixture key flagged as false positive: %s", reason)
	}
}

func TestOllama_DefaultClientRejectsRedirects(t *testing.T) {
	if defaultClient.CheckRedirect == nil {
		t.Fatal("default client has no redirect policy")
	}
	req, err := http.NewRequest(http.MethodGet, usageURL, nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error = %v", err)
	}
	if err := defaultClient.CheckRedirect(req, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("CheckRedirect() = %v, want %v", err, http.ErrUseLastResponse)
	}
}

func TestOllama_VerificationClientUsesCurrentDetectorTimeout(t *testing.T) {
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

func TestOllama_RedactedDistinguishesVerifiedResults(t *testing.T) {
	client := &http.Client{Transport: common.FakeTransport{
		CreateResponse: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				Request:    req,
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"usage":{}}`)),
			}, nil
		},
	}}
	s := Scanner{client: client}
	input := "OLLAMA_API_KEY=" + fixtureKey + "\nOLLAMA_API_KEY=" + otherKey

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
