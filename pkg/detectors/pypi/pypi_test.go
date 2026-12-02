package pypi

import (
	"context"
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

const (
	// Long project-scoped token: 322 characters in total, well past the
	// old 179-character ceiling of the detector pattern.
	longToken = "pypi-AgEIcHlwaS5vcmcCJ8xMz0HF_T1BNQjA7sB0hS17prPXQSzP21OB0DAfCcHO1oQDE7UrzV_sHXRQ7vqQAimwat4ESDkzKE7H931zjMMJrGm_BzXwCOTfWjpDhqAlwE-vulqndnxOapJdxhnAAy7x8OI64BZ51rAuNYzwT6bpQaC1eB7_g3QbRGuCn3irwdRNG_uU73-PueppU2xmg3dIDpOrBn3nI3uDapzW05wFLJT5oZYKODETD17NKy7gGWAH0rOKrlC7JLFXKx9UdWirm2PyjGeHy3vy8Ii7pmIqXmCEvLrXnqR0QQEcJWrIv"
	// TestPyPI token: carries the test.pypi.org header instead of the
	// pypi.org header.
	testPypiToken = "pypi-AgENdGVzdC5weXBpLm9yZwyJuqntG0yK5cqe-4fnpkP1GPsphCJKOusMiFjyLMI0CoJI9AAjPJ20a__gyJJThX3xBMznXEQk_qHu-aboqVyu5atlHw8q1q1_yjVjkl6Jse2A8Zg9kI5ZtJOd4l7L523Av0wWsGu0ZcbTOc2KlCts53"
)

func TestPypi_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "typical pattern",
			input: "pypi_token = 'pypi-AgEIcHlwaS5vcmcCJDQyM2M0Yjg4LWUyNDnnnnhhMy1hNigyLWI2ZWUyMTMwYzI2MgACKlszLCJhOWQwMWE0MS01Nzk4LTQyOWYtOTk4MS1lYzE5NTJhM2E3YzgiXQAABiBeGtDnnnnnV32VpiyeU-YUDKplSv0E5ngmwsnHaV2jGg'",
			want:  []string{"pypi-AgEIcHlwaS5vcmcCJDQyM2M0Yjg4LWUyNDnnnnhhMy1hNigyLWI2ZWUyMTMwYzI2MgACKlszLCJhOWQwMWE0MS01Nzk4LTQyOWYtOTk4MS1lYzE5NTJhM2E3YzgiXQAABiBeGtDnnnnnV32VpiyeU-YUDKplSv0E5ngmwsnHaV2jGg"},
		},
		{
			name:  "long project-scoped token",
			input: fmt.Sprintf("pypi_token = '%s'", longToken),
			want:  []string{longToken},
		},
		{
			name:  "testpypi token",
			input: fmt.Sprintf("pypi_token = '%s'", testPypiToken),
			want:  []string{testPypiToken},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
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

func TestPypi_LongTokenNotTruncated(t *testing.T) {
	d := Scanner{}
	results, err := d.FromData(context.Background(), false, []byte(fmt.Sprintf("pypi_token = '%s'", longToken)))
	if err != nil {
		t.Fatalf("error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if got := len(results[0].Raw); got != len(longToken) {
		t.Errorf("expected captured token length %d, got %d (token truncated)", len(longToken), got)
	}
	if string(results[0].Raw) != longToken {
		t.Errorf("expected captured token to equal the full token")
	}
}

// TestPypi_LongTokenThroughEngineWindow guards the MaxSecretSize override. The
// scanning engine only passes a keyword-centered window of the chunk to
// FromData (512 bytes by default). Project-scoped PyPI tokens run well past
// that, so without MaxSecretSize the token is truncated before the regex sees
// it and verification fails. This exercises the full Aho-Corasick windowing
// path rather than calling FromData on the whole input directly.
func TestPypi_LongTokenThroughEngineWindow(t *testing.T) {
	// 922 characters in total: the keyword prefix plus a 900-character
	// payload, within the pattern bound but far past the 512-byte default
	// engine window.
	token := "pypi-AgEIcHlwaS5vcmcCJ" + strings.Repeat("aB3-_x", 150)
	chunk := []byte("PYPI_TOKEN=" + token + "\n")

	d := Scanner{}
	core := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	matches := core.FindDetectorMatches(chunk)
	if len(matches) == 0 {
		t.Fatal("no detector matches for long token")
	}

	var found bool
	for _, m := range matches {
		for _, data := range m.Matches() {
			results, err := d.FromData(context.Background(), false, data)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range results {
				if string(r.Raw) == token {
					found = true
				}
			}
		}
	}
	if !found {
		t.Errorf("full %d-char token was not captured through the engine window (MaxSecretSize regression?)", len(token))
	}
}

func TestPypi_VerifyEndpointRouting(t *testing.T) {
	const controlToken = "pypi-AgEIcHlwaS5vcmcCJDQyM2M0Yjg4LWUyNDnnnnhhMy1hNigyLWI2ZWUyMTMwYzI2MgACKlszLCJhOWQwMWE0MS01Nzk4LTQyOWYtOTk4MS1lYzE5NTJhM2E3YzgiXQAABiBeGtDnnnnnV32VpiyeU-YUDKplSv0E5ngmwsnHaV2jGg"

	tests := []struct {
		name         string
		token        string
		statusCode   int
		body         string
		wantURL      string
		wantHost     string
		wantVerified bool
	}{
		{
			name:         "pypi.org token routes to upload.pypi.org",
			token:        controlToken,
			statusCode:   http.StatusForbidden,
			body:         "",
			wantURL:      "https://upload.pypi.org/legacy/",
			wantHost:     "upload.pypi.org",
			wantVerified: false,
		},
		{
			name:         "long pypi.org token routes to upload.pypi.org",
			token:        longToken,
			statusCode:   http.StatusForbidden,
			body:         "",
			wantURL:      "https://upload.pypi.org/legacy/",
			wantHost:     "upload.pypi.org",
			wantVerified: false,
		},
		{
			name:         "testpypi token routes to test.pypi.org",
			token:        testPypiToken,
			statusCode:   http.StatusForbidden,
			body:         "",
			wantURL:      "https://test.pypi.org/legacy/",
			wantHost:     "test.pypi.org",
			wantVerified: false,
		},
		{
			name:         "testpypi token verifies with the same logic",
			token:        testPypiToken,
			statusCode:   http.StatusBadRequest,
			body:         "Include at least one message digest.",
			wantURL:      "https://test.pypi.org/legacy/",
			wantHost:     "test.pypi.org",
			wantVerified: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests []*http.Request
			client := &http.Client{
				Transport: common.FakeTransport{
					CreateResponse: func(req *http.Request) (*http.Response, error) {
						requests = append(requests, req)
						return &http.Response{
							Request:    req,
							Body:       io.NopCloser(strings.NewReader(test.body)),
							StatusCode: test.statusCode,
						}, nil
					},
				},
			}
			d := Scanner{client: client}

			results, err := d.FromData(context.Background(), true, []byte(fmt.Sprintf("pypi_token = '%s'", test.token)))
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("expected 1 result, got %d", len(results))
			}
			result := results[0]

			if len(requests) != 1 {
				t.Fatalf("expected 1 verification request, got %d", len(requests))
			}
			if got := requests[0].URL.String(); got != test.wantURL {
				t.Errorf("expected verification request to %s, got %s", test.wantURL, got)
			}
			if got := requests[0].Header.Get("Authorization"); got != "token "+test.token {
				t.Errorf("expected Authorization header to carry the full token")
			}
			if result.Verified != test.wantVerified {
				t.Errorf("expected Verified=%v, got %v", test.wantVerified, result.Verified)
			}
			if err := result.VerificationError(); err != nil {
				t.Errorf("expected no verification error, got %v", err)
			}
			if got := result.ExtraData["host"]; got != test.wantHost {
				t.Errorf("expected ExtraData host %q, got %q", test.wantHost, got)
			}
		})
	}
}
