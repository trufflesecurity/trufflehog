package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	regexp "github.com/wasilibs/go-re2"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

var (
	validPattern = `[{
		"_id": "1a8d0cca-e1a9-4318-bc2f-f5658ab2dcb5",
		"name": "Github",
		"type": "Detector",
		"api": true,
		"authentication_type": "",
		"verification_url": "https://api.example.com/example",
		"test_secrets": {
			"github_secret": "ghs_RWGUZ6kS8Ut7PbtR72k2miJwwYtxkpe8mOpT"
		},
		"expected_response": "200",
		"method": "GET",
		"deprecated": false
	}]`
	secret = "ghs_RWGUZ6kS8Ut7PbtR72k2miJwwYtxkpe8mOpT"

	// Fake stateless App installation token: ghs_ plus a JWT-shaped value with
	// two dots and '-' in the signature. It is not a real token.
	statelessGhs = "ghs_1234567_eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiIxMjM0NTY3IiwiaWlkIjoiODkwMTIzNDUiLCJleHAiOjE3OTc2MDAwMDAsImlhdCI6MTc5NzU5NjQwMCwianRpIjoiN2YzYzJhOWUtMGQ0MS00YjhlLTlhNmYtMWM1ZThiMmQ0ZjcwIiwicGVybSI6eyJtZXRhZGF0YSI6InJlYWQifX0.9qJe-yhjP8UXVTelMQfSPrwfGyix0g82tohRAVlaTb8d64FrCSHs8neWwRtqnXOs5Z0O_pGJv_mPeSS-1AHsPpb50ZVI8190osuOj4gz0Rbo5I6v2U-Ce-8VPf2Y_B-Vhrz62s7piBcgxYHFBhHoKb7o9lz8tSESjnHUacGPf0x8_kcJyux1KhSpllM18QEBMqfOUi4L7zpqFwpeKmFxvuSToI3OwlAogTozFUT22UzMUK3Mf_8PklKb5g6LEjyRG4TJ_9qb7PqRKpheu47gAvFM7Qoo1FMjmgwudjeOd85GfBam_l6JOi9GmHm3a6RfbXulwLm6C4Fs9KUoM0MaNg"
)

func TestGithub_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "valid pattern",
			input: validPattern,
			want:  []string{secret},
		},
		{
			name:  "valid pattern - stateless ghs token",
			input: "GITHUB_TOKEN=" + statelessGhs,
			want:  []string{statelessGhs},
		},
		{
			name:  "valid pattern - stateless ghs token followed by a period",
			input: "The token is " + statelessGhs + ".",
			want:  []string{statelessGhs},
		},
		{
			name:  "valid pattern - stateful and stateless ghs tokens together",
			input: "old: " + secret + "\nnew: " + statelessGhs,
			want:  []string{secret, statelessGhs},
		},
		{
			// The base64 decoder can leave the start of a stateless token next
			// to decoded bytes where the first dot was. That piece is not a token.
			name:  "invalid pattern - piece of a stateless ghs token",
			input: "ghs_1234567_eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9\x8f\x12",
			want:  nil,
		},
		{
			name:  "invalid pattern - old ghs token longer than 36 chars",
			input: "ghs_" + strings.Repeat("a", 37),
			want:  nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Errorf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
				return
			}

			// Run DetectAndVerify on the windows the engine would pass, not the whole
			// input, so a token longer than the window is caught here.
			var results []detectors.Result
			for _, m := range matchedDetectors {
				for _, window := range m.Matches() {
					found, err := detectors.DetectAndVerify(context.Background(), d, false, window)
					if err != nil {
						t.Errorf("error = %v", err)
						return
					}
					results = append(results, found...)
				}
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

func TestGithubTokenType(t *testing.T) {
	tests := []struct {
		prefix string
		token  string
		want   string
	}{
		{"ghp_", "ghp_" + strings.Repeat("a", 36), "Personal Access Token (classic)"},
		{"github_pat_", "github_pat_" + strings.Repeat("a", 36), "Personal Access Token (fine-grained)"},
		{"gho_", "gho_" + strings.Repeat("a", 36), "OAuth Access Token"},
		{"ghu_", "ghu_" + strings.Repeat("a", 36), "GitHub App User-to-Server Token"},
		{"ghs_", "ghs_" + strings.Repeat("a", 36), "GitHub App Server-to-Server (installation) Token"},
		{"ghr_", "ghr_" + strings.Repeat("a", 36), "GitHub App Refresh Token"},
		{"unknown", "not_a_github_token", "Unknown GitHub token"},
	}

	for _, test := range tests {
		t.Run(test.prefix, func(t *testing.T) {
			got := githubTokenType(test.token)
			if got != test.want {
				t.Errorf("githubTokenType(%q) = %q, want %q", test.token, got, test.want)
			}
		})
	}
}

// prefixAlternationPat pulls the prefix alternation out of keyPat's source,
// e.g. `(?:ghp|gho|ghu|ghr|github_pat)_` -> `ghp|gho|ghu|ghr|github_pat`.
var prefixAlternationPat = regexp.MustCompile(`\(\?:([a-zA-Z0-9_|]+)\)_`)

// standalonePrefixPat finds prefixes that have a branch of their own in keyPat,
// e.g. `(ghs_[` or `|ghs_[`.
var standalonePrefixPat = regexp.MustCompile(`[(|](gh[a-z]+)_\[`)

// keyPatPrefixes derives the token prefixes directly from keyPat's own source
// rather than from a hand-maintained list. If the two disagree, the regex is
// the authority — it is what actually decides whether a token is matched at
// all.
func keyPatPrefixes(t *testing.T) []string {
	t.Helper()

	m := prefixAlternationPat.FindStringSubmatch(keyPat.String())
	if m == nil {
		t.Fatalf("could not find a prefix alternation group in keyPat: %s\n"+
			"keyPat's shape changed; update prefixAlternationPat to match, or this "+
			"drift guard is silently testing nothing.", keyPat.String())
	}

	var prefixes []string
	for _, alt := range strings.Split(m[1], "|") {
		prefixes = append(prefixes, alt+"_")
	}
	for _, sm := range standalonePrefixPat.FindAllStringSubmatch(keyPat.String(), -1) {
		prefixes = append(prefixes, sm[1]+"_")
	}
	return prefixes
}

// TestGithubTokenType_MappingMatchesKeyPatExactly is the drift guard: it
// derives the prefix set from keyPat itself rather than a hand-maintained
// list, so a seventh prefix added to keyPat and forgotten in the map cannot
// slip past silently — the regex and the map cannot diverge without a
// failure.
//
// This matters more than a normal mapping test: an unmapped prefix does not
// crash, it silently reports "Unknown GitHub token", which puts a responder
// back in the position this detector change exists to fix — holding a real
// leaked credential with no idea how to revoke it.
func TestGithubTokenType_MappingMatchesKeyPatExactly(t *testing.T) {
	prefixes := keyPatPrefixes(t)

	if len(prefixes) == 0 {
		t.Fatal("derived zero prefixes from keyPat; the guard is not testing anything")
	}

	fromKeyPat := make(map[string]bool, len(prefixes))
	for _, p := range prefixes {
		fromKeyPat[p] = true
		if _, ok := tokenTypesByPrefix[p]; !ok {
			t.Errorf("keyPat matches prefix %q but tokenTypesByPrefix has no entry for it; "+
				"a leaked token with this prefix would be reported as %q",
				p, "Unknown GitHub token")
		}
	}

	// The reverse direction: a mapping entry for a prefix keyPat cannot match is
	// dead weight, and usually means a prefix was renamed in one place only.
	for p := range tokenTypesByPrefix {
		if !fromKeyPat[p] {
			t.Errorf("tokenTypesByPrefix has an entry for %q, but keyPat never matches that prefix", p)
		}
	}
}

// assertNoBlankFields checks that v is not a blank string, or — if v is a
// struct — that none of its exported fields are blank strings. It exists so
// that if a row's value type grows a second field (tokenTypesByPrefix held a
// {TokenType, Remediation} struct before remediation was removed, and could
// again), row validation below catches an unset field automatically instead
// of depending on someone remembering to add a field-specific check.
func assertNoBlankFields(t *testing.T, label string, v reflect.Value) {
	t.Helper()

	switch v.Kind() {
	case reflect.String:
		if strings.TrimSpace(v.String()) == "" {
			t.Errorf("%s: blank value", label)
		}
	case reflect.Struct:
		vt := v.Type()
		for i := 0; i < v.NumField(); i++ {
			field := vt.Field(i)
			if !field.IsExported() {
				continue
			}
			assertNoBlankFields(t, label+"."+field.Name, v.Field(i))
		}
	default:
		t.Fatalf("%s: assertNoBlankFields does not know how to validate kind %s; extend the helper for the new row type", label, v.Kind())
	}
}

// TestTokenTypesByPrefix_RowsAreWellFormed checks each row in
// tokenTypesByPrefix in isolation, independent of keyPat. The tests above
// confirm the map's keys line up with keyPat; none of them would catch a
// malformed row added alongside a correct key — e.g. a copy-pasted value
// that leaves two different prefixes describing the same token type, or a
// field left blank.
func TestTokenTypesByPrefix_RowsAreWellFormed(t *testing.T) {
	const unknown = "Unknown GitHub token"

	seenValues := make(map[string]string, len(tokenTypesByPrefix)) // value -> first prefix that used it

	for prefix, tokenType := range tokenTypesByPrefix {
		if prefix == "" {
			t.Error("tokenTypesByPrefix has an empty-string prefix key")
		}
		if !strings.HasSuffix(prefix, "_") {
			t.Errorf("prefix %q does not end in \"_\"; githubTokenType matches by strings.HasPrefix, so a bare prefix can match unrelated tokens", prefix)
		}
		assertNoBlankFields(t, prefix, reflect.ValueOf(tokenType))
		if tokenType == unknown {
			t.Errorf("prefix %q maps to the reserved fallback value %q; a real row must not collide with it", prefix, unknown)
		}
		if other, dup := seenValues[tokenType]; dup {
			t.Errorf("prefixes %q and %q both map to token type %q; each prefix must describe a distinct credential", prefix, other, tokenType)
		} else {
			seenValues[tokenType] = prefix
		}
	}
}

// TestGithubTokenType_EveryKeyPatPrefixResolves closes the loop end to end:
// build a token for each prefix keyPat actually accepts, confirm keyPat
// matches it, and confirm githubTokenType resolves it to something other than
// the unknown fallback. The two tests above check the data structures agree;
// this one checks the behaviour they produce is correct for every real input.
func TestGithubTokenType_EveryKeyPatPrefixResolves(t *testing.T) {
	const unknown = "Unknown GitHub token"

	for _, prefix := range keyPatPrefixes(t) {
		t.Run(prefix, func(t *testing.T) {
			token := prefix + strings.Repeat("a", 36)

			if !keyPat.MatchString(token) {
				t.Fatalf("keyPat does not match %q built from its own prefix alternation; "+
					"the derived prefix is wrong or keyPat's body changed", token)
			}

			got := githubTokenType(token)
			if got == unknown {
				t.Errorf("githubTokenType(%q) = %q; every prefix keyPat matches must resolve to a real type", token, got)
			}
			if got == "" {
				t.Errorf("githubTokenType(%q) returned an empty type", token)
			}
		})
	}
}

func TestGithub_VerifyInstallationToken(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		wantVerified bool
		wantErr      bool
	}{
		{name: "live token", status: http.StatusOK, wantVerified: true},
		{name: "invalid or expired token", status: http.StatusUnauthorized},
		{name: "unexpected status", status: http.StatusInternalServerError, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/rate_limit" {
					t.Errorf("request path = %q, want /rate_limit", r.URL.Path)
				}
				if got := r.Header.Get("Authorization"); got != "token "+statelessGhs {
					t.Errorf("Authorization header = %q", got)
				}
				w.WriteHeader(test.status)
			}))
			defer server.Close()

			d := Scanner{}
			if err := d.SetConfiguredEndpoints(server.URL); err != nil {
				t.Fatal(err)
			}

			results, err := detectors.DetectAndVerify(context.Background(), d, true, []byte(statelessGhs))
			if err != nil {
				t.Fatal(err)
			}
			if len(results) != 1 {
				t.Fatalf("got %d results, want 1", len(results))
			}
			if results[0].Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", results[0].Verified, test.wantVerified)
			}
			if gotErr := results[0].VerificationError() != nil; gotErr != test.wantErr {
				t.Errorf("verification error = %v, want error: %v", results[0].VerificationError(), test.wantErr)
			}
		})
	}
}
