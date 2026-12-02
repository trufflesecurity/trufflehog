package slack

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

var (
	validBotToken                = "xoxb-65677559833-9613778673399u"
	invalidBotToken              = "xoxb-65677559833?9613778673399u"
	validUserToken               = "xoxp-24232636415-0285024315463c"
	invalidUserToken             = "xoxp-24232636415?0285024315463c"
	validWorkspaceAccessToken    = "xoxa-08532509747-07570405353c"
	invalidWorkspaceAccessToken  = "xoxa-08532509747?07570405353c"
	validWorkspaceRefreshToken   = "xoxr-833485595373-24619897332l"
	invalidWorkspaceRefreshToken = "xoxr-833485595373?24619897332l"
	// Rotating tokens issued by Slack since 2024: access tokens are 183
	// characters in total and refresh tokens are 158 characters in total.
	validRotatingBotToken       = "xoxe.xoxb-1-odJFCrnl2edlBDdz1C5Jau2RJtBRnlWmTSHf6pWkLUyifDLkDmWJ6UuVTAIjvFu7WICPhDeOZIiBOB_Y6sHrFH2ZUCr_lgotu2iXW7GboIRoL3u6aHwnMztVuaP-coUNEhEkk-iqq8vH2BzNZV45pFCiRcDCajhDieQjEJ-Bq8F"
	validRotatingUserToken      = "xoxe.xoxp-1-UvQXUNYAUn2ZiSZZNcTp6FvO6Hzifj0gczznKz5ObQ3DfNBxxg_6d-TGHiqhvOky4Ggt2Sf3Kth7SWiATHByr9Y2GuCQYy1u8Pfdy3NOZTCN4WWsJEXk6aRkJ-XreWz4oFMg-BTQJntf_Lcts7k-6cwyuECf47ZNOd2TnvkbMyu"
	validRotatingRefreshToken   = "xoxe-1-D55VIRf5XKpojQnaRKInANq1eSsjJ_m5vb4GBXlWw9iYONymwpea8HIbvp_Xp_Z2Z4RTggVK3tK-YbJ-T9urPkKIM2u4vl7jRmXzqnL73WfbzSsv2_UIh18GiQhJdqilw-NyK_hPA6FXBeIWG8XL2Bs"
	invalidRotatingBotToken     = "xoxe.xoxb-1-odJFCrnl2edlBDdz1C5J"
	invalidRotatingUserToken    = "xoxe.xoxp-1-UvQXUNYAUn2ZiSZZNcTp"
	invalidRotatingRefreshToken = "xoxe-1-D55VIRf5XKpojQnaRKIn"
	keyword                     = "slack"
)

func TestSlack_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "valid pattern - with keyword slack",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n", keyword, validBotToken, keyword, validUserToken, keyword, validWorkspaceAccessToken, keyword, validWorkspaceRefreshToken),
			want:  []string{validBotToken, validUserToken, validWorkspaceAccessToken, validWorkspaceRefreshToken},
		},
		{
			name:  "invalid pattern",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n", keyword, invalidBotToken, keyword, invalidUserToken, keyword, invalidWorkspaceAccessToken, keyword, invalidWorkspaceRefreshToken),
			want:  []string{},
		},
		{
			name:  "valid rotating pattern",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n", keyword, validRotatingBotToken, keyword, validRotatingUserToken, keyword, validRotatingRefreshToken),
			want:  []string{validRotatingBotToken, validRotatingUserToken, validRotatingRefreshToken},
		},
		{
			name:  "invalid rotating pattern - short payload",
			input: fmt.Sprintf("%s token - '%s'\n%s token - '%s'\n%s token - '%s'\n", keyword, invalidRotatingBotToken, keyword, invalidRotatingUserToken, keyword, invalidRotatingRefreshToken),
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

func TestSlack_VerifyRouting(t *testing.T) {
	tests := []struct {
		name          string
		token         string
		wantTokenType string
		wantRequests  int
		wantVerified  bool
	}{
		{
			name:          "rotating bot token is verified against auth.test",
			token:         validRotatingBotToken,
			wantTokenType: "Slack Rotating Bot Token",
			wantRequests:  1,
			wantVerified:  true,
		},
		{
			name:          "rotating user token is verified against auth.test",
			token:         validRotatingUserToken,
			wantTokenType: "Slack Rotating User Token",
			wantRequests:  1,
			wantVerified:  true,
		},
		{
			// Refresh tokens are not access tokens, so they must never be
			// sent to auth.test. They are reported unverified with no
			// verification error.
			name:          "rotating refresh token skips auth.test",
			token:         validRotatingRefreshToken,
			wantTokenType: "Slack Rotating Refresh Token",
			wantRequests:  0,
			wantVerified:  false,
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
							Body:       io.NopCloser(strings.NewReader(`{"ok": true, "team": "ct.org", "user": "marge.haskell.bridge"}`)),
							StatusCode: http.StatusOK,
						}, nil
					},
				},
			}
			d := Scanner{client: client}

			results, err := d.FromData(context.Background(), true, []byte(fmt.Sprintf("slack token - '%s'", test.token)))
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("expected 1 result, got %d", len(results))
			}
			result := results[0]

			if len(requests) != test.wantRequests {
				t.Errorf("expected %d verification requests, got %d", test.wantRequests, len(requests))
			}
			if test.wantRequests > 0 {
				req := requests[0]
				if req.URL.String() != verifyURL {
					t.Errorf("expected verification request to %s, got %s", verifyURL, req.URL.String())
				}
				if got := req.Header.Get("Authorization"); got != "Bearer "+test.token {
					t.Errorf("expected Authorization header to carry the token, got %q", got)
				}
			}
			if result.Verified != test.wantVerified {
				t.Errorf("expected Verified=%v, got %v", test.wantVerified, result.Verified)
			}
			if err := result.VerificationError(); err != nil {
				t.Errorf("expected no verification error, got %v", err)
			}
			if got := result.ExtraData["token_type"]; got != test.wantTokenType {
				t.Errorf("expected token_type %q, got %q", test.wantTokenType, got)
			}
		})
	}
}
