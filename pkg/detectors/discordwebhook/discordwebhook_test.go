package discordwebhook

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

var (
	validPattern = `
                # Configuration File: config.yaml
                database:
                        host: $DB_HOST
                        port: $DB_PORT
                        username: $DB_USERNAME
                        password: $DB_PASS  # IMPORTANT: Do not share this password publicly

                api:
                        auth_type: ""
                        in: ""
                        discord_hook: "https://discord.com/api/webhooks/144147826297622273/Rz9B09dB7cXxtldzXXfmJY0opIzgeANtGJw08vx5PXrP8BpbOeE5lZ7wx8vVcyacYkEl"
                        base_url: ""
                        response_code: 200

                # Notes:
                # - Remember to rotate the secret every 90 days.
                # - The above credentials should only be used in a secure environment.
        `
	secret = "https://discord.com/api/webhooks/144147826297622273/Rz9B09dB7cXxtldzXXfmJY0opIzgeANtGJw08vx5PXrP8BpbOeE5lZ7wx8vVcyacYkEl"

	validPattern19Digits = `
                # Configuration File: config.yaml
                database:
                        host: $DB_HOST
                        port: $DB_PORT
                        username: $DB_USERNAME
                        password: $DB_PASS  # IMPORTANT: Do not share this password publicly

                api:
                        auth_type: ""
                        in: ""
                        discord_hook: "https://discord.com/api/webhooks/1369248176954937405/Q7bFGgbEMoZ-tRHuA4QHk3xTNC7nrrSmTm8IPjFvkp-ChRj4gi2C9lzvJiUcVlnE48X2"
                        base_url: ""
                        response_code: 200

                # Notes:
                # - Remember to rotate the secret every 90 days.
                # - The above credentials should only be used in a secure environment.
    `
	secret19Digits = "https://discord.com/api/webhooks/1369248176954937405/Q7bFGgbEMoZ-tRHuA4QHk3xTNC7nrrSmTm8IPjFvkp-ChRj4gi2C9lzvJiUcVlnE48X2"

	// 68-character webhook tokens as issued by Discord, with and without underscores.
	webhookToken               = "Rz9B09dB7cXxtldzXXfmJY0opIzgeANtGJw08vx5PXrP8BpbOeE5lZ7wx8vVcyacYkEl"
	webhookTokenWithUnderscore = "Rz9B0_dB7cXxtldzXXfm__0opIzgeANtGJw08v_5PXrP8BpbOeE5lZ7wx8vVcyacYkEl"
)

func TestDiscordWebHook_Pattern(t *testing.T) {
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
			name:  "valid pattern with 19-digit ID",
			input: validPattern19Digits,
			want:  []string{secret19Digits},
		},
		{
			name:  "valid pattern on canary.discord.com",
			input: `discord_hook: "https://canary.discord.com/api/webhooks/144147826297622273/` + webhookToken + `"`,
			want:  []string{"https://canary.discord.com/api/webhooks/144147826297622273/" + webhookToken},
		},
		{
			name:  "valid pattern on ptb.discord.com",
			input: `discord_hook: "https://ptb.discord.com/api/webhooks/1369248176954937405/` + webhookToken + `"`,
			want:  []string{"https://ptb.discord.com/api/webhooks/1369248176954937405/" + webhookToken},
		},
		{
			name:  "valid pattern on discordapp.com",
			input: `discord_hook: "https://discordapp.com/api/webhooks/144147826297622273/` + webhookToken + `"`,
			want:  []string{"https://discordapp.com/api/webhooks/144147826297622273/" + webhookToken},
		},
		{
			name:  "valid pattern on canary.discordapp.com",
			input: `discord_hook: "https://canary.discordapp.com/api/webhooks/144147826297622273/` + webhookToken + `"`,
			want:  []string{"https://canary.discordapp.com/api/webhooks/144147826297622273/" + webhookToken},
		},
		{
			name:  "valid pattern with an API version",
			input: `discord_hook: "https://discord.com/api/v9/webhooks/144147826297622273/` + webhookToken + `"`,
			want:  []string{"https://discord.com/api/v9/webhooks/144147826297622273/" + webhookToken},
		},
		{
			name:  "valid pattern with an API version on discordapp.com",
			input: `discord_hook: "https://discordapp.com/api/v2/webhooks/144147826297622273/` + webhookToken + `"`,
			want:  []string{"https://discordapp.com/api/v2/webhooks/144147826297622273/" + webhookToken},
		},
		{
			name:  "valid pattern with underscores in the token",
			input: `discord_hook: "https://discord.com/api/webhooks/144147826297622273/` + webhookTokenWithUnderscore + `"`,
			want:  []string{"https://discord.com/api/webhooks/144147826297622273/" + webhookTokenWithUnderscore},
		},
		{
			name:  "invalid pattern for a look-alike host",
			input: `See https://discord.com/api/ for docs. discord_hook: "https://example.com/api/webhooks/144147826297622273/` + webhookToken + `"`,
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
