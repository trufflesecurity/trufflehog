package akuityplatform

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// Synthetic secrets in the issued format, with valid checksums. Not live
// credentials.
const (
	us1Secret = "akp_us1_Q7mZk2PfX9aLc4TbN8vR1yWd6Hs3Ju5E1UEmSz"
	eu1Secret = "akp_eu1_b4Tn8WqL2zXc7Kd1Rf9Hy3Mv6Pa5Gs0J365miA"
	sh0Secret = "akp_sh0_1a2b3c4dLm9Zq8Xw7Nv6Bc5Tr4Ys3Ku20CvrL8"
)

func TestAkuityPlatform_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "valid pattern - env file",
			input: "AKUITY_API_KEY_ID=k3x9m2p7q4w8z1ab\nAKUITY_API_KEY_SECRET=" + us1Secret,
			want:  []string{us1Secret},
		},
		{
			name:  "valid pattern - quoted",
			input: `api_key_secret = "` + eu1Secret + `"`,
			want:  []string{eu1Secret},
		},
		{
			name:  "valid pattern - self-hosted",
			input: `secret: ` + sh0Secret,
			want:  []string{sh0Secret},
		},
		{
			name:  "finds all matches",
			input: us1Secret + " " + eu1Secret,
			want:  []string{us1Secret, eu1Secret},
		},
		{
			name:  "duplicate secret is reported once",
			input: us1Secret + "\n" + us1Secret,
			want:  []string{us1Secret},
		},
		{
			name:  "invalid pattern - checksum mismatch",
			input: `AKUITY_API_KEY_SECRET=` + us1Secret[:len(us1Secret)-1] + "x",
			want:  nil,
		},
		{
			name:  "invalid pattern - uppercase tag",
			input: `AKUITY_API_KEY_SECRET=akp_US1_` + us1Secret[8:],
			want:  nil,
		},
		{
			name:  "invalid pattern - too short",
			input: `AKUITY_API_KEY_SECRET=` + us1Secret[:len(us1Secret)-2],
			want:  nil,
		},
		{
			name:  "invalid pattern - too long",
			input: `AKUITY_API_KEY_SECRET=` + us1Secret + "A",
			want:  nil,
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

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				if r.Verified {
					t.Errorf("result verified = true, want false")
				}
				if err := r.VerificationError(); err != nil {
					t.Errorf("verification error = %v, want nil", err)
				}
				if r.SecretParts["secret"] != string(r.Raw) {
					t.Errorf("SecretParts[secret] = %q, want %q", r.SecretParts["secret"], r.Raw)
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

func TestAkuityPlatform_SelfHostedIsMarked(t *testing.T) {
	results, err := Scanner{}.FromData(context.Background(), false, []byte(sh0Secret+" "+us1Secret))
	if err != nil || len(results) != 2 {
		t.Fatalf("FromData = %d results, err %v", len(results), err)
	}
	for _, r := range results {
		got := r.ExtraData["deployment"]
		want := ""
		if string(r.Raw) == sh0Secret {
			want = "self-hosted"
		}
		if got != want {
			t.Errorf("%s deployment = %q, want %q", r.Raw, got, want)
		}
	}
}

func TestChecksumKnownVectors(t *testing.T) {
	for _, secret := range []string{us1Secret, eu1Secret, sh0Secret} {
		if len(secret) != 46 {
			t.Errorf("len(%q) = %d, want 46", secret, len(secret))
		}
		if !keyPat.MatchString(secret) {
			t.Errorf("%q did not match the pattern", secret)
		}
		if !validChecksum(secret) {
			t.Errorf("%q failed checksum validation", secret)
		}
	}
}

// The engine drops unverified results that its default false-positive check
// flags, and a random Base62 secret can contain a dictionary word.
func TestAkuityPlatform_RealSecretsAreNotFalsePositives(t *testing.T) {
	d := Scanner{}
	results, err := d.FromData(context.Background(), false, []byte(us1Secret))
	if err != nil || len(results) != 1 {
		t.Fatalf("FromData = %d results, err %v", len(results), err)
	}
	if isFP, reason := detectors.GetFalsePositiveCheck(d)(results[0]); isFP {
		t.Fatalf("secret flagged as false positive: %s", reason)
	}
}
