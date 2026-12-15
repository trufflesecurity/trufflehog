package azure_openai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestAzureOpenAI_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name: "Generic environment variables",
			input: `export OPENAI_API_VERSION=2023-07-15-preview
					export OPENAI_API_TYPE=AZURE
					export OPENAI_API_BASE=https://james-test-gpt4.openai.azure.com/
					export OPENAI_API_KEY=3397348fcdcb4a5fbeb6cceb5a6a284f`,
			want: []string{"3397348fcdcb4a5fbeb6cceb5a6a284f:james-test-gpt4.openai.azure.com"},
		},
		{
			name: "Generic non-structured",
			input: `# {'input': ['This is a test query.'], 'engine': 'text-embedding-ada-002'}
					# url /openai/deployments/text-embedding-ada-002/embeddings?api-version=2022-12-01
					# params {'input': ['This is a test query.'], 'encoding_format': 'base64'}
					# headers None
					# message='Request to OpenAI API' method=post path=https://notebook-openai01.openai.azure.com/openai/deployments/text-embedding-ada-002/embeddings?api-version=2022-12-01
					# api_version=2022-12-01 data='{"input": ["This is a test query."], "encoding_format": "base64"}' message='Post details'
					# https://notebook-openai01.openai.azure.com/openai/deployments/text-embedding-ada-002/embeddings?api-version=2022-12-01
					# {'X-OpenAI-Client-User-Agent': '{"bindings_version": "0.27.6", "httplib": "requests", "lang": "python", "lang_version": "3.11.2", "platform": "macOS-13.2-arm64-arm-64bit",
					"publisher": "openai", "uname": "Darwin 22.3.0 Darwin Kernel Version 22.3.0: Thu Jan  5 20:48:54 PST 2023; root:xnu-8792.81.2~2/RELEASE_ARM64_T6000 arm64 arm"}', 'User-Agent': 'OpenAI/v1 PythonBindings/0.27.6', 'api-key': '49eb7c2d3acd41f4ac31fef59ceacbba', 'OpenAI-Debug': 'true', 'Content-Type': 'application/json'}`,
			want: []string{"49eb7c2d3acd41f4ac31fef59ceacbba:notebook-openai01.openai.azure.com"},
		},
		{
			name: "Python",
			input: `import openai

			openai.api_key = '1bb7dff73fe449de829363ea03bab134'
			openai.api_base = "https://hrcop-openai.openai.azure.com/"
			`,
			want: []string{"1bb7dff73fe449de829363ea03bab134:hrcop-openai.openai.azure.com"},
		},
		{
			name: "Python environment variables",
			input: `os.environ["OPENAI_API_TYPE"] = "azure"
					os.environ["OPENAI_API_VERSION"] = "2023-03-15-preview"
					os.environ["OPENAI_API_BASE"] = "https://superhackathonai101-openai.openai.azure.com/"
					os.environ["OPENAI_API_KEY"] = '1bb7dde73fe449de229361ea03bab234'`,
			want: []string{"1bb7dde73fe449de229361ea03bab234:superhackathonai101-openai.openai.azure.com"},
		},
		{
			name: "TypeScript",
			input: `import OpenAI from "openai";
					export const openai = new OpenAI({
					apiKey: "3375e3ad9a874cd6bd954b6f163be84f",
					baseURL:
						"https://kumar-azure.openai.azure.com/openai/deployments/ChatAutoUpdate",
					defaultQuery: { "api-version": "2023-06-01-preview" },
					});`,
			want: []string{"3375e3ad9a874cd6bd954b6f163be84f:kumar-azure.openai.azure.com"},
		},
		{
			name: "OpenAi key name",
			input: `{
					"IsEncrypted": false,
					"Values": {
						"AZURE_OPENAI_ENDPOINT": "https://bcdemo-openai.openai.azure.com/",
						"AZURE_OPENAI_KEY": "57d2de35873840b5ad59d742e90e974e"
					}
					}`,
			want: []string{"57d2de35873840b5ad59d742e90e974e:bcdemo-openai.openai.azure.com"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Errorf("test %q failed: expected keywords %v to be found in the input", test.name, d.Keywords())
				return
			}

			results, err := detectors.DetectAndVerify(context.Background(), d, false, []byte(test.input))
			require.NoError(t, err)

			if len(results) != len(test.want) {
				t.Errorf("mismatch in result count: expected %d, got %d", len(test.want), len(results))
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

func TestAzureOpenAI_Candidates(t *testing.T) {
	const (
		keyA = "3397348fcdcb4a5fbeb6cceb5a6a284f"
		keyB = "57d2de35873840b5ad59d742e90e974e"
	)
	tests := map[string]struct {
		input string
		// RawV2 of each candidate, or "" for none, and the URL it verifies with.
		want [][2]string
	}{
		"every key and URL": {
			input: `AZURE_OPENAI_ENDPOINT=https://one.openai.azure.com/
					AZURE_OPENAI_ENDPOINT=https://two.openai.azure.com/
					AZURE_OPENAI_KEY=` + keyA + `
					OPENAI_API_KEY=` + keyB,
			want: [][2]string{
				{keyA + ":one.openai.azure.com", "one.openai.azure.com"},
				{keyA + ":two.openai.azure.com", "two.openai.azure.com"},
				{keyB + ":one.openai.azure.com", "one.openai.azure.com"},
				{keyB + ":two.openai.azure.com", "two.openai.azure.com"},
			},
		},
		"no URL": {
			input: `AZURE_OPENAI_KEY=` + keyA,
			want:  [][2]string{{"", ""}},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			candidates, err := Scanner{}.Detect(context.Background(), detectors.DetectInputFromBytes([]byte(tc.input)))
			require.NoError(t, err)

			got := make([][2]string, 0, len(candidates))
			for _, c := range candidates {
				assert.Equal(t, map[string]string{"key": string(c.Raw())}, c.SecretParts)
				got = append(got, [2]string{string(c.RawV2()), c.VerificationContext["url"]})
			}
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Each candidate is checked against its own URL only, so only the result naming the URL that worked is verified.
func TestAzureOpenAI_VerifyOwnURL(t *testing.T) {
	const key = "3397348fcdcb4a5fbeb6cceb5a6a284f"
	input := `AZURE_OPENAI_ENDPOINT=https://good.openai.azure.com/
			AZURE_OPENAI_ENDPOINT=https://denied.openai.azure.com/
			AZURE_OPENAI_ENDPOINT=https://broken.openai.azure.com/
			AZURE_OPENAI_KEY=` + key

	var hosts []string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hosts = append(hosts, r.URL.Host)
		rec := httptest.NewRecorder()
		switch r.URL.Host {
		case "good.openai.azure.com":
			_ = json.NewEncoder(rec).Encode(map[string]any{"object": "list", "data": []any{}})
		case "denied.openai.azure.com":
			rec.WriteHeader(http.StatusUnauthorized)
		default:
			rec.WriteHeader(http.StatusInternalServerError)
		}
		return rec.Result(), nil
	})}

	results, err := detectors.DetectAndVerify(context.Background(), Scanner{client: client}, true, []byte(input))
	require.NoError(t, err)
	require.Len(t, results, 3)

	byRawV2 := make(map[string]detectors.Result, len(results))
	for _, r := range results {
		byRawV2[string(r.RawV2)] = r
	}
	good := byRawV2[key+":good.openai.azure.com"]
	assert.True(t, good.Verified)
	assert.NoError(t, good.VerificationError())

	denied := byRawV2[key+":denied.openai.azure.com"]
	assert.False(t, denied.Verified)
	assert.NoError(t, denied.VerificationError())

	broken := byRawV2[key+":broken.openai.azure.com"]
	assert.False(t, broken.Verified)
	assert.Error(t, broken.VerificationError())

	assert.ElementsMatch(t, []string{"good.openai.azure.com", "denied.openai.azure.com", "broken.openai.azure.com"}, hosts)
}

func TestAzureOpenAI_VerifyWithoutURL(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected request")
		return nil, nil
	})}
	results, err := detectors.DetectAndVerify(context.Background(), Scanner{client: client}, true, []byte(`AZURE_OPENAI_KEY=3397348fcdcb4a5fbeb6cceb5a6a284f .openai.azure.com`))
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.False(t, results[0].Verified)
	assert.NoError(t, results[0].VerificationError())
	assert.Nil(t, results[0].RawV2)
}
