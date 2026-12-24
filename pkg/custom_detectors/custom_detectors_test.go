package custom_detectors

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/cache/simple"
	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/verifierauth/verifierauthtest"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/custom_detectorspb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/protoyaml"
	"github.com/trufflesecurity/trufflehog/v3/pkg/verificationcache"
)

func TestCustomRegexTemplateParsing(t *testing.T) {
	testCustomRegexTemplateYaml := `name: Internal bi tool
keywords:
- secret_v1_
- pat_v2_
regex:
  id_pat_example: ([a-zA-Z0-9]{32})
  secret_pat_example: ([a-zA-Z0-9]{32})
verify:
- endpoint: http://localhost:8000/{id_pat_example}
  unsafe: true
  headers:
  - 'Authorization: Bearer {secret_pat_example.0}'
  successRanges:
  - 200-250
  - '288'`

	var got custom_detectorspb.CustomRegex
	assert.NoError(t, protoyaml.UnmarshalStrict([]byte(testCustomRegexTemplateYaml), &got))
	assert.Equal(t, "Internal bi tool", got.Name)
	assert.Equal(t, []string{"secret_v1_", "pat_v2_"}, got.Keywords)
	assert.Equal(t, map[string]string{
		"id_pat_example":     "([a-zA-Z0-9]{32})",
		"secret_pat_example": "([a-zA-Z0-9]{32})",
	}, got.Regex)
	assert.Equal(t, 1, len(got.Verify))
	assert.Equal(t, "http://localhost:8000/{id_pat_example}", got.Verify[0].Endpoint)
	assert.Equal(t, true, got.Verify[0].Unsafe)
	assert.Equal(t, []string{"Authorization: Bearer {secret_pat_example.0}"}, got.Verify[0].Headers)
	assert.Equal(t, []string{"200-250", "288"}, got.Verify[0].SuccessRanges)
}

func TestCustomRegexTemplateParsingWithRotatedRanges(t *testing.T) {
	testYaml := `name: test
keywords:
- secret
regex:
  token: ([a-zA-Z0-9]{32})
verify:
- endpoint: http://localhost:8000/
  unsafe: true
  headers:
  - 'Authorization: Bearer token'
  successRanges:
  - '200'
  rotatedRanges:
  - '401'
  - 403-404`

	var got custom_detectorspb.CustomRegex
	assert.NoError(t, protoyaml.UnmarshalStrict([]byte(testYaml), &got))
	assert.Equal(t, 1, len(got.Verify))
	assert.Equal(t, []string{"200"}, got.Verify[0].SuccessRanges)
	assert.Equal(t, []string{"401", "403-404"}, got.Verify[0].RotatedRanges)
}

func TestCustomRegexWebhookParsing(t *testing.T) {
	testCustomRegexWebhookYaml := `name: Internal bi tool
keywords:
- secret_v1_
- pat_v2_
regex:
  id_pat_example: ([a-zA-Z0-9]{32})
  secret_pat_example: ([a-zA-Z0-9]{32})
verify:
- endpoint: http://localhost:8000/
  unsafe: true
  headers:
  - 'Authorization: Bearer token'`

	var got custom_detectorspb.CustomRegex
	assert.NoError(t, protoyaml.UnmarshalStrict([]byte(testCustomRegexWebhookYaml), &got))
	assert.Equal(t, "Internal bi tool", got.Name)
	assert.Equal(t, []string{"secret_v1_", "pat_v2_"}, got.Keywords)
	assert.Equal(t, map[string]string{
		"id_pat_example":     "([a-zA-Z0-9]{32})",
		"secret_pat_example": "([a-zA-Z0-9]{32})",
	}, got.Regex)
	assert.Equal(t, 1, len(got.Verify))
	assert.Equal(t, "http://localhost:8000/", got.Verify[0].Endpoint)
	assert.Equal(t, true, got.Verify[0].Unsafe)
	assert.Equal(t, []string{"Authorization: Bearer token"}, got.Verify[0].Headers)
}

// TestCustomDetectorsParsing tests the full `detectors` configuration.
func TestCustomDetectorsParsing(t *testing.T) {
	// TODO: Support both template and webhook.
	testYamlConfig := `detectors:
- name: Internal bi tool
  keywords:
  - secret_v1_
  - pat_v2_
  regex:
    id_pat_example: ([a-zA-Z0-9]{32})
    secret_pat_example: ([a-zA-Z0-9]{32})
  verify:
  - endpoint: http://localhost:8000/
    unsafe: true
    headers:
    - 'Authorization: Bearer token'`

	var messages custom_detectorspb.CustomDetectors
	assert.NoError(t, protoyaml.UnmarshalStrict([]byte(testYamlConfig), &messages))
	assert.Equal(t, 1, len(messages.Detectors))

	got := messages.Detectors[0]
	assert.Equal(t, "Internal bi tool", got.Name)
	assert.Equal(t, []string{"secret_v1_", "pat_v2_"}, got.Keywords)
	assert.Equal(t, map[string]string{
		"id_pat_example":     "([a-zA-Z0-9]{32})",
		"secret_pat_example": "([a-zA-Z0-9]{32})",
	}, got.Regex)
	assert.Equal(t, 1, len(got.Verify))
	assert.Equal(t, "http://localhost:8000/", got.Verify[0].Endpoint)
	assert.Equal(t, true, got.Verify[0].Unsafe)
	assert.Equal(t, []string{"Authorization: Bearer token"}, got.Verify[0].Headers)
}

func TestFromData_InvalidRegEx(t *testing.T) {
	c := &CustomRegexWebhook{
		CustomRegex: &custom_detectorspb.CustomRegex{
			Name:     "Internal bi tool",
			Keywords: []string{"secret_v1_", "pat_v2_"},
			Regex: map[string]string{
				"test": "!!?(?:?)[a-zA-Z0-9]{32}", // invalid regex
			},
		},
	}

	_, err := c.FromData(context.Background(), false, []byte("test"))
	assert.Error(t, err)
}

func TestProductIndices(t *testing.T) {
	tests := []struct {
		name  string
		input []int
		want  [][]int
	}{
		{
			name:  "zero",
			input: []int{3, 0},
			want:  nil,
		},
		{
			name:  "one input",
			input: []int{3},
			want:  [][]int{{0}, {1}, {2}},
		},
		{
			name:  "two inputs",
			input: []int{3, 2},
			want: [][]int{
				{0, 0}, {1, 0}, {2, 0},
				{0, 1}, {1, 1}, {2, 1},
			},
		},
		{
			name:  "three inputs",
			input: []int{3, 2, 3},
			want: [][]int{
				{0, 0, 0}, {1, 0, 0}, {2, 0, 0},
				{0, 1, 0}, {1, 1, 0}, {2, 1, 0},
				{0, 0, 1}, {1, 0, 1}, {2, 0, 1},
				{0, 1, 1}, {1, 1, 1}, {2, 1, 1},
				{0, 0, 2}, {1, 0, 2}, {2, 0, 2},
				{0, 1, 2}, {1, 1, 2}, {2, 1, 2},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := productIndices(tt.input...)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestProductIndicesMax(t *testing.T) {
	got := productIndices(2, 3, 4, 5, 6)
	assert.GreaterOrEqual(t, 2*3*4*5*6, maxTotalMatches)
	assert.Equal(t, maxTotalMatches, len(got))
}

func TestPermutateMatches(t *testing.T) {
	tests := []struct {
		name  string
		input map[string][][]string
		want  []map[string][]string
	}{
		{
			name:  "two matches",
			input: map[string][][]string{"foo": {{"matchA"}, {"matchB"}}, "bar": {{"matchC"}}},
			want: []map[string][]string{
				{"foo": {"matchA"}, "bar": {"matchC"}},
				{"foo": {"matchB"}, "bar": {"matchC"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := permutateMatches(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDetector(t *testing.T) {
	detector, err := NewWebhookCustomRegex(&custom_detectorspb.CustomRegex{
		Name: "test",
		// "password" is normally flagged as a false positive, but CustomRegex
		// should allow the user to decide and report it as a result.
		Keywords: []string{"password"},
		Regex:    map[string]string{"regex": "password=\"(.*)\""},
	})
	assert.NoError(t, err)
	results, err := detector.FromData(context.Background(), false, []byte(`password="123456"`))
	assert.NoError(t, err)
	assert.Equal(t, 1, len(results))
	assert.Equal(t, results[0].Raw, []byte(`123456`))
	assert.Equal(t, map[string]string{"regex": "123456"}, results[0].SecretParts)
}

func TestDetectorPrimarySecret(t *testing.T) {
	detector, err := NewWebhookCustomRegex(&custom_detectorspb.CustomRegex{
		Name:             "test",
		Keywords:         []string{"secret"},
		Regex:            map[string]string{"id": "id_[A-Z0-9]{10}_yy", "secret": "secret_[A-Z0-9]{10}_yy"},
		PrimaryRegexName: "secret",
	})
	assert.NoError(t, err)
	results, err := detector.FromData(context.Background(), false, []byte(`
	// getData returns id and secret
	func getData()(string, string){
    	return "id_ALPHA10100_yy", "secret_YI7C90ACY1_yy"
	}
	`))
	assert.NoError(t, err)
	assert.Equal(t, 1, len(results))
	assert.Equal(t, "secret_YI7C90ACY1_yy", results[0].GetPrimarySecretValue())
	assert.Equal(t, map[string]string{
		"id":     "id_ALPHA10100_yy",
		"secret": "secret_YI7C90ACY1_yy",
	}, results[0].SecretParts)
}

func TestDetectorPrimarySecretFullMatch(t *testing.T) {
	tests := []struct {
		name  string
		input *custom_detectorspb.CustomRegex
		chunk []byte
		want  string
	}{
		{
			name: "primary regex full match",
			input: &custom_detectorspb.CustomRegex{
				Name:             "test",
				Keywords:         []string{"secret"},
				Regex:            map[string]string{"secret": `secret *= *"([^"\r\n]+)"`},
				PrimaryRegexName: "secret",
			},
			chunk: []byte(`
			// some code
			secret="mysecret"
			// some code
			`),
			want: `secret="mysecret"`,
		},
		{
			name: "primary regex full match multiline",
			input: &custom_detectorspb.CustomRegex{
				Name:             "test",
				Keywords:         []string{"secret"},
				Regex:            map[string]string{"secret": `secret *= *"([^"]+)"`},
				PrimaryRegexName: "secret",
			},
			chunk: []byte(`
			// some code
			secret="mysecret
			thatspansmultiplelines"
			// some code
			`),
			want: `secret="mysecret
			thatspansmultiplelines"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detector, err := NewWebhookCustomRegex(tt.input)
			assert.NoError(t, err)
			results, err := detector.FromData(context.Background(), false, tt.chunk)
			assert.NoError(t, err)
			assert.Equal(t, 1, len(results))
			assert.Equal(t, tt.want, results[0].GetPrimarySecretValue())
		})
	}
}

// TestDetectorSecretParts checks that each named regex becomes one entry in SecretParts.
func TestDetectorSecretParts(t *testing.T) {
	t.Parallel()

	t.Run("capture group", func(t *testing.T) {
		t.Parallel()
		detector, err := NewWebhookCustomRegex(&custom_detectorspb.CustomRegex{
			Name:     "test",
			Keywords: []string{"secret"},
			Regex:    map[string]string{"secret": `secret *= *"([^"\r\n]+)"`},
		})
		require.NoError(t, err)

		results, err := detector.FromData(context.Background(), false, []byte(`secret="mysecret"`))
		require.NoError(t, err)
		require.Len(t, results, 1)
		assert.Equal(t, map[string]string{"secret": "mysecret"}, results[0].SecretParts)
		assert.Equal(t, `secret="mysecret"`, results[0].GetPrimarySecretValue())
	})

	t.Run("no capture group", func(t *testing.T) {
		t.Parallel()
		detector, err := NewWebhookCustomRegex(&custom_detectorspb.CustomRegex{
			Name:     "test",
			Keywords: []string{"hog"},
			Regex:    map[string]string{"token": `hog_[A-Za-z0-9]{8}`},
		})
		require.NoError(t, err)

		results, err := detector.FromData(context.Background(), false, []byte("prefix hog_abcd1234 suffix"))
		require.NoError(t, err)
		require.Len(t, results, 1)
		assert.Equal(t, map[string]string{"token": "hog_abcd1234"}, results[0].SecretParts)
		assert.Equal(t, []byte("hog_abcd1234"), results[0].Raw)
	})

	t.Run("verified multi-part", func(t *testing.T) {
		t.Parallel()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(ts.Close)

		detector, err := NewWebhookCustomRegex(&custom_detectorspb.CustomRegex{
			Name:     "test",
			Keywords: []string{"secret"},
			Regex: map[string]string{
				"id":     `id_([A-Z]{4})`,
				"secret": `secret_([A-Z]{4})`,
			},
			Verify: []*custom_detectorspb.VerifierConfig{{
				Endpoint: ts.URL,
				Unsafe:   true,
			}},
		})
		require.NoError(t, err)

		results, err := detector.FromData(context.Background(), true, []byte("id_ABCD secret_WXYZ"))
		require.NoError(t, err)
		require.Len(t, results, 1)
		assert.True(t, results[0].Verified)
		assert.Equal(t, map[string]string{
			"id":     "ABCD",
			"secret": "WXYZ",
		}, results[0].SecretParts)
		assert.Equal(t, []byte("ABCDWXYZ"), results[0].Raw)
	})
}

func TestDetectorValidations(t *testing.T) {
	type args struct {
		CustomRegex *custom_detectorspb.CustomRegex
		Data        string
	}

	tests := []struct {
		name  string
		input args
		want  []detectors.Result
	}{
		{
			name: "custom validation - contains digit",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsDigit: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: MyStr0ngP@ssword!
						End of file`,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_CustomRegex,
					DetectorName: "test",
					Verified:     false,
					Raw:          []byte("MyStr0ngP@ssword!"),
					SecretParts:  map[string]string{"password": "MyStr0ngP@ssword!"},
				},
			},
		},
		{
			name: "custom validation - does not contains digit",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsDigit: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: MyStrongPassword!
						End of file`,
			},
			want: nil,
		},
		{
			name: "custom validation - contains lowercase",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsLowercase: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: MyStrongPassword!
						End of file`,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_CustomRegex,
					DetectorName: "test",
					Verified:     false,
					Raw:          []byte("MyStrongPassword!"),
					SecretParts:  map[string]string{"password": "MyStrongPassword!"},
				},
			},
		},
		{
			name: "custom validation - does not contains lowercase",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsLowercase: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: MYSTRONGPASSWORD!
						End of file`,
			},
			want: nil,
		},
		{
			name: "custom validation - contains uppercase",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsUppercase: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: MyStrongPassword!
						End of file`,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_CustomRegex,
					DetectorName: "test",
					Verified:     false,
					Raw:          []byte("MyStrongPassword!"),
					SecretParts:  map[string]string{"password": "MyStrongPassword!"},
				},
			},
		},
		{
			name: "custom validation - does not contains uppercase",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsUppercase: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: mystrongpassword!
						End of file`,
			},
			want: nil,
		},
		{
			name: "custom validation - contains special character",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsSpecialChar: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: MyStr@ngP@ssword!
						End of file`,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_CustomRegex,
					DetectorName: "test",
					Verified:     false,
					Raw:          []byte("MyStr@ngP@ssword!"),
					SecretParts:  map[string]string{"password": "MyStr@ngP@ssword!"},
				},
			},
		},
		{
			name: "custom validation - does not contains special character",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsSpecialChar: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: MyStrongPassword
						End of file`,
			},
			want: nil,
		},
		{
			name: "custom validation - contains uppercase and special characters",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsUppercase:   true,
							ContainsSpecialChar: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: MyStrongP@ssword
						End of file`,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_CustomRegex,
					DetectorName: "test",
					Verified:     false,
					Raw:          []byte("MyStrongP@ssword"),
					SecretParts:  map[string]string{"password": "MyStrongP@ssword"},
				},
			},
		},
		{
			name: "custom validation - contains uppercase but does not contain special characters",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsUppercase:   true,
							ContainsSpecialChar: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: MyStrongPassword
						End of file`,
			},
			want: nil,
		},
		{
			name: "custom validation - wrong regex name in validations",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password"},
					Regex:    map[string]string{"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"wrong": {
							ContainsUppercase: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: mystrongp@ssword
						End of file`,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_CustomRegex,
					DetectorName: "test",
					Verified:     false,
					Raw:          []byte("mystrongp@ssword"),
					SecretParts:  map[string]string{"password": "mystrongp@ssword"},
				},
			},
		},
		{
			name: "custom validation - multiple regex validations",
			input: args{
				CustomRegex: &custom_detectorspb.CustomRegex{
					Name:     "test",
					Keywords: []string{"password", "api_key"},
					Regex: map[string]string{
						"password": `([A-Za-z0-9!@#$%^&*()_+=\-]{12,})`,
						"api_key":  `([a-f0-9_-]{32})`,
					},
					Validations: map[string]*custom_detectorspb.ValidationConfig{
						"password": {
							ContainsUppercase:   true,
							ContainsSpecialChar: true,
						},
						"api_key": {
							ContainsSpecialChar: true,
						},
					},
				},
				Data: `This is custom example
						This file has a random text and maybe a secret
						Password: MyStrongP@ssword
						API_Key: c392c9837d69b44c764cbf260b-e6184 // should be detected
						API_Key: c392c9837d69b44c764cbf260be6184 // should be filtered by validation
						End of file`,
			},
			want: []detectors.Result{
				{
					DetectorType: detector_typepb.DetectorType_CustomRegex,
					DetectorName: "test",
					Verified:     false,
					Raw:          []byte("c392c9837d69b44c764cbf260b-e6184MyStrongP@ssword"),
					SecretParts: map[string]string{
						"api_key":  "c392c9837d69b44c764cbf260b-e6184",
						"password": "MyStrongP@ssword",
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detector, err := NewWebhookCustomRegex(tt.input.CustomRegex)
			assert.NoError(t, err)
			results, err := detector.FromData(context.Background(), false, []byte(tt.input.Data))
			assert.NoError(t, err)

			ignoreOpts := cmp.Options{
				cmpopts.IgnoreUnexported(detectors.Result{}),
				cmpopts.IgnoreFields(detectors.Result{}, "ExtraData"),
			}
			if diff := cmp.Diff(results, tt.want, ignoreOpts); diff != "" {
				t.Errorf("CustomDetector.FromData() %s diff: (-got +want)\n%s", tt.name, diff)
			}
		})
	}
}

func TestNewWebhookCustomRegex_Validation(t *testing.T) {
	t.Parallel()

	// A known-good baseline; each test case mutates exactly one thing to trigger a specific validator.
	base := func() *custom_detectorspb.CustomRegex {
		return &custom_detectorspb.CustomRegex{
			Name:     "ok",
			Keywords: []string{"kw"},
			Regex: map[string]string{
				"main": `\btoken_[a-z]+\b`,
			},
			PrimaryRegexName: "main",
			ExcludeRegexesCapture: []string{
				`^skip_.*$`,
			},
			ExcludeRegexesMatch: []string{
				`^ignore_.*$`,
			},
			Verify: []*custom_detectorspb.VerifierConfig{
				{
					Endpoint: "https://example.com/verify",
					Unsafe:   false,
					Headers:  []string{"Authorization: Bearer x"},
				},
			},
		}
	}

	tests := []struct {
		name          string
		mutate        func(*custom_detectorspb.CustomRegex)
		wantErr       bool
		wantErrSubstr string // substring expected in error
	}{
		{
			name:   "Validate everything ok",
			mutate: func(pb *custom_detectorspb.CustomRegex) {},
		},
		{
			name: "ValidateKeywords: no keywords",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Keywords = nil
			},
			wantErr:       true,
			wantErrSubstr: "no keywords",
		},
		{
			name: "ValidateKeywords: empty keyword",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Keywords = []string{""}
			},
			wantErr:       true,
			wantErrSubstr: "empty keyword",
		},
		{
			name: "ValidateRegex: no regex",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Regex = nil
			},
			wantErr:       true,
			wantErrSubstr: "no regex",
		},
		{
			name: "ValidateRegex: invalid regex in map",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Regex = map[string]string{"main": "("} // invalid
			},
			wantErr:       true,
			wantErrSubstr: "regex 'main':",
		},
		{
			name: "ValidateRegexSlice: invalid exclude_regexes_capture",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.ExcludeRegexesCapture = []string{"("} // invalid
			},
			wantErr:       true,
			wantErrSubstr: "regex '1':",
		},
		{
			name: "ValidateRegexSlice: invalid exclude_regexes_match",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.ExcludeRegexesMatch = []string{"("} // invalid
			},
			wantErr:       true,
			wantErrSubstr: "regex '1':",
		},
		{
			name: "ValidatePrimaryRegexName: unknown primary regex name",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.PrimaryRegexName = "does-not-exist"
			},
			wantErr:       true,
			wantErrSubstr: `unknown primary regex name: "does-not-exist"`,
		},
		{
			name: "ValidateVerifyEndpoint: empty endpoint",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Verify = []*custom_detectorspb.VerifierConfig{
					{Endpoint: "", Unsafe: false, Headers: []string{"A: b"}},
				}
			},
			wantErr:       true,
			wantErrSubstr: "no endpoint",
		},
		{
			name: "ValidateVerifyEndpoint: http endpoint without unsafe=true",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Verify = []*custom_detectorspb.VerifierConfig{
					{Endpoint: "http://example.com/verify", Unsafe: false, Headers: []string{"A: b"}},
				}
			},
			wantErr:       true,
			wantErrSubstr: "http endpoint must have unsafe=true",
		},
		{
			name: "ValidateVerifyHeaders: header missing colon",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Verify = []*custom_detectorspb.VerifierConfig{
					{Endpoint: "https://example.com/verify", Unsafe: false, Headers: []string{"Authorization Bearer x"}},
				}
			},
			wantErr:       true,
			wantErrSubstr: `must contain a colon`,
		},
		{
			name: "ValidateVerifyRanges: invalid successRanges",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Verify = []*custom_detectorspb.VerifierConfig{
					{Endpoint: "https://example.com/verify", Headers: []string{"A: b"}, SuccessRanges: []string{"abc"}},
				}
			},
			wantErr:       true,
			wantErrSubstr: "unable to convert http code to int",
		},
		{
			name: "ValidateVerifyRanges: invalid rotatedRanges",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Verify = []*custom_detectorspb.VerifierConfig{
					{Endpoint: "https://example.com/verify", Headers: []string{"A: b"}, RotatedRanges: []string{"999"}},
				}
			},
			wantErr:       true,
			wantErrSubstr: "invalid http status code",
		},
		{
			name: "VerifierAuth: valid with a tokenHeader the headers do not use",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Verify[0].Auth = ropcAuth("https://idp.example.com/token", "X-Auth-Proxy-Token")
			},
		},
		{
			name: "VerifierAuth: http token endpoint without unsafe=true",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Verify[0].Auth = ropcAuth("http://idp.example.com/token", "X-Auth-Proxy-Token")
			},
			wantErr:       true,
			wantErrSubstr: "oauth2 tokenEndpoint: http endpoint must have unsafe=true",
		},
		{
			name: "VerifierAuth: incomplete ropc credentials",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Verify[0].Auth = ropcAuth("https://idp.example.com/token", "X-Auth-Proxy-Token")
				pb.Verify[0].Auth.GetOauth2().GetRopc().Username = ""
			},
			wantErr:       true,
			wantErrSubstr: "oauth2 ropc username is required",
		},
		{
			name: "VerifierAuth: headers entry for the default token header",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Verify[0].Auth = ropcAuth("https://idp.example.com/token", "")
			},
			wantErr:       true,
			wantErrSubstr: `header "Authorization: Bearer x" is the oauth2 tokenHeader`,
		},
		{
			name: "VerifierAuth: headers entry for a custom token header in another case",
			mutate: func(pb *custom_detectorspb.CustomRegex) {
				pb.Verify[0].Headers = []string{"x-auth-proxy-token: static"}
				pb.Verify[0].Auth = ropcAuth("https://idp.example.com/token", "X-Auth-Proxy-Token")
			},
			wantErr:       true,
			wantErrSubstr: "is the oauth2 tokenHeader",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pb := base()
			tt.mutate(pb)

			got, err := NewWebhookCustomRegex(pb)
			if (err != nil) != tt.wantErr {
				t.Fatalf("expected error=%v, got error=%v (result=%#v)", tt.wantErr, err != nil, got)
			}
			if tt.wantErr && got != nil {
				t.Fatalf("expected nil result on error, got=%#v", got)
			}
			if tt.wantErr && !strings.Contains(err.Error(), tt.wantErrSubstr) {
				t.Fatalf("error mismatch:\n  got:  %q\n  want substring: %q", err.Error(), tt.wantErrSubstr)
			}
		})
	}
}

func TestNewWebhookCustomRegex_EnsurePrimaryRegexNameSet(t *testing.T) {
	t.Parallel()

	pb := &custom_detectorspb.CustomRegex{
		Name:     "test",
		Keywords: []string{"kw"},
		Regex: map[string]string{
			"regex_a": `regex_a`,
			"regex_b": `regex_b`,
		},
		// PrimaryRegexName is not set.
	}

	detector, err := NewWebhookCustomRegex(pb)
	assert.NoError(t, err)
	assert.Equal(t, "regex_a", detector.GetPrimaryRegexName(), "expected PrimaryRegexName to be set to regex_a")
}

func TestVerificationWithConfigurableRanges(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		serverStatus  int
		successRanges []string
		rotatedRanges []string
		wantVerified  bool
		wantVerifyErr bool
	}{
		{
			name:          "backward compat: no ranges, 200 -> verified",
			serverStatus:  200,
			wantVerified:  true,
			wantVerifyErr: false,
		},
		{
			name:          "backward compat: no ranges, 401 -> unverified",
			serverStatus:  401,
			wantVerified:  false,
			wantVerifyErr: false,
		},
		{
			name:          "successRanges match -> verified",
			serverStatus:  201,
			successRanges: []string{"200-202"},
			wantVerified:  true,
			wantVerifyErr: false,
		},
		{
			name:          "rotatedRanges match -> not verified, no error",
			serverStatus:  401,
			successRanges: []string{"200"},
			rotatedRanges: []string{"401", "403"},
			wantVerified:  false,
			wantVerifyErr: false,
		},
		{
			name:          "neither match -> not verified, verification error",
			serverStatus:  500,
			successRanges: []string{"200"},
			rotatedRanges: []string{"401"},
			wantVerified:  false,
			wantVerifyErr: true,
		},
		{
			name:          "successRanges range boundary inclusive",
			serverStatus:  250,
			successRanges: []string{"200-250"},
			wantVerified:  true,
			wantVerifyErr: false,
		},
		{
			name:          "only successRanges: non-match means rotated",
			serverStatus:  401,
			successRanges: []string{"200"},
			wantVerified:  false,
			wantVerifyErr: false,
		},
		{
			name:          "only rotatedRanges: non-match means live",
			serverStatus:  200,
			rotatedRanges: []string{"401", "403"},
			wantVerified:  true,
			wantVerifyErr: false,
		},
		{
			name:          "only rotatedRanges: match means rotated",
			serverStatus:  401,
			rotatedRanges: []string{"401"},
			wantVerified:  false,
			wantVerifyErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.serverStatus)
				_, _ = w.Write([]byte(`{"status":"ok"}`))
			}))
			defer ts.Close()

			detector, err := NewWebhookCustomRegex(&custom_detectorspb.CustomRegex{
				Name:     "test",
				Keywords: []string{"secret"},
				Regex:    map[string]string{"token": `(secret_[a-zA-Z0-9]{10})`},
				Verify: []*custom_detectorspb.VerifierConfig{
					{
						Endpoint:      ts.URL,
						Unsafe:        true,
						Headers:       []string{"Authorization: Bearer test"},
						SuccessRanges: tt.successRanges,
						RotatedRanges: tt.rotatedRanges,
					},
				},
			})
			assert.NoError(t, err)

			results, err := detector.FromData(context.Background(), true, []byte("secret_ABCDEFGHIJ"))
			assert.NoError(t, err)
			assert.Equal(t, 1, len(results), "expected exactly one result")

			result := results[0]
			assert.Equal(t, tt.wantVerified, result.Verified, "Verified mismatch")
			if tt.wantVerifyErr {
				assert.NotNil(t, result.VerificationError(), "expected a verification error")
			} else {
				assert.Nil(t, result.VerificationError(), "expected no verification error")
			}
		})
	}
}

func TestVerificationMixedRangedAndLegacyVerifiers(t *testing.T) {
	t.Parallel()

	// Verifier 1 has ranges configured but returns a status matching neither.
	// Verifier 2 is legacy (no ranges) and returns 200.
	// The result should be Verified=true with NO verification error.
	tsRanged := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer tsRanged.Close()

	tsLegacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`ok`))
	}))
	defer tsLegacy.Close()

	detector, err := NewWebhookCustomRegex(&custom_detectorspb.CustomRegex{
		Name:     "test",
		Keywords: []string{"secret"},
		Regex:    map[string]string{"token": `(secret_[a-zA-Z0-9]{10})`},
		Verify: []*custom_detectorspb.VerifierConfig{
			{
				Endpoint:      tsRanged.URL,
				Unsafe:        true,
				Headers:       []string{"A: b"},
				SuccessRanges: []string{"200"},
				RotatedRanges: []string{"401"},
			},
			{
				Endpoint: tsLegacy.URL,
				Unsafe:   true,
				Headers:  []string{"A: b"},
			},
		},
	})
	assert.NoError(t, err)

	results, err := detector.FromData(context.Background(), true, []byte("secret_ABCDEFGHIJ"))
	assert.NoError(t, err)
	assert.Equal(t, 1, len(results))
	assert.True(t, results[0].Verified, "expected Verified=true from legacy fallback")
	assert.Nil(t, results[0].VerificationError(), "legacy success must not produce a spurious verification error")
}

// ropcAuth builds a verify auth config for the ROPC grant against
// tokenEndpoint. An empty tokenHeader means the default, Authorization.
func ropcAuth(tokenEndpoint, tokenHeader string) *custom_detectorspb.VerifierAuth {
	return &custom_detectorspb.VerifierAuth{
		AuthConfig: &custom_detectorspb.VerifierAuth_Oauth2{
			Oauth2: &custom_detectorspb.OAuth2Config{
				TokenEndpoint: tokenEndpoint,
				TokenHeader:   tokenHeader,
				GrantConfig: &custom_detectorspb.OAuth2Config_Ropc{
					Ropc: &custom_detectorspb.ROPCConfig{
						Username: "svc-scanner",
						Password: "svc-password",
						ClientId: "scanner-client",
					},
				},
			},
		},
	}
}

func TestCustomRegexParsingWithVerifierAuth(t *testing.T) {
	testYaml := `name: test
keywords:
- secret
regex:
  token: ([a-zA-Z0-9]{32})
verify:
- endpoint: https://verify.example.com/
  auth:
    oauth2:
      tokenEndpoint: https://idp.example.com/oauth2/token
      tokenHeader: X-Auth-Proxy-Token
      ropc:
        username: svc-scanner
        password: svc-password
        clientId: scanner-client
        clientSecret: client-secret
        scope: verify openid`

	var got custom_detectorspb.CustomRegex
	require.NoError(t, protoyaml.UnmarshalStrict([]byte(testYaml), &got))
	require.Len(t, got.Verify, 1)
	oauth2 := got.Verify[0].GetAuth().GetOauth2()
	require.NotNil(t, oauth2)
	assert.Equal(t, "https://idp.example.com/oauth2/token", oauth2.GetTokenEndpoint())
	assert.Equal(t, "X-Auth-Proxy-Token", oauth2.GetTokenHeader())
	assert.Equal(t, "svc-scanner", oauth2.GetRopc().GetUsername())
	assert.Equal(t, "svc-password", oauth2.GetRopc().GetPassword())
	assert.Equal(t, "scanner-client", oauth2.GetRopc().GetClientId())
	assert.Equal(t, "client-secret", oauth2.GetRopc().GetClientSecret())
	assert.Equal(t, "verify openid", oauth2.GetRopc().GetScope())
}

// clientCredentialsYAML is a custom detector that authenticates with the
// client credentials grant. The placeholders are the verify endpoint, the
// token endpoint and the private key, indented to sit in the block scalar.
const clientCredentialsYAML = `name: test
keywords:
- secret
regex:
  token: (secret_[a-zA-Z0-9]{10})
verify:
- endpoint: %s
  unsafe: true
  successRanges: ["200"]
  rotatedRanges: ["404"]
  auth:
    oauth2:
      tokenEndpoint: %s
      clientCredentials:
        clientId: scanner-client
        privateKey: |
          %s
        keyId: key-1
        scope: verify openid
        audience: https://idp.example.com`

// TestVerification_ClientCredentialsFromYAML goes from YAML with a multi-line
// key to a verdict, and covers what a gateway in front of the verifier does.
func TestVerification_ClientCredentialsFromYAML(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	tests := []struct {
		name         string
		status       int
		wantVerified bool
		wantErr      bool
	}{
		{name: "live secret", status: http.StatusOK, wantVerified: true},
		{name: "dead secret", status: http.StatusNotFound},
		{name: "gateway rejects the token", status: http.StatusUnauthorized, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			idp := verifierauthtest.NewIdP(t)
			var gotToken string
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotToken = r.Header.Get("Authorization")
				w.WriteHeader(tt.status)
			}))
			defer ts.Close()

			indentedKey := strings.ReplaceAll(strings.TrimSpace(keyPEM), "\n", "\n          ")
			var pb custom_detectorspb.CustomRegex
			require.NoError(t, protoyaml.UnmarshalStrict(fmt.Appendf(nil, clientCredentialsYAML, ts.URL, idp.URL, indentedKey), &pb))
			cc := pb.Verify[0].GetAuth().GetOauth2().GetClientCredentials()
			assert.Equal(t, keyPEM, cc.GetPrivateKey())
			assert.Equal(t, "scanner-client", cc.GetClientId())
			assert.Equal(t, "key-1", cc.GetKeyId())
			assert.Equal(t, "verify openid", cc.GetScope())
			assert.Equal(t, "https://idp.example.com", cc.GetAudience())

			detector, err := NewWebhookCustomRegex(&pb)
			require.NoError(t, err)
			result := verifyOne(t, detector)
			assert.Equal(t, "Bearer "+verifierauthtest.AccessToken, gotToken)
			assert.Equal(t, tt.wantVerified, result.Verified)
			assert.Equal(t, tt.wantErr, result.VerificationError() != nil)
		})
	}
}

// newVerifyDetector builds a single-regex custom detector with the given
// verify configs; the data "secret_ABCDEFGHIJ" produces one match.
func newVerifyDetector(t *testing.T, verify ...*custom_detectorspb.VerifierConfig) *CustomRegexWebhook {
	t.Helper()
	detector, err := NewWebhookCustomRegex(&custom_detectorspb.CustomRegex{
		Name:     "test",
		Keywords: []string{"secret"},
		Regex:    map[string]string{"token": `(secret_[a-zA-Z0-9]{10})`},
		Verify:   verify,
	})
	require.NoError(t, err)
	return detector
}

func verifyOne(t *testing.T, detector *CustomRegexWebhook) detectors.Result {
	t.Helper()
	results, err := detector.FromData(context.Background(), true, []byte("secret_ABCDEFGHIJ"))
	require.NoError(t, err)
	require.Len(t, results, 1)
	return results[0]
}

// closedServerURL returns the URL of a server that is no longer listening,
// so requests to it fail with a connection error.
func closedServerURL(t *testing.T) string {
	t.Helper()
	ts := httptest.NewServer(http.NotFoundHandler())
	ts.Close()
	return ts.URL
}

func TestVerification_VerifierAuthSendsTokenAlongsideConfiguredHeaders(t *testing.T) {
	t.Parallel()
	idp := verifierauthtest.NewIdP(t)

	var gotAuthorization, gotToken, gotBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthorization = r.Header.Get("Authorization")
		gotToken = r.Header.Get("X-Auth-Proxy-Token")
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	auth := ropcAuth(idp.URL, "X-Auth-Proxy-Token")
	result := verifyOne(t, newVerifyDetector(t, &custom_detectorspb.VerifierConfig{
		Endpoint: ts.URL,
		Unsafe:   true,
		Headers:  []string{"Authorization: Bearer static"},
		Auth:     auth,
	}))

	assert.True(t, result.Verified)
	assert.NoError(t, result.VerificationError())
	assert.Equal(t, "Bearer "+verifierauthtest.AccessToken, gotToken)
	assert.Equal(t, "Bearer static", gotAuthorization, "configured headers are sent unchanged")
	assert.JSONEq(t, `{"test": {"token": ["secret_ABCDEFGHIJ", "secret_ABCDEFGHIJ"]}}`, gotBody, "the standard body is unchanged")
}

func TestVerification_VerifierAuthTokenFailureIsAVerificationError(t *testing.T) {
	t.Parallel()
	idp := verifierauthtest.NewIdP(t)
	idp.RejectCredentials()

	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	result := verifyOne(t, newVerifyDetector(t, &custom_detectorspb.VerifierConfig{
		Endpoint: ts.URL,
		Unsafe:   true,
		Auth:     ropcAuth(idp.URL, ""),
	}))

	assert.False(t, result.Verified)
	assert.ErrorContains(t, result.VerificationError(), "verifier auth: could not obtain access token")
	assert.True(t, result.VerificationSkipped)
	assert.Zero(t, hits.Load(), "nothing is sent without a token")
}

// A secret checked while no token was available must be verified again once
// tokens are back, not answered from the verification cache.
func TestVerification_TokenFailureIsNotCached(t *testing.T) {
	t.Parallel()

	var idpUp atomic.Bool
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !idpUp.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"token","token_type":"Bearer","expires_in":300}`)
	}))
	defer idp.Close()

	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cache := verificationcache.New(simple.NewCache[detectors.Result](), &verificationcache.InMemoryMetrics{})
	verify := func() detectors.Result {
		// A new detector each time, so the token backoff does not slow the
		// test down. The cache is shared.
		detector := newVerifyDetector(t, &custom_detectorspb.VerifierConfig{
			Endpoint: ts.URL,
			Unsafe:   true,
			Auth:     ropcAuth(idp.URL, ""),
		})
		results, err := cache.FromData(logContext.Background(), detector, true, false, []byte("secret_ABCDEFGHIJ"))
		require.NoError(t, err)
		require.Len(t, results, 1)
		return results[0]
	}

	result := verify()
	assert.False(t, result.Verified)
	assert.Error(t, result.VerificationError())

	idpUp.Store(true)
	result = verify()
	assert.True(t, result.Verified)
	assert.NoError(t, result.VerificationError())
	assert.False(t, result.VerificationFromCache)

	// The real verdict is cached as before.
	result = verify()
	assert.True(t, result.Verified)
	assert.True(t, result.VerificationFromCache)
	assert.Equal(t, int32(1), hits.Load())
}

// Only a result that never reached any verifier counts as skipped.
func TestVerification_TokenFailureWithOtherVerifiers(t *testing.T) {
	t.Parallel()
	idp := verifierauthtest.NewIdP(t)
	idp.RejectCredentials()

	status := func(code int) string {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		t.Cleanup(ts.Close)
		return ts.URL
	}
	noToken := func() *custom_detectorspb.VerifierConfig {
		return &custom_detectorspb.VerifierConfig{Endpoint: status(http.StatusOK), Unsafe: true, Auth: ropcAuth(idp.URL, "")}
	}

	tests := []struct {
		name        string
		verify      []*custom_detectorspb.VerifierConfig
		wantErr     bool
		wantSkipped bool
	}{
		{
			name:        "no token for either verifier",
			verify:      []*custom_detectorspb.VerifierConfig{noToken(), noToken()},
			wantErr:     true,
			wantSkipped: true,
		},
		{
			name:   "no token, then an answer",
			verify: []*custom_detectorspb.VerifierConfig{noToken(), {Endpoint: status(http.StatusNotFound), Unsafe: true}},
		},
		{
			name: "unclear answer, then no token",
			verify: []*custom_detectorspb.VerifierConfig{
				{Endpoint: status(http.StatusInternalServerError), Unsafe: true, SuccessRanges: []string{"200"}, RotatedRanges: []string{"404"}},
				noToken(),
			},
			wantErr: true,
		},
		{
			name:    "no token, then unreachable",
			verify:  []*custom_detectorspb.VerifierConfig{noToken(), {Endpoint: closedServerURL(t), Unsafe: true}},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := verifyOne(t, newVerifyDetector(t, tt.verify...))
			assert.False(t, result.Verified)
			assert.Equal(t, tt.wantErr, result.VerificationError() != nil)
			assert.Equal(t, tt.wantSkipped, result.VerificationSkipped)
		})
	}
}

func TestVerification_RequestErrorRule(t *testing.T) {
	t.Parallel()

	status := func(code int) string {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		t.Cleanup(ts.Close)
		return ts.URL
	}

	tests := []struct {
		name          string
		verify        []*custom_detectorspb.VerifierConfig
		wantVerified  bool
		wantVerifyErr bool
	}{
		{
			name:          "only verifier unreachable -> verification error",
			verify:        []*custom_detectorspb.VerifierConfig{{Endpoint: closedServerURL(t), Unsafe: true}},
			wantVerifyErr: true,
		},
		{
			name: "unreachable, then legacy 200 -> verified, no error",
			verify: []*custom_detectorspb.VerifierConfig{
				{Endpoint: closedServerURL(t), Unsafe: true},
				{Endpoint: status(http.StatusOK), Unsafe: true},
			},
			wantVerified: true,
		},
		{
			name: "legacy 401, then unreachable -> the 401 is the answer, no error",
			verify: []*custom_detectorspb.VerifierConfig{
				{Endpoint: status(http.StatusUnauthorized), Unsafe: true},
				{Endpoint: closedServerURL(t), Unsafe: true},
			},
		},
		{
			name: "ranged non-match, then unreachable -> verification error",
			verify: []*custom_detectorspb.VerifierConfig{
				{Endpoint: status(http.StatusInternalServerError), Unsafe: true, SuccessRanges: []string{"200"}, RotatedRanges: []string{"401"}},
				{Endpoint: closedServerURL(t), Unsafe: true},
			},
			wantVerifyErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := verifyOne(t, newVerifyDetector(t, tt.verify...))
			assert.Equal(t, tt.wantVerified, result.Verified)
			if tt.wantVerifyErr {
				assert.Error(t, result.VerificationError())
			} else {
				assert.NoError(t, result.VerificationError())
			}
		})
	}
}

func BenchmarkProductIndices(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = productIndices(3, 2, 6)
	}
}
