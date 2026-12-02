package pypi

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.MaxSecretSizeProvider = (*Scanner)(nil)

// maxSecretSize overrides the engine's default keyword window (512 bytes) so
// the full token is passed to FromData. The longest token the pattern can
// match is 1027 characters (the "pypi-" prefix, the 22-character TestPyPI
// header, and a 1000-character payload), and project-scoped tokens run well
// past 512 characters; without this the engine truncates the chunk window
// and verification fails. The value leaves headroom over the pattern bound.
const maxSecretSize = 2048

func (s Scanner) MaxSecretSize() int64 { return maxSecretSize }

var (
	defaultClient = common.SaneHttpClient()
	// Make sure that your group is surrounded in boundary characters such as below to reduce false positives.
	// The two headers are the base64 encodings of the pypi.org and
	// test.pypi.org issuers. Project-scoped tokens run well past the old
	// 157-character payload ceiling, so the payload range is wide enough
	// to capture the whole token instead of a truncated prefix that can
	// never verify.
	keyPat = regexp.MustCompile("(pypi-(?:AgEIcHlwaS5vcmcCJ|AgENdGVzdC5weXBpLm9yZw)[a-zA-Z0-9-_]{50,1000})")
)

const (
	pypiUploadURL     = "https://upload.pypi.org/legacy/"
	testPypiUploadURL = "https://test.pypi.org/legacy/"
	testPypiPrefix    = "pypi-AgENdGVzdC5weXBpLm9yZw"
)

// uploadEndpoint returns the legacy upload endpoint and host for a token,
// selected by the issuer header embedded in the token itself.
func uploadEndpoint(token string) (string, string) {
	if strings.HasPrefix(token, testPypiPrefix) {
		return testPypiUploadURL, "test.pypi.org"
	}
	return pypiUploadURL, "upload.pypi.org"
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"pypi-AgEIcHlwaS5vcmcCJ", "pypi-AgENdGVzdC5weXBpLm9yZw"}
}

// FromData will find and optionally verify Pypi secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueMatches[match[1]] = struct{}{}
	}

	for match := range uniqueMatches {
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_PyPI,
			Raw:          []byte(match),
			SecretParts:  map[string]string{"key": match},
		}

		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}

			isVerified, extraData, verificationErr := verifyMatch(ctx, client, match)
			s1.Verified = isVerified
			s1.ExtraData = extraData
			s1.SetVerificationError(verificationErr, match)
		}

		results = append(results, s1)
	}

	return
}

func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, map[string]string, error) {
	endpoint, host := uploadEndpoint(token)
	extraData := map[string]string{"host": host}

	// Create a buffer to hold the multipart form data
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)

	// Add the form fields like in the curl request
	_ = writer.WriteField(":action", "file_upload")
	_ = writer.WriteField("name", "dummy-package")
	_ = writer.WriteField("version", "0.0.1")
	_ = writer.WriteField("filetype", "sdist")
	_ = writer.WriteField("content", "dummy-content")

	// Close the writer to finalize the form
	_ = writer.Close()

	// Create a new POST request to the legacy upload URL for the token's host
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &body)
	if err != nil {
		return false, extraData, err
	}

	// Add the Authorization header with the PyPI API token
	req.Header.Add("Authorization", "token "+token)
	// Set the Content-Type to the multipart form boundary
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Execute the HTTP request
	res, err := client.Do(req)
	if err != nil {
		return false, extraData, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	// Check for expected status codes for verification
	switch res.StatusCode {
	case http.StatusBadRequest:
		verified, err := common.ResponseContainsSubstring(res.Body, "Include at least one message digest.")
		if err != nil {
			return false, extraData, err
		}
		if verified {
			return true, extraData, nil
		}
	case http.StatusForbidden:
		// If we get a 403 status, the key is invalid
		return false, extraData, nil
	}

	// For all other status codes, return an error
	return false, extraData, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_PyPI
}

func (s Scanner) Description() string {
	return "PyPI is a repository of software for the Python programming language. The credential allows for managing Pypi packages."
}
