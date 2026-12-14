package dropbox

import (
	"context"
	"fmt"
	"io"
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

// MaxSecretSize overrides the engine's default keyword window (512 bytes) so the full
// token is passed to FromData. Newer scoped Dropbox short-lived tokens (sl.u.…) can be
// ~1.5KB; without this the engine truncates the chunk window and verification fails.
func (s Scanner) MaxSecretSize() int64 { return 4096 }

var (
	defaultClient = common.SaneHttpClient()
	keyPat        = regexp.MustCompile(detectors.PrefixRegex([]string{"dropbox"}) + `\b(sl\.(u\.)?[A-Za-z0-9\-\_]{130,})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"dropbox", "sl."}
}

// FromData will find and optionally verify Dropbox secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds unique Dropbox tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var uniqueKeys = make(map[string]struct{})

	for _, matches := range keyPat.FindAllStringSubmatch(string(input.Data), -1) {
		uniqueKeys[matches[1]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueKeys))
	for key := range uniqueKeys {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Dropbox,
			SecretParts:  map[string]string{"token": key},
			RawSpec:      detectors.RawSpec{Keys: []string{"token"}},
		})
	}
	return candidates, nil
}

// Verify checks a Dropbox token against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}

	isVerified, err := verifyDropboxToken(ctx, client, candidate.SecretParts["token"])
	return detectors.VerificationResult{Verified: isVerified, VerificationError: err}, nil
}

func verifyDropboxToken(ctx context.Context, client *http.Client, key string) (bool, error) {
	// Reference: https://www.dropbox.com/developers/documentation/http/documentation
	url := "https://api.dropboxapi.com/2/users/get_current_account"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", key))
	res, err := client.Do(req)
	if err != nil {
		return false, err
	}

	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized, http.StatusBadRequest:
		bodyBytes, err := io.ReadAll(res.Body)
		if err != nil {
			return false, fmt.Errorf("failed to read response body: %w", err)
		}
		body := string(bodyBytes)

		if strings.Contains(body, "missing_scope") ||
			strings.Contains(body, "does not have the required scope") {
			return true, nil // The token is valid but lacks the required scope
		}
		if strings.Contains(body, "invalid_access_token") ||
			strings.Contains(body, "expired_access_token") {
			return false, nil // The token is invalid or expired
		}
		return false, fmt.Errorf("unexpected status code: %d, body: %s", res.StatusCode, body)
	default:
		return false, fmt.Errorf("unexpected status code: %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Dropbox
}

func (s Scanner) Description() string {
	return "Dropbox is a file hosting service that offers cloud storage, file synchronization, personal cloud, and client software. Dropbox API keys can be used to access and manage files and folders in a Dropbox account."
}
