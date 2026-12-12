package taskade

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net/http"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	// endpoint overrides defaultEndpoint in tests.
	endpoint string
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

const defaultEndpoint = "https://www.taskade.com"

var (
	defaultClient = common.SaneHttpClient()

	// Personal access tokens are tskdp_ followed by alphanumeric characters.
	// The public docs give only the prefix. A live token seen in testing has
	// 34 characters after it, so the pattern allows a range around that length.
	tokenPat = regexp.MustCompile(`\b(tskdp_[A-Za-z0-9]{30,40})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"tskdp_"}
}

// FromData will find and optionally verify Taskade personal access tokens in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	tokens := make(map[string]struct{})
	for _, match := range tokenPat.FindAllStringSubmatch(dataStr, -1) {
		tokens[match[1]] = struct{}{}
	}

	for token := range tokens {
		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_Taskade,
			Raw:          []byte(token),
			SecretParts:  map[string]string{"key": token},
		}

		if verify {
			client := cmp.Or(s.client, defaultClient)
			endpoint := cmp.Or(s.endpoint, defaultEndpoint)
			isVerified, vErr := verifyToken(ctx, client, endpoint, token)
			r.Verified = isVerified
			r.SetVerificationError(vErr, token)
		}

		results = append(results, r)
	}

	return results, nil
}

// verifyToken lists the workspaces of the token's owner. It does not create or
// change any workspace data.
//
// The error is non-nil only when verification is indeterminate. Taskade
// answers 401 for a missing, wrong or revoked token.
func verifyToken(ctx context.Context, client *http.Client, baseURL, token string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/workspaces", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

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
	case http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// IsFalsePositive keeps the default placeholder checks but skips the English
// word check: Taskade tokens have a fixed prefix, and their random characters
// often contain a short word by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(string(result.Raw), detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Taskade
}

func (s Scanner) Description() string {
	return "Taskade is an AI-native workspace for projects, AI agents and automations. Personal access tokens give full access to a user's Taskade account."
}
