package runcomputer

import (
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
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()

	// RunComputer API keys are the fixed prefix "rc_live_" followed by 40
	// lowercase hexadecimal characters (48 characters in total), as
	// documented at https://runcomputer.id/docs. The prefix is specific to
	// RunComputer, so false positives are unlikely.
	keyPat = regexp.MustCompile(`\b(rc_live_[0-9a-f]{40})\b`)

	// verificationEndpoint lists the models available to the API key. The
	// docs state this endpoint is free and never deducts from the balance,
	// so it is a safe, non-destructive verification call.
	verificationEndpoint = "https://api.runcomputer.id/v1/models"
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"rc_live_"}
}

// FromData will find and optionally verify RunComputer secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueMatches[match[1]] = struct{}{}
	}

	for key := range uniqueMatches {
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_RunComputer,
			Raw:          []byte(key),
			SecretParts:  map[string]string{"key": key},
		}

		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}

			isVerified, verificationErr := verifyRunComputerKey(ctx, client, key)
			s1.Verified = isVerified
			s1.SetVerificationError(verificationErr, key)
		}

		results = append(results, s1)
	}

	return results, nil
}

// verifyRunComputerKey checks whether the key is live by listing models.
// A 200 means the key authenticated. A 401 is returned for wrong or
// revoked keys, so it is a determinate failure. Any other response (for
// example 402 when the prepaid balance is exhausted, 429, or a 5xx) does
// not prove the key is dead, so it is reported as an indeterminate
// verification error.
func verifyRunComputerKey(ctx context.Context, client *http.Client, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verificationEndpoint, http.NoBody)
	if err != nil {
		return false, err
	}

	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", key))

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

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_RunComputer
}

func (s Scanner) Description() string {
	return "RunComputer is an OpenAI-compatible AI gateway. Its API keys can be used to run chat, image, and video generations against the owner's prepaid balance."
}
