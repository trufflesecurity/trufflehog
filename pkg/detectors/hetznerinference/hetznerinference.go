package hetznerinference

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
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

const verifyURL = "https://inference.hetzner.com/v1/models"

var (
	defaultClient = common.SaneHttpClient()

	// Hetzner Inference Tokens are the hit_ prefix followed by 48
	// alphanumeric characters.
	tokenPat = regexp.MustCompile(`\b(hit_[A-Za-z0-9]{48})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"hit_", "HETZNER_INFERENCE_TOKEN", "HETZNER_API_KEY", "inference.hetzner.com"}
}

// FromData will find and optionally verify Hetzner Inference tokens in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	tokens := make(map[string]struct{})
	for _, match := range tokenPat.FindAllStringSubmatch(dataStr, -1) {
		tokens[match[1]] = struct{}{}
	}

	for token := range tokens {
		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_HetznerInference,
			Raw:          []byte(token),
			SecretParts:  map[string]string{"key": token},
		}

		if verify {
			client := cmp.Or(s.client, defaultClient)
			isVerified, vErr := verifyToken(ctx, client, token)
			r.Verified = isVerified
			r.SetVerificationError(vErr, token)
		}

		results = append(results, r)
	}

	return results, nil
}

// verifyToken lists the models the token can reach, a read with no side effects.
//
// The error is non-nil only when verification is indeterminate. Hetzner answers
// 200 for an active Inference Token and 401 for a missing, incomplete, invalid
// or deleted token. Other statuses, including 429 at the consumption cap, are
// treated as indeterminate.
func verifyToken(ctx context.Context, client *http.Client, token string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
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

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_HetznerInference
}

func (s Scanner) Description() string {
	return "Hetzner Inference is an OpenAI-compatible and Anthropic-compatible model API hosted in Germany and Finland. Inference tokens authenticate requests to models billed against a Hetzner project."
}
