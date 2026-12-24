package modal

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

const verifyURL = "https://inference.us-west.modal.direct/v1/models"

var (
	defaultClient = common.SaneHttpClient()

	// Modal proxy tokens are a token ID with the wk- prefix and a token secret
	// with the ws- prefix, joined with a period. Modal documents the prefixes
	// but not the body lengths, so each part requires at least 16 alphanumeric
	// characters. That accepts the issue example (22 and 30 characters) and
	// avoids matching the short placeholders used in the Modal docs.
	tokenPat = regexp.MustCompile(`\b(wk-[A-Za-z0-9]{16,}\.ws-[A-Za-z0-9]{16,})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"wk-", "ws-", "MODAL_PROXY_TOKEN", "modal.direct", "modal"}
}

// FromData will find and optionally verify Modal proxy tokens in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	tokens := make(map[string]struct{})
	for _, match := range tokenPat.FindAllStringSubmatch(dataStr, -1) {
		tokens[match[1]] = struct{}{}
	}

	for token := range tokens {
		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_Modal,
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
// The error is non-nil only when verification is indeterminate. Modal answers
// 200 for a token accepted by the regional Model API and 401 for a token that
// is not valid. Other statuses, including 403, are treated as indeterminate.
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
	return detector_typepb.DetectorType_Modal
}

func (s Scanner) Description() string {
	return "Modal is a cloud platform for running Python, AI and GPU workloads. Modal proxy tokens authenticate requests to Model APIs, Endpoints, Servers and Web Functions on a Modal workspace."
}
