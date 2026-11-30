package voyageai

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

const verifyURL = "https://api.voyageai.com/v1/files?limit=1"

var (
	defaultClient = common.SaneHttpClient()

	// Voyage AI dashboard keys are "pa-" followed by 43 base64url characters. Keys can end in "-",
	// so instead of \b the pattern takes the whole run of key characters and FromData drops runs of
	// the wrong length. No trailing delimiter is consumed, so adjacent keys still match.
	keyPat = regexp.MustCompile(`(?:^|[^\w-])(pa-[\w-]{43,})`)
)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"pa-"}
}

// FromData will find and optionally verify Voyage AI API keys in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(string(data), -1) {
		if len(match[1]) == len("pa-")+43 {
			uniqueMatches[match[1]] = struct{}{}
		}
	}

	for key := range uniqueMatches {
		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_VoyageAI,
			Raw:          []byte(key),
			SecretParts:  map[string]string{"key": key},
		}

		if verify {
			isVerified, vErr := verifyKey(ctx, cmp.Or(s.client, defaultClient), key)
			r.Verified = isVerified
			r.SetVerificationError(vErr, key)
		}

		results = append(results, r)
	}

	return results, nil
}

// verifyKey calls the read-only List Files endpoint, which needs a valid key
// and consumes no tokens. https://docs.voyageai.com/reference/list-files
//
// Voyage answers 401 for an unknown or revoked key. Every other status (403 for
// a blocked IP, 429, 5xx) says nothing about the key, so it is indeterminate.
func verifyKey(ctx context.Context, client *http.Client, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, http.NoBody)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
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
	return detector_typepb.DetectorType_VoyageAI
}

func (s Scanner) Description() string {
	return "Voyage AI provides paid embedding and reranking model APIs. Voyage AI API keys are billed to the owner's account and grant access to those APIs and the organization's stored files and batches."
}
