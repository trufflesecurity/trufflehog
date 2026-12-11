package axiom

import (
	"cmp"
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
	// endpoint overrides defaultEndpoint in tests.
	endpoint string
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

const (
	defaultEndpoint = "https://api.axiom.co"

	apiTokenPrefix      = "xaat-"
	personalTokenPrefix = "xapt-"
)

var (
	defaultClient = common.SaneHttpClient()

	// API tokens start with xaat- and personal tokens with xapt-, followed by
	// a lowercase UUID.
	tokenPat = regexp.MustCompile(`\b(xa[ap]t-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{apiTokenPrefix, personalTokenPrefix}
}

// FromData will find and optionally verify Axiom API and personal tokens in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	tokens := make(map[string]struct{})
	for _, match := range tokenPat.FindAllStringSubmatch(dataStr, -1) {
		tokens[match[1]] = struct{}{}
	}

	for token := range tokens {
		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_Axiom,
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

// verifyToken makes a read-only request that the token kind is allowed to make:
// personal tokens read their owner's profile, and API tokens list the datasets
// of their organization.
//
// The error is non-nil only when verification is indeterminate. Axiom answers
// 401 for any unknown, expired or deleted token. An API token without the
// permission to read datasets gets 403, which is reported as indeterminate.
func verifyToken(ctx context.Context, client *http.Client, baseURL, token string) (bool, error) {
	path := "/v2/datasets"
	if strings.HasPrefix(token, personalTokenPrefix) {
		path = "/v2/user"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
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
// word check: Axiom tokens have a fixed prefix and a UUID body, which can
// contain a short word such as "face" or "bead" by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(string(result.Raw), detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Axiom
}

func (s Scanner) Description() string {
	return "Axiom is a log and event data platform. API tokens can ingest and query an organization's datasets, and personal tokens act with the full permissions of the user who created them."
}
