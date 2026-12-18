package stackradar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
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

const (
	// Lists the organizations the token's owner belongs to, one per page.
	verifyURL = "https://stackradar.com/api/v1/organizations?per_page=1"

	unverifiedEmailMessage = "A verified email address is required to use the StackRadar API."
)

var (
	defaultClient = common.SaneHttpClient()

	// API tokens are sr_api_<37 base62 random><6 base62 CRC32 checksum>.
	tokenPat = regexp.MustCompile(`\b(sr_api_([0-9A-Za-z]{37})([0-9A-Za-z]{6}))\b`)
)

const base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"sr_api_"}
}

// FromData will find and optionally verify StackRadar API tokens in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	tokens := make(map[string]struct{})
	for _, match := range tokenPat.FindAllStringSubmatch(dataStr, -1) {
		// A failed checksum means the match is not a StackRadar-issued token.
		if tokenChecksum(match[2]) != match[3] {
			continue
		}
		tokens[match[1]] = struct{}{}
	}

	for token := range tokens {
		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_StackRadar,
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

// tokenChecksum mirrors the StackRadar issuer: CRC32 (IEEE) of the random
// part, written big-endian as six base62 digits.
func tokenChecksum(random string) string {
	sum := crc32.ChecksumIEEE([]byte(random))
	out := make([]byte, 6)
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = base62Alphabet[sum%62]
		sum /= 62
	}
	return string(out)
}

// verifyToken lists the organizations of the token's owner.
//
// The error is non-nil only when verification is indeterminate. StackRadar
// answers 401 for an unknown, expired or revoked token. It answers 403 with
// its own message for a live token whose owner has not verified their email
// address: the token works once they do, so that 403 is indeterminate too.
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
	case http.StatusForbidden:
		var body struct {
			Message string `json:"message"`
		}
		if err := json.NewDecoder(res.Body).Decode(&body); err == nil && body.Message == unverifiedEmailMessage {
			return false, errors.New("token is live, but its owner has not verified their email address")
		}
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// IsFalsePositive keeps the default placeholder checks but skips the English
// word check: StackRadar tokens have a fixed prefix, length and checksum, and
// their random characters often contain a short word by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(string(result.Raw), detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_StackRadar
}

func (s Scanner) Description() string {
	return "StackRadar tracks the dependencies and vulnerability exposures of software projects. StackRadar API tokens can read the data of every StackRadar organization their owner belongs to."
}
