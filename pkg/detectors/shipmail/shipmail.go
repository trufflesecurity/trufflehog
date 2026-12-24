package shipmail

import (
	"context"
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

// Ensure the Scanner satisfies the interfaces at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.CustomFalsePositiveChecker = (*Scanner)(nil)

// GET /organization/access is read-only and accepts any Shipmail API key, whatever its scopes.
// See https://shipmail.to/docs/api/authentication.
const verifyURL = "https://shipmail.to/api/v1/organization/access"

var (
	defaultClient = common.SaneHttpClient()

	// Shipmail API keys: `sm_live_` or `sm_test_`, then 32 random bytes in unpadded base64url.
	// Newer keys end with `_` and a six-character checksum. Older keys without one stay valid.
	// The random part can end in `-`, so a trailing `\b` would miss some keys.
	keyPat = regexp.MustCompile(`\b(sm_(?:live|test)_[A-Za-z0-9_-]{43})(?:_([0-9A-Za-z]{6}))?(?:[^A-Za-z0-9_-]|$)`)
)

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// checksum is the CRC32 of the key body in base62, most significant digit first.
func checksum(body string) string {
	value := crc32.ChecksumIEEE([]byte(body))
	out := make([]byte, 6)
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = base62[value%62]
		value /= 62
	}
	return string(out)
}

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"sm_live_", "sm_test_"}
}

// FromData will find and optionally verify Shipmail secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		token := match[1]
		if match[2] != "" {
			if checksum(match[1]) != match[2] {
				continue
			}
			token += "_" + match[2]
		}
		uniqueMatches[token] = struct{}{}
	}

	for token := range uniqueMatches {
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_Shipmail,
			Raw:          []byte(token),
			SecretParts:  map[string]string{"key": token},
		}

		if verify {
			isVerified, verificationErr := verifyMatch(ctx, s.getClient(), token)
			s1.Verified = isVerified
			s1.ExtraData = map[string]string{
				"rotation_guide": "https://shipmail.to/docs/api/authentication",
			}
			s1.SetVerificationError(verificationErr, token)
		}

		results = append(results, s1)
	}

	return results, nil
}

func (s Scanner) getClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return defaultClient
}

func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token))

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
	case http.StatusForbidden:
		// The key is real but limited to an IP allowlist, so it still works from those addresses.
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// IsFalsePositive keeps every match. The fixed prefix and exact length, or the checksum, already
// exclude look-alikes, and the default wordlist check would drop every `sm_test_` key for "test".
func (s Scanner) IsFalsePositive(_ detectors.Result) (bool, string) {
	return false, ""
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Shipmail
}

func (s Scanner) Description() string {
	return "Shipmail is business email with an API. Shipmail API keys can send email from a customer's domains and read their mailboxes, depending on their scopes."
}
