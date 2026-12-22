package rabbitsync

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

const (
	base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	checksumLength = 6

	// GET /v1/me describes the key it is called with. It needs no scope and
	// changes nothing.
	verifyURL = "https://api.rabbitsync.io/v1/me"
)

var (
	defaultClient = common.SaneHttpClient()

	// API keys are rs_live_, a 12-character key id, an underscore, then 38
	// characters: 32 random ones and a checksum, checked in validChecksum.
	keyPat = regexp.MustCompile(`\b(rs_live_[0-9A-Za-z]{12}_[0-9A-Za-z]{38})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"rs_live_"}
}

// FromData finds RabbitSync API keys and optionally verifies them.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(string(data), -1) {
		// Other services use the rs_live_ prefix too. The checksum tells
		// their keys apart, so they are never sent to RabbitSync.
		if key := match[1]; validChecksum(key) {
			uniqueMatches[key] = struct{}{}
		}
	}

	for key := range uniqueMatches {
		result := detectors.Result{
			DetectorType: detector_typepb.DetectorType_RabbitSync,
			Raw:          []byte(key),
			SecretParts:  map[string]string{"key": key},
			ExtraData: map[string]string{
				"rotation_guide": "https://docs.rabbitsync.io/api/authentication",
			},
		}

		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}

			verified, verificationErr := verifyMatch(ctx, client, key)
			result.Verified = verified
			result.SetVerificationError(verificationErr, key)
		}

		results = append(results, result)
	}

	return results, nil
}

// IsFalsePositive always returns false: the checksum already rejects random
// matches, and the default wordlist could drop a real key.
func (s Scanner) IsFalsePositive(_ detectors.Result) (bool, string) {
	return false, ""
}

func verifyMatch(ctx context.Context, client *http.Client, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+key)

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
		// Unknown, revoked or expired.
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// validChecksum reports whether the last 6 characters are the CRC-32 (IEEE) of
// everything before them, in base62, most significant first, padded with '0'.
func validChecksum(key string) bool {
	n := len(key) - checksumLength
	return checksum(key[:n]) == key[n:]
}

func checksum(unsigned string) string {
	sum := crc32.ChecksumIEEE([]byte(unsigned))
	var out [checksumLength]byte
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = base62Alphabet[sum%62]
		sum /= 62
	}
	return string(out[:])
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_RabbitSync
}

func (s Scanner) Description() string {
	return "RabbitSync keeps data in sync between SaaS applications. API keys can read and run an account's syncs."
}
