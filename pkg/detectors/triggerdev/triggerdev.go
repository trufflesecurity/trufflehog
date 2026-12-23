package triggerdev

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"hash/crc32"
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

// Ensure the Scanner satisfies the interfaces at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.CustomFalsePositiveChecker = (*Scanner)(nil)

const (
	// Both endpoints only read data.
	runsURL   = "https://api.trigger.dev/api/v1/runs?page%5Bsize%5D=1"
	whoamiURL = "https://api.trigger.dev/api/v2/whoami"

	base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	checksumLength = 6
)

var (
	defaultClient = common.SaneHttpClient()

	// The formats are documented at https://trigger.dev/docs/apikeys#key-format.
	//
	// Environment keys have 30 characters after the prefix, the last 6 of which
	// are a checksum. Earlier keys have 20 or 24 and no checksum. The API keys
	// that users create add sk_ to the prefix.
	//
	// tr_preview_ keys are left out on purpose. The API answers 401 to a live
	// one unless the request names an existing preview branch, so there is no
	// way to tell it from a dead one.
	environmentKeyPat = regexp.MustCompile(`\b(tr_(dev|stg|prod)_(?:sk_)?(?:[0-9A-Za-z]{30}|[0-9A-Za-z]{24}|[0-9A-Za-z]{20}))(?:[^0-9A-Za-z_-]|$)`)

	// Personal access tokens have 42 characters after the prefix and end in the
	// same checksum. Earlier ones have 40 and no checksum.
	accessTokenPat = regexp.MustCompile(`\b(tr_pat_(?:[0-9A-Za-z]{42}|[0-9A-Za-z]{40}))(?:[^0-9A-Za-z_-]|$)`)
)

// credential is what the prefix of a key says about it.
type credential struct {
	verifyURL string
	extraData map[string]string
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"tr_dev_", "tr_stg_", "tr_prod_", "tr_pat_"}
}

// FromData will find and optionally verify Trigger.dev keys in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	found := make(map[string]credential)
	for _, match := range environmentKeyPat.FindAllStringSubmatch(dataStr, -1) {
		found[match[1]] = credential{
			verifyURL: runsURL,
			extraData: map[string]string{"type": "environment_key", "environment": match[2]},
		}
	}
	for _, match := range accessTokenPat.FindAllStringSubmatch(dataStr, -1) {
		found[match[1]] = credential{
			verifyURL: whoamiURL,
			extraData: map[string]string{"type": "personal_access_token"},
		}
	}

	for key, cred := range found {
		// A failed checksum means the match is not a key Trigger.dev issued.
		if hasChecksum(key) && !validChecksum(key) {
			continue
		}

		r := detectors.Result{
			DetectorType: detector_typepb.DetectorType_TriggerDev,
			Raw:          []byte(key),
			Redacted:     redacted(key),
			SecretParts:  map[string]string{"key": key},
			ExtraData:    cred.extraData,
		}

		if verify {
			client := cmp.Or(s.client, defaultClient)
			isVerified, vErr := verifyKey(ctx, client, cred.verifyURL, key)
			r.Verified = isVerified
			r.SetVerificationError(vErr, key)
		}

		results = append(results, r)
	}

	return results, nil
}

// randomPart returns what follows the prefix of a key. It never contains an
// underscore, while every prefix ends in one.
func randomPart(key string) string {
	return key[strings.LastIndexByte(key, '_')+1:]
}

// redacted returns the prefix and the last 4 characters of a key.
// detectors.CleanResults keeps one verified result per Redacted value, so two
// live keys in the same chunk need different ones.
func redacted(key string) string {
	return strings.TrimSuffix(key, randomPart(key)) + "..." + key[len(key)-4:]
}

// hasChecksum reports whether a key has the length of a format that ends in a
// checksum: 30 for environment keys and 42 for personal access tokens.
func hasChecksum(key string) bool {
	n := len(randomPart(key))
	return n == 30 || n == 42
}

func validChecksum(key string) bool {
	n := len(key) - checksumLength
	return checksum(key[:n]) == key[n:]
}

// checksum is the CRC32 (IEEE) of everything before it, prefix included,
// written as six base62 digits with the most significant first.
func checksum(payload string) string {
	sum := crc32.ChecksumIEEE([]byte(payload))
	var out [checksumLength]byte
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = base62Alphabet[sum%62]
		sum /= 62
	}
	return string(out[:])
}

// verifyKey sends a request that only reads data.
//
// The error is non-nil only when verification is indeterminate. Trigger.dev
// answers 401 for a key that is unknown, revoked or expired. A live key whose
// access does not cover the request gets 403 with the code "unauthorized". A
// 403 with any other body says nothing about the key.
//
// A key that is restricted to some IP addresses gets the same 401 from all
// others, by design, so it is reported as unverified even when it is live:
// https://trigger.dev/docs/apikeys#restrict-a-key-to-ip-addresses
func verifyKey(ctx context.Context, client *http.Client, url, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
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
	case http.StatusForbidden:
		var body struct {
			Code string `json:"code"`
			Type string `json:"type"`
		}
		if err := json.NewDecoder(io.LimitReader(res.Body, 1<<10)).Decode(&body); err != nil {
			return false, fmt.Errorf("failed to decode 403 response body: %w", err)
		}
		if body.Code == "unauthorized" && body.Type == "authorization" {
			return true, nil
		}
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// IsFalsePositive drops placeholder keys. The English word check applies only
// to earlier keys: a valid checksum already proves the format, and random
// characters often contain a short word by chance.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	key := string(result.Raw)
	return detectors.IsKnownFalsePositive(randomPart(key), detectors.DefaultFalsePositives, !hasChecksum(key))
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_TriggerDev
}

func (s Scanner) Description() string {
	return "Trigger.dev is a platform for running background jobs and AI agents. Its secret keys can be used to trigger tasks and to read runs and environment variables, and a personal access token gives access to every project of its owner."
}
