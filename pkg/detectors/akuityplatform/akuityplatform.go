package akuityplatform

import (
	"context"
	"encoding/json"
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
	// baseURLs overrides regionURLs in tests.
	baseURLs map[string]string
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.CustomFalsePositiveChecker = (*Scanner)(nil)

const (
	base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	checksumLength = 6

	// selfHostedTag marks secrets issued by a self-hosted install, which can
	// run at any address, so they can't be verified.
	selfHostedTag = "sh0"

	// grpcPermissionDenied is the gRPC code the API returns, as a 403, for a
	// key that authenticated but isn't allowed from the caller's IP address.
	grpcPermissionDenied = 7

	// maxIDsPerSecret caps the verification requests sent per secret. Org and
	// instance IDs in akuity.cloud URLs also match idPat, so a log full of URLs
	// could otherwise send hundreds of requests.
	maxIDsPerSecret = 10

	rotationGuide = "https://docs.akuity.io/akuity-portal/organizations/api-keys/"
)

var (
	defaultClient = common.SaneHttpClient()

	// regionURLs maps a secret's tag to the Akuity Platform region that issued it.
	regionURLs = map[string]string{
		"us1": "https://akuity.cloud",
		"eu1": "https://eu.akuity.cloud",
	}

	// Secrets are akp_ + a 3-character tag naming where the key was issued +
	// _ + 32 Base62 characters + a 6-character Base62 checksum (46 in all).
	keyPat = regexp.MustCompile(`\b(akp_[a-z0-9]{3}_[0-9A-Za-z]{38})\b`)

	// Key IDs are 16 lowercase letters and digits, usually set next to the
	// secret as AKUITY_API_KEY_ID, api_key_id or --api-key-id. IDs named as a
	// key ID are tried before ones that are only near "akuity".
	keyIDPat = regexp.MustCompile(detectors.PrefixRegex([]string{"api_key_id", "api-key-id", "apikeyid"}) + `\b([0-9a-z]{16})\b`)
	idPat    = regexp.MustCompile(detectors.PrefixRegex([]string{"akuity"}) + `\b([0-9a-z]{16})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"akp_"}
}

// FromData finds Akuity Platform API key secrets and, when a key ID is found
// near them, verifies the pair.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	secrets := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		if validChecksum(match[1]) {
			secrets[match[1]] = struct{}{}
		}
	}
	if len(secrets) == 0 {
		return nil, nil
	}

	ids := candidateIDs(dataStr)

	for secret := range secrets {
		tag := secret[4:7]
		result := detectors.Result{
			DetectorType: detector_typepb.DetectorType_AkuityPlatform,
			Raw:          []byte(secret),
			SecretParts:  map[string]string{"secret": secret},
			ExtraData: map[string]string{
				"rotation_guide": rotationGuide,
			},
		}
		if tag == selfHostedTag {
			result.ExtraData["deployment"] = "self-hosted"
		}

		baseURL, ok := s.regionURL(tag)
		if verify && ok {
			client := s.client
			if client == nil {
				client = defaultClient
			}

			// The API needs the key ID as well as the secret. Try each ID
			// found; any one that verifies identifies the key.
			var verificationErr error
			for _, id := range ids {
				verified, err := verifyMatch(ctx, client, baseURL, id, secret)
				if err != nil {
					verificationErr = err
					continue
				}
				if verified {
					result.Verified = true
					result.RawV2 = []byte(id + secret)
					result.SecretParts["key_id"] = id
					verificationErr = nil
					break
				}
			}
			result.SetVerificationError(verificationErr, secret)
		}

		results = append(results, result)
	}

	return results, nil
}

// candidateIDs returns the possible key IDs in data, most likely first,
// without duplicates and at most maxIDsPerSecret of them.
func candidateIDs(data string) []string {
	var ids []string
	seen := make(map[string]struct{})
	for _, pat := range []*regexp.Regexp{keyIDPat, idPat} {
		for _, match := range pat.FindAllStringSubmatch(data, -1) {
			if _, ok := seen[match[1]]; ok {
				continue
			}
			seen[match[1]] = struct{}{}
			ids = append(ids, match[1])
			if len(ids) == maxIDsPerSecret {
				return ids
			}
		}
	}
	return ids
}

func (s Scanner) regionURL(tag string) (string, bool) {
	urls := regionURLs
	if s.baseURLs != nil {
		urls = s.baseURLs
	}
	url, ok := urls[tag]
	return url, ok
}

// IsFalsePositive always returns false. The checksum already rejects random
// matches, and the default wordlist filter would drop real secrets whose
// random part happens to contain a word.
func (s Scanner) IsFalsePositive(_ detectors.Result) (bool, string) {
	return false, ""
}

// verifyMatch lists the organizations the key belongs to, a read-only call
// any key may make. A missing, revoked, expired or mistyped key gets 401. A
// live key used from outside its IP allowlist gets 403 PermissionDenied, which
// the API only returns after the key has authenticated.
func verifyMatch(ctx context.Context, client *http.Client, baseURL, id, secret string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/organizations", nil)
	if err != nil {
		return false, err
	}
	req.SetBasicAuth(id, secret)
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
		// Check the body so a proxy or captive portal answering 200 isn't
		// taken for a live key.
		var body struct {
			Organizations json.RawMessage `json:"organizations"`
		}
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			return false, fmt.Errorf("decoding 200 response: %w", err)
		}
		if body.Organizations == nil {
			return false, fmt.Errorf("200 response has no organizations field")
		}
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	case http.StatusForbidden:
		var body struct {
			Code int `json:"code"`
		}
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			return false, fmt.Errorf("decoding 403 response: %w", err)
		}
		if body.Code == grpcPermissionDenied {
			return true, nil
		}
		return false, fmt.Errorf("unexpected 403 code %d", body.Code)
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// validChecksum reports whether the trailing 6 characters are the CRC-32
// (IEEE) of the rest of the secret, Base62-encoded and left-padded with '0'.
func validChecksum(secret string) bool {
	n := len(secret) - checksumLength
	return checksum(secret[:n]) == secret[n:]
}

func checksum(body string) string {
	sum := crc32.ChecksumIEEE([]byte(body))
	var out [checksumLength]byte
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = base62Alphabet[sum%62]
		sum /= 62
	}
	return string(out[:])
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AkuityPlatform
}

func (s Scanner) Description() string {
	return "Akuity Platform runs managed Argo CD and Kargo. API keys authenticate to the Akuity Platform API with the permissions of an organization or workspace role."
}
