package unkey

import (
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

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.CustomFalsePositiveChecker = (*Scanner)(nil)

const (
	// Bitcoin Base58 alphabet. Zero is '1'.
	base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	checksumLength = 6

	defaultBaseURL = "https://api.unkey.com"
)

var (
	defaultClient = common.SaneHttpClient()

	// Root keys are unkey_ + 8 Base58 characters + the literal unkeyv1 + 42
	// Base58 characters (63 characters in all). The final 6 characters are a
	// checksum, checked in validChecksum.
	keyPat = regexp.MustCompile(`\b(unkey_[1-9A-HJ-NP-Za-km-z]{8}unkeyv1[1-9A-HJ-NP-Za-km-z]{42})\b`)

	checksumTable = crc32.MakeTable(crc32.Castagnoli)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"unkeyv1"}
}

// FromData finds Unkey root keys and optionally verifies them.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Unkey root keys with a valid checksum in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(string(input.Data), -1) {
		key := match[1]
		if !validChecksum(key) {
			continue
		}
		uniqueMatches[key] = struct{}{}
	}

	var candidates []detectors.Candidate
	for key := range uniqueMatches {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Unkey,
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
			SecretParts:  map[string]string{"key": key},
			ExtraData: map[string]string{
				"rotation_guide": "https://www.unkey.com/docs/security/root-keys",
			},
		})
	}

	return candidates, nil
}

// Verify checks an Unkey root key against the Unkey API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}

	verified, verificationErr := verifyMatch(ctx, client, defaultBaseURL, candidate.SecretParts["key"])
	return detectors.VerificationResult{Verified: verified, VerificationError: verificationErr}, nil
}

// IsFalsePositive always returns false. The checksum already rejects random
// matches, and the default wordlist filter would drop every real key because
// the unkey_ prefix contains the word "key_".
func (s Scanner) IsFalsePositive(_ detectors.Result) (bool, string) {
	return false, ""
}

// verifyMatch calls workspace.getFlags, a read-only route. Unkey authenticates
// the root key before it checks permissions, so a live key with no permissions
// gets 403 insufficient_permissions while a missing, revoked, or IP-denied key
// gets 401 key_not_found. Expired and disabled keys, disabled workspaces, and
// deleted workspaces get other 403 or 404 types and are not usable.
func verifyMatch(ctx context.Context, client *http.Client, baseURL, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v2/workspace.getFlags", strings.NewReader("{}"))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")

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
	case http.StatusForbidden, http.StatusNotFound:
		var body struct {
			Error struct {
				Type string `json:"type"`
			} `json:"error"`
		}
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			return false, fmt.Errorf("decoding %d response: %w", res.StatusCode, err)
		}
		switch {
		case strings.HasSuffix(body.Error.Type, "/authorization/insufficient_permissions"):
			return true, nil
		case strings.HasSuffix(body.Error.Type, "/authorization/forbidden"),
			strings.HasSuffix(body.Error.Type, "/authorization/key_disabled"),
			strings.HasSuffix(body.Error.Type, "/authorization/workspace_disabled"),
			strings.HasSuffix(body.Error.Type, "/data/workspace_not_found"):
			return false, nil
		default:
			return false, fmt.Errorf("unexpected %d error type %q", res.StatusCode, body.Error.Type)
		}
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

// validChecksum reports whether the trailing 6 characters are the CRC-32C
// of the rest of the key. The checksum is the unsigned 32-bit sum written
// big-endian, Base58-encoded, and left-padded with '1' to 6 characters.
func validChecksum(key string) bool {
	n := len(key) - checksumLength
	return checksum(key[:n]) == key[n:]
}

func checksum(unsigned string) string {
	sum := crc32.Checksum([]byte(unsigned), checksumTable)
	var out [checksumLength]byte
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = base58Alphabet[sum%58]
		sum /= 58
	}
	return string(out[:])
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Unkey
}

func (s Scanner) Description() string {
	return "Unkey is an API key platform. Root keys authenticate requests to the Unkey API for a workspace."
}
