package iyzico

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interfaces at compile time.
var (
	_ detectors.Detector                    = (*Scanner)(nil)
	_ detectors.MultiPartCredentialProvider = (*Scanner)(nil)
	_ detectors.CustomFalsePositiveChecker  = (*Scanner)(nil)
)

const (
	liveHost    = "https://api.iyzipay.com"
	sandboxHost = "https://sandbox-api.iyzipay.com"

	// binCheckPath looks up the issuer of a card's first six digits. It does
	// not create a payment or change any state.
	binCheckPath = "/payment/bin/check"
	binCheckBody = `{"locale":"en","binNumber":"535805"}`

	sandboxPrefix = "sandbox-"
)

var (
	defaultClient = common.SaneHttpClient()

	// Live keys have no distinguishing prefix, so both parts must directly
	// follow their label, e.g. `apiKey: "..."` or `IYZIPAY_SECRET_KEY=...`.
	apiKeyPat    = regexp.MustCompile(`(?i:api[_.-]?key)[^A-Za-z0-9]{1,12}((?:sandbox-)?[A-Za-z0-9]{32})\b`)
	secretKeyPat = regexp.MustCompile(`(?i:secret[_.-]?key)[^A-Za-z0-9]{1,12}((?:sandbox-)?[A-Za-z0-9]{32})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"iyzico", "iyzipay"}
}

// FromData will find and optionally verify iyzico API credentials in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	apiKeys := uniqueMatches(apiKeyPat, dataStr)
	secretKeys := uniqueMatches(secretKeyPat, dataStr)

	for apiKey := range apiKeys {
		sandbox := strings.HasPrefix(apiKey, sandboxPrefix)

		for secretKey := range secretKeys {
			// A pair always belongs to a single environment.
			if strings.HasPrefix(secretKey, sandboxPrefix) != sandbox {
				continue
			}

			environment, host := "live", liveHost
			if sandbox {
				environment, host = "sandbox", sandboxHost
			}

			r := detectors.Result{
				DetectorType: detector_typepb.DetectorType_Iyzico,
				Raw:          []byte(apiKey),
				RawV2:        []byte(apiKey + secretKey),
				Redacted:     apiKey,
				SecretParts: map[string]string{
					"api_key":    apiKey,
					"secret_key": secretKey,
				},
				ExtraData: map[string]string{"environment": environment},
			}

			if verify {
				client := cmp.Or(s.client, defaultClient)
				isVerified, vErr := verifyCredentials(ctx, client, host, apiKey, secretKey)
				r.Verified = isVerified
				r.SetVerificationError(vErr, apiKey, secretKey)
			}

			results = append(results, r)
		}
	}

	return results, nil
}

func uniqueMatches(pat *regexp.Regexp, data string) map[string]struct{} {
	matches := make(map[string]struct{})
	for _, match := range pat.FindAllStringSubmatch(data, -1) {
		matches[match[1]] = struct{}{}
	}
	return matches
}

// verifyCredentials sends a signed BIN lookup.
//
// The error is non-nil only when verification is indeterminate. iyzico reports
// authentication failures with HTTP 200, so the outcome is read from the body.
func verifyCredentials(ctx context.Context, client *http.Client, host, apiKey, secretKey string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, host+binCheckPath, bytes.NewBufferString(binCheckBody))
	if err != nil {
		return false, err
	}
	randomKey := strconv.FormatInt(time.Now().UnixNano(), 10)
	req.Header.Set("Authorization", authorization(apiKey, secretKey, randomKey))
	req.Header.Set("x-iyzi-rnd", randomKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	var body struct {
		Status string `json:"status"`
		// iyzico sends the code as a string or as a number, depending on the error.
		ErrorCode json.RawMessage `json:"errorCode"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&body); err != nil {
		return false, fmt.Errorf("failed to decode response with HTTP status %d: %w", res.StatusCode, err)
	}

	if res.StatusCode == http.StatusOK && body.Status == "success" {
		return true, nil
	}

	errorCode := strings.Trim(string(body.ErrorCode), `"`)
	switch errorCode {
	case "1000", // The signature is invalid: the secret key is wrong.
		"1001", // The API key is unknown in this environment.
		"1002": // The API key does not belong to a merchant.
		return false, nil
	default:
		return false, fmt.Errorf("unexpected response: HTTP status %d, error code %q", res.StatusCode, errorCode)
	}
}

// authorization builds the IYZWSv2 header value.
// https://docs.iyzico.com/en/getting-started/preliminaries/authentication/hmacsha256-auth
func authorization(apiKey, secretKey, randomKey string) string {
	mac := hmac.New(sha256.New, []byte(secretKey))
	mac.Write([]byte(randomKey + binCheckPath + binCheckBody))
	signature := hex.EncodeToString(mac.Sum(nil))

	params := "apiKey:" + apiKey + "&randomKey:" + randomKey + "&signature:" + signature
	return "IYZWSv2 " + base64.StdEncoding.EncodeToString([]byte(params))
}

// IsFalsePositive keeps the default placeholder checks but skips the English
// word check, which the word "sandbox" or a short word occurring by chance in
// the random part could trigger.
func (s Scanner) IsFalsePositive(result detectors.Result) (bool, string) {
	return detectors.IsKnownFalsePositive(strings.TrimPrefix(string(result.Raw), sandboxPrefix), detectors.DefaultFalsePositives, false)
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Iyzico
}

func (s Scanner) Description() string {
	return "iyzico is a payment platform based in Turkey. iyzico API credentials can be used to create payments, issue refunds and read transaction data of a merchant."
}
