package cashfree

import (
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
	detectors.DefaultMultiPartCredentialProvider
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()

	// Secret format: cfsk_ma_(test|prod)_<32 hex>_<8 hex>
	secretPat = regexp.MustCompile(`(?i)\bcfsk_ma_(test|prod)_[0-9a-f]{32}_[0-9a-f]{8}\b`)

	// Client ID format:
	//   Patient (test): TEST + 32 or 36 hex chars (no underscore)
	//   Production (prod): CF + 26-28 alphanumeric chars
	clientIDPat = regexp.MustCompile(`(?i)\b(TEST[0-9a-f]{32}|TEST[0-9a-f]{36}|CF[0-9A-Za-z]{26,28})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"cfsk_ma_"}
}

// FromData will find and optionally verify Cashfree secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	secretMatches := secretPat.FindAllStringSubmatch(dataStr, -1)
	clientIDMatches := clientIDPat.FindAllStringSubmatch(dataStr, -1)

	// Collect unique client IDs found nearby
	var clientIDs []string
	seenClientIDs := make(map[string]struct{})
	for _, match := range clientIDMatches {
		clientID := strings.TrimSpace(match[0])
		if _, ok := seenClientIDs[clientID]; !ok {
			seenClientIDs[clientID] = struct{}{}
			clientIDs = append(clientIDs, clientID)
		}
	}

	for _, match := range secretMatches {
		resSecret := strings.TrimSpace(match[0])

		// Determine environment from secret: test -> sandbox, prod -> api
		env := "sandbox"
		if strings.Contains(strings.ToLower(resSecret), "_prod_") {
			env = "api"
		}

		// The cfsk_ma_ prefix is distinctive, so report the secret as
		// unverified even when no client ID is found to pair with it.
		if len(clientIDs) == 0 {
			results = append(results, detectors.Result{
				DetectorType: detector_typepb.DetectorType_Cashfree,
				Raw:          []byte(resSecret),
				SecretParts: map[string]string{
					"secret": resSecret,
				},
				RawV2:    []byte(resSecret),
				Redacted: maskSecret(resSecret),
				Verified: false,
			})
			continue
		}

		for _, clientID := range clientIDs {
			s1 := detectors.Result{
				DetectorType: detector_typepb.DetectorType_Cashfree,
				Raw:          []byte(resSecret),
				SecretParts: map[string]string{
					"client_id": clientID,
					"secret":    resSecret,
				},
				RawV2:    []byte(clientID + resSecret),
				Redacted: maskSecret(resSecret),
			}

			if verify {
				client := s.client
				if client == nil {
					client = defaultClient
				}
				isVerified, verificationErr := verifyMatch(ctx, client, env, clientID, resSecret)
				s1.Verified = isVerified
				s1.SetVerificationError(verificationErr, clientID, resSecret)
			}

			results = append(results, s1)
		}
	}

	return results, nil
}

func verifyMatch(ctx context.Context, client *http.Client, env, clientID, secret string) (bool, error) {
	baseURL := "https://api.cashfree.com"
	if env == "sandbox" {
		baseURL = "https://sandbox.cashfree.com"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/pg/orders/nonexistent_order_id", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("x-client-id", clientID)
	req.Header.Set("x-client-secret", secret)
	req.Header.Set("x-api-version", "2022-09-01")

	res, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = res.Body.Close() }()

	bodyBytes, err := io.ReadAll(res.Body)
	if err != nil {
		return false, err
	}

	switch res.StatusCode {
	case http.StatusNotFound:
		// 404 with order-not-found error means credentials are valid (verified)
		bodyStr := string(bodyBytes)
		if strings.Contains(bodyStr, "order_not_found") {
			return true, nil
		}
		// 404 without order_not_found means something unexpected - indeterminate
		return false, fmt.Errorf("unexpected 404 response without order_not_found: %s", bodyStr)
	case http.StatusUnauthorized:
		// 401 means invalid credentials (determinately not verified)
		return false, nil
	default:
		// Anything else is indeterminate
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func maskSecret(secret string) string {
	if len(secret) <= 8 {
		return strings.Repeat("*", len(secret))
	}
	return secret[:4] + strings.Repeat("*", len(secret)-8) + secret[len(secret)-4:]
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Cashfree
}

func (s Scanner) Description() string {
	return "Cashfree is a payment gateway and payouts provider in India. Cashfree API keys (client ID and client secret) can be used to access and manage payment transactions."
}
