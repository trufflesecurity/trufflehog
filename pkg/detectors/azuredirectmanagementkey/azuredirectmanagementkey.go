package azuredirectmanagementkey

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/cache/simple"
	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

const RFC3339WithoutMicroseconds = "2006-01-02T15:04:05"

type Scanner struct {
	client *http.Client
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.CustomFalsePositiveChecker = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	urlPat        = regexp.MustCompile(`https://([a-z0-9][a-z0-9-]{0,48}[a-z0-9])\.management\.azure-api\.net`)                                        // https://azure.github.io/PSRule.Rules.Azure/en/rules/Azure.APIM.Name/
	keyPat        = regexp.MustCompile(detectors.PrefixRegex([]string{"azure", ".management.azure-api.net"}) + `([a-zA-Z0-9+\/]{83,85}[a-zA-Z0-9]==)`) // pattern for both Primary and secondary key

	invalidHosts  = simple.NewCache[struct{}]()
	errNoSuchHost = errors.New("no such host")
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{".management.azure-api.net"}
}

// FromData will find and optionally verify Azure Management API keys in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every unique management URL in the input with every unique key.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	urlMatchesUnique := make(map[string]string)
	for _, urlMatch := range urlPat.FindAllStringSubmatch(dataStr, -1) {
		urlMatchesUnique[urlMatch[0]] = urlMatch[1] // urlMatch[0] is the full url, urlMatch[1] is the service name
	}
	keyMatchesUnique := make(map[string]struct{})
	for _, keyMatch := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		keyMatchesUnique[strings.TrimSpace(keyMatch[1])] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(urlMatchesUnique)*len(keyMatchesUnique))
	for baseUrl, serviceName := range urlMatchesUnique {
		for key := range keyMatchesUnique {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_AzureDirectManagementKey,
				SecretParts: map[string]string{
					"url": baseUrl,
					"key": key,
				},
				VerificationContext: map[string]string{"service_name": serviceName},
				RawSpec:             detectors.RawSpec{Keys: []string{"url"}},
				RawV2Spec:           &detectors.RawSpec{Keys: []string{"url", "key"}, Delimiter: ":"},
			})
		}
	}

	return candidates, nil
}

// Verify checks a management key against its URL.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	logger := logContext.AddLogger(ctx).Logger().WithName("azuredirectmanagementkey")
	baseUrl := candidate.SecretParts["url"]

	if invalidHosts.Exists(baseUrl) {
		// An earlier candidate already proved this host does not resolve, so the lookup is
		// skipped. The finding is still reported: dropping it here would make the reported
		// secrets depend on whether verification was requested, and on the order in which
		// candidates happened to be processed.
		logger.V(3).Info("Skipping verification: no such host", "baseUrl", baseUrl)
		return detectors.VerificationResult{VerificationError: errNoSuchHost}, nil
	}

	client := s.client
	if client == nil {
		client = defaultClient
	}

	isVerified, verificationErr := s.verifyMatch(ctx, client, baseUrl, candidate.VerificationContext["service_name"], candidate.SecretParts["key"])
	if verificationErr != nil {
		var dnsErr *net.DNSError
		if errors.As(verificationErr, &dnsErr) && dnsErr.IsNotFound {
			invalidHosts.Set(baseUrl, struct{}{})
		}
	}
	return detectors.VerificationResult{Verified: isVerified, VerificationError: verificationErr}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AzureDirectManagementKey
}

func (s Scanner) Description() string {
	return "Azure API Management provides a direct management REST API for performing operations on selected entities, such as users, groups, products, and subscriptions."
}

func (s Scanner) IsFalsePositive(_ detectors.Result) (bool, string) {
	return false, ""
}

func (s Scanner) verifyMatch(ctx context.Context, client *http.Client, baseUrl, serviceName, key string) (bool, error) {
	url := fmt.Sprintf(
		"%s/subscriptions/default/resourceGroups/default/providers/Microsoft.ApiManagement/service/%s/apis?api-version=2024-05-01",
		baseUrl, serviceName,
	)
	accessToken, err := generateAccessToken(key)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", fmt.Sprintf("SharedAccessSignature %s", accessToken))
	resp, err := client.Do(req)
	if err != nil {
		// A transport failure means the credential was never tested, so the result is
		// indeterminate. Returning (false, nil) here would report it as a rejection.
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", resp.StatusCode)
	}
}

// https://learn.microsoft.com/en-us/rest/api/apimanagement/apimanagementrest/azure-api-management-rest-api-authentication
func generateAccessToken(key string) (string, error) {
	expiry := time.Now().UTC().Add(5 * time.Second).Format(RFC3339WithoutMicroseconds) // expire in 5 seconds
	expiry = expiry + ".0000000Z"                                                      // 7 decimals microsecond's precision is must for access token

	// Construct the string-to-sign
	stringToSign := fmt.Sprintf("integration\n%s", expiry)

	// Generate HMAC-SHA512 signature
	h := hmac.New(sha512.New, []byte(key))
	h.Write([]byte(stringToSign))
	signature := h.Sum(nil)

	// Base64 encode the signature
	encodedSignature := base64.StdEncoding.EncodeToString(signature)

	// Create the access token
	accessToken := fmt.Sprintf("uid=integration&ex=%s&sn=%s", expiry, encodedSignature)
	return accessToken, nil
}
