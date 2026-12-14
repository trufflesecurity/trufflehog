package azureapimanagementsubscriptionkey

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/cache/simple"
	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.CustomFalsePositiveChecker = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	urlPat        = regexp.MustCompile(`https://([a-z0-9][a-z0-9-]{0,48}[a-z0-9])\.azure-api\.net`)                                              // https://azure.github.io/PSRule.Rules.Azure/en/rules/Azure.APIM.Name/
	keyPat        = regexp.MustCompile(detectors.PrefixRegex([]string{"azure", ".azure-api.net", "subscription", "key"}) + `([a-zA-Z-0-9]{32})`) // pattern for both Primary and secondary key

	invalidHosts  = simple.NewCache[struct{}]()
	errNoSuchHost = errors.New("no such host")
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{".azure-api.net"}
}

// FromData will find and optionally verify Azure Subscription keys in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every unique API Management URL in the input with every unique subscription key.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	urlMatchesUnique := make(map[string]struct{})
	for _, urlMatch := range urlPat.FindAllStringSubmatch(dataStr, -1) {
		urlMatchesUnique[urlMatch[0]] = struct{}{}
	}
	keyMatchesUnique := make(map[string]struct{})
	for _, keyMatch := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		keyMatchesUnique[strings.TrimSpace(keyMatch[1])] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(urlMatchesUnique)*len(keyMatchesUnique))
	for baseUrl := range urlMatchesUnique {
		for key := range keyMatchesUnique {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_AzureAPIManagementSubscriptionKey,
				SecretParts: map[string]string{
					"url": baseUrl,
					"key": key,
				},
				RawSpec:   detectors.RawSpec{Keys: []string{"url"}},
				RawV2Spec: &detectors.RawSpec{Keys: []string{"url", "key"}, Delimiter: ":"},
			})
		}
	}

	return candidates, nil
}

// Verify checks a subscription key against its API Management URL.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	logger := logContext.AddLogger(ctx).Logger().WithName("azureapimanagementsubscriptionkey")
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

	isVerified, verificationErr := s.verifyMatch(ctx, client, baseUrl, candidate.SecretParts["key"])
	if verificationErr != nil {
		var dnsErr *net.DNSError
		if errors.As(verificationErr, &dnsErr) && dnsErr.IsNotFound {
			invalidHosts.Set(baseUrl, struct{}{})
		}
	}
	return detectors.VerificationResult{Verified: isVerified, VerificationError: verificationErr}, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AzureAPIManagementSubscriptionKey
}

func (s Scanner) Description() string {
	return "Azure API Management provides a direct management REST API for performing operations on selected entities, such as users, groups, products, and subscriptions."
}

func (s Scanner) IsFalsePositive(_ detectors.Result) (bool, string) {
	return false, ""
}

func (s Scanner) verifyMatch(ctx context.Context, client *http.Client, baseUrl, key string) (bool, error) {
	url := baseUrl + "/echo/resource" // default testing endpoint for api management services
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Ocp-Apim-Subscription-Key", key)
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
