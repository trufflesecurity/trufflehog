package azure_cosmosdb

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	regexp "github.com/wasilibs/go-re2"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/trufflesecurity/trufflehog/v3/pkg/cache/simple"
	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

var (
	defaultClient = common.SaneHttpClient()

	dbKeyPattern = regexp.MustCompile(`([A-Za-z0-9]{86}==)`)
	// account name can contain only lowercase letters, numbers and the `-` character, must be between 3 and 44 characters long.
	accountUrlPattern = regexp.MustCompile(`([a-z0-9-]{3,44}\.(?:documents|table\.cosmos)\.azure\.com)`)

	invalidHosts = simple.NewCache[struct{}]()

	errNoHost = errors.New("no such host")
)

func (s Scanner) getClient() *http.Client {
	if s.client != nil {
		return s.client
	}

	return defaultClient
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AzureCosmosDBKeyIdentifiable
}

func (s Scanner) Description() string {
	return "Azure Cosmos DB is a globally distributed, multi-model database service offered by Microsoft. CosmosDB keys and connection string are used to connect with Cosmos DB."
}

func (s Scanner) Keywords() []string {
	return []string{".documents.azure.com", ".table.cosmos.azure.com"}
}

func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every unique Cosmos DB key in the input with every unique account URL.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	var uniqueKeyMatches, uniqueAccountMatches = make(map[string]struct{}), make(map[string]struct{})

	for _, match := range dbKeyPattern.FindAllStringSubmatch(dataStr, -1) {
		uniqueKeyMatches[match[1]] = struct{}{}
	}

	for _, match := range accountUrlPattern.FindAllStringSubmatch(dataStr, -1) {
		uniqueAccountMatches[match[1]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueKeyMatches)*len(uniqueAccountMatches))
	for key := range uniqueKeyMatches {
		for accountUrl := range uniqueAccountMatches {
			c := detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_AzureCosmosDBKeyIdentifiable,
				SecretParts: map[string]string{
					"key":         key,
					"account_url": accountUrl,
				},
				RawSpec:    detectors.RawSpec{Keys: []string{"key"}},
				RawV2Bytes: []byte("key: " + key + " account_url: " + accountUrl), // key: <key> account_url: <account_url>
				ExtraData:  map[string]string{},
			}

			// The database type follows from the account URL alone, so it is recorded for every
			// finding rather than only for the ones that reach a verification request.
			if strings.Contains(accountUrl, ".documents.azure.com") {
				c.ExtraData["DB Type"] = "Document"
			} else if strings.Contains(accountUrl, ".table.cosmos.azure.com") {
				c.ExtraData["DB Type"] = "Table"
			}

			candidates = append(candidates, c)
		}
	}

	return candidates, nil
}

// Verify checks a Cosmos DB key against its account URL.
func (s Scanner) Verify(_ context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	key := candidate.SecretParts["key"]
	accountUrl := candidate.SecretParts["account_url"]

	if invalidHosts.Exists(accountUrl) {
		// An earlier candidate already proved this host does not resolve, so the lookup is
		// skipped. The finding is still reported: dropping it here would make the reported
		// secrets depend on whether verification was requested, and on the order in which
		// candidates happened to be processed.
		return detectors.VerificationResult{VerificationError: errNoHost}, nil
	}

	var verified bool
	var verificationErr error

	client := s.getClient()

	// perform verification based on db type
	if strings.Contains(accountUrl, ".documents.azure.com") {
		verified, verificationErr = verifyCosmosDocumentDB(client, accountUrl, key)
	} else if strings.Contains(accountUrl, ".table.cosmos.azure.com") {
		verified, verificationErr = verifyCosmosTableDB(client, accountUrl, key)
	}

	if verificationErr != nil {
		var dnsErr *net.DNSError
		if errors.As(verificationErr, &dnsErr) && dnsErr.IsNotFound {
			invalidHosts.Set(accountUrl, struct{}{})
		}
	}

	return detectors.VerificationResult{Verified: verified, VerificationError: verificationErr}, nil
}

// documentation: https://learn.microsoft.com/en-us/rest/api/cosmos-db/list-databases
func verifyCosmosDocumentDB(client *http.Client, accountUrl, key string) (bool, error) {
	// decode the base64 encoded key
	decodedKey, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return false, fmt.Errorf("failed to decode key: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://%s:443/dbs", accountUrl), nil)
	if err != nil {
		return false, fmt.Errorf("failed to create request: %v", err)
	}

	dateRFC1123 := time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
	authHeader := fmt.Sprintf("type=master&ver=1.0&sig=%s", url.QueryEscape(createDocumentsSignature(decodedKey, dateRFC1123)))

	// required headers
	// docs: https://learn.microsoft.com/en-us/rest/api/cosmos-db/common-cosmosdb-rest-request-headers
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("x-ms-date", dateRFC1123)
	req.Header.Set("x-ms-version", "2018-12-31")

	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	// Check response status code
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
}

func createDocumentsSignature(decodedKey []byte, dateRFC1123 string) string {
	stringToSign := fmt.Sprintf(
		"%s\n%s\n%s\n%s\n\n",
		strings.ToLower(http.MethodGet),
		strings.ToLower("dbs"),
		"",
		strings.ToLower(dateRFC1123),
	)

	// compute HMAC-SHA256 signature
	mac := hmac.New(sha256.New, decodedKey)
	mac.Write([]byte(stringToSign))

	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
