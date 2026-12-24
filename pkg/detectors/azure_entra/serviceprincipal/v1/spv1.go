package v1

import (
	"context"
	"net/http"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/azure_entra"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/azure_entra/serviceprincipal"
	v2 "github.com/trufflesecurity/trufflehog/v3/pkg/detectors/azure_entra/serviceprincipal/v2"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ interface {
	detectors.LegacyDetector
	detectors.Versioner
} = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	// TODO: Azure storage access keys and investigate other types of creds.
	// https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow#second-case-access-token-request-with-a-certificate
	// https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow#third-case-access-token-request-with-a-federated-credential
	//clientSecretPat = regexp.MustCompile(`(?i)(?:secret|password| -p[ =]).{0,80}?([\w~@[\]:.?*/+=-]{31,34}`)
	// TODO: Tighten this regex and replace it with above.
	secretPat = regexp.MustCompile(`(?i)(?:secret|password| -p[ =]).{0,80}[^A-Za-z0-9!#$%&()*+,\-./:;<=>?@[\\\]^_{|}~]([A-Za-z0-9!#$%&()*+,\-./:;<=>?@[\\\]^_{|}~]{31,34})[^A-Za-z0-9!#$%&()*+,\-./:;<=>?@[\\\]^_{|}~]`)
)

func (s Scanner) Version() int {
	return 1
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"azure", "az", "entra", "msal", "login.microsoftonline.com", ".onmicrosoft.com"}
}

// FromData will find and optionally verify Azure secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	clientSecrets := findSecretMatches(dataStr)
	if len(clientSecrets) == 0 {
		return
	}
	clientIds := azure_entra.FindClientIdOffsets(dataStr)
	if len(clientIds) == 0 {
		return
	}
	tenantIds := azure_entra.FindTenantIdOffsets(dataStr)

	client := s.client
	if client == nil {
		client = defaultClient
	}
	// The handling logic is identical for both versions.
	results = append(results, v2.ProcessData(ctx, dataStr, clientSecrets, clientIds, tenantIds, verify, client)...)
	return results, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Azure
}

func (s Scanner) Description() string {
	return serviceprincipal.Description
}

func findSecretMatches(data string) map[string]struct{} {
	uniqueMatches := make(map[string]struct{})
	for _, match := range secretPat.FindAllStringSubmatch(data, -1) {
		m := match[1]
		// Ignore secrets that are handled by the V2 detector.
		if v2.SecretPat.MatchString(m) {
			continue
		}
		uniqueMatches[m] = struct{}{}
	}
	return uniqueMatches
}

// Detect finds client secrets in the input, with one candidate per client and tenant ID they could pair with.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	clientSecrets := findSecretMatches(dataStr)
	if len(clientSecrets) == 0 {
		return nil, nil
	}
	clientIds := azure_entra.FindClientIdMatches(dataStr)
	if len(clientIds) == 0 {
		return nil, nil
	}
	tenantIds := azure_entra.FindTenantIdMatches(dataStr)

	// The handling logic is identical for both versions.
	return v2.DetectCandidates(clientSecrets, clientIds, tenantIds), nil
}

// Raw returns the Raw and RawV2 that identify the secret with these parts, as v2 builds them.
func (s Scanner) Raw(parts map[string]string) ([]byte, []byte) {
	return v2.Scanner{}.Raw(parts)
}

// Verify checks the client secret with the candidate's client and tenant ID.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}
	return v2.VerifyCandidate(ctx, client, candidate)
}
