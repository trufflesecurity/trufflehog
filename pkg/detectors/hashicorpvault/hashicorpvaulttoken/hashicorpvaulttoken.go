package hashicorpvaulttoken

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/hashicorpvault"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.DefaultMultiPartCredentialProvider
	detectors.EndpointSetter
}

var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.EndpointCustomizer = (*Scanner)(nil)

var (
	defaultClient = detectors.NewClientWithDedup(detectors.DetectorHttpClientWithNoLocalAddresses)

	// Vault tokens:
	// newer vault tokens are around 90-120 chars (exluding the prefix "hvs.") and start with hvs. (HashiCorp Vault Service token)
	// legacy tokens are around 18-40 chars (exluding the prefix "s.") and start with s.
	vaultTokenPat = regexp.MustCompile(
		`\b(hvs\.[A-Za-z0-9_-]{90,120}|s\.[A-Za-z0-9_-]{18,40})(?:$|[^A-Za-z0-9_-])`,
	)

	vaultUrlPat = regexp.MustCompile(`(https?:\/\/[^\s\/]*\.hashicorp\.cloud(?::\d+)?)(?:\/[^\s]*)?`)
)

func (s Scanner) Keywords() []string {
	// We cant use s. as a keyword because it is too broad so that's why we are using "vault".
	return []string{"hvs.", "vault"}
}

func (Scanner) CloudEndpoint() string { return "" }

func (s Scanner) Description() string {
	return "HashiCorp Vault is a secrets management service. Vault tokens (periodic, service, and admin) can be used to access and manage stored secrets and resources."
}

func (s Scanner) getClient() *http.Client {
	return s.VerificationClient(cmp.Or(s.client, defaultClient))
}

func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every unique token in the input with every vault endpoint.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	uniqueTokens := make(map[string]struct{})
	for _, match := range vaultTokenPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueTokens[match[1]] = struct{}{}
	}

	var uniqueVaultUrls = make(map[string]struct{})
	for _, match := range vaultUrlPat.FindAllStringSubmatch(dataStr, -1) {
		url := strings.TrimSpace(match[1])
		uniqueVaultUrls[url] = struct{}{}
	}
	endpoints := make([]string, 0, len(uniqueVaultUrls))
	for endpoint := range uniqueVaultUrls {
		endpoints = append(endpoints, endpoint)
	}

	var candidates []detectors.Candidate
	for token := range uniqueTokens {
		for _, endpoint := range s.Endpoints(endpoints...) {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_HashiCorpVaultToken,
				Redacted:     token[:8] + "...",
				SecretParts: map[string]string{
					"key": token,
					"url": endpoint,
				},
				RawSpec:   detectors.RawSpec{Keys: []string{"key"}},
				RawV2Spec: &detectors.RawSpec{Keys: []string{"key", "url"}, Delimiter: ":"},
			})
		}
	}
	return candidates, nil
}

// Verify checks a token against its vault endpoint.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	verified, verificationResp, verificationErr := hashicorpvault.VerifyVaultToken(
		ctx,
		s.getClient(),
		s.Type(),
		candidate.SecretParts["url"],
		candidate.SecretParts["key"],
	)
	verification := detectors.VerificationResult{Verified: verified, VerificationError: verificationErr}
	if verificationResp != nil {
		verification.ExtraData = map[string]string{
			"policies":  strings.Join(verificationResp.Data.Policies, ", "),
			"orphan":    fmt.Sprintf("%v", verificationResp.Data.Orphan),
			"renewable": fmt.Sprintf("%v", verificationResp.Data.Renewable),
			"type":      verificationResp.Data.Type,
			"entity_id": verificationResp.Data.EntityId, // can be helpful in revoking the token
		}
	}
	return verification, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_HashiCorpVaultToken
}
