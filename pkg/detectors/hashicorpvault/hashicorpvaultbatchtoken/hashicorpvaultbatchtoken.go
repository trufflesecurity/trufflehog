package hashicorpbatchtoken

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

	// Batch tokens: hvb.<50-300 chars>
	batchTokenPat = regexp.MustCompile(
		`\b(hvb\.[A-Za-z0-9_.-]{50,300})(?:[^A-Za-z0-9_.-]|\z)`,
	)

	vaultUrlPat = regexp.MustCompile(`(https?:\/\/[^\s\/]*\.hashicorp\.cloud(?::\d+)?)(?:\/[^\s]*)?`)
)

func (s Scanner) Keywords() []string {
	return []string{"hvb."}
}

func (Scanner) CloudEndpoint() string { return "" }

func (s Scanner) Description() string {
	return "This detector detects and verifies HashiCorp Vault batch tokens"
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
	for _, match := range batchTokenPat.FindAllStringSubmatch(dataStr, -1) {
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
	for _, endpoint := range s.Endpoints(endpoints...) {
		for token := range uniqueTokens {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_HashiCorpVaultBatchToken,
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
			"orphan":    fmt.Sprintf("%v", verificationResp.Data.Orphan),
			"renewable": fmt.Sprintf("%v", verificationResp.Data.Renewable),
			"type":      verificationResp.Data.Type,
			"entity_id": verificationResp.Data.EntityId,
		}
		verification.ExtraData["policies"] = strings.Join(verificationResp.Data.Policies, ", ")
	}
	return verification, nil
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_HashiCorpVaultBatchToken
}
