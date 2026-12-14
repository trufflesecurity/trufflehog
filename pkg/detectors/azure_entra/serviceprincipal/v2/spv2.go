package v2

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/azure_entra"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/azure_entra/serviceprincipal"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ interface {
	detectors.Detector
	detectors.Versioner
} = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()

	SecretPat = regexp.MustCompile(`(?:[^a-zA-Z0-9_~.-]|\A)([a-zA-Z0-9_~.-]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:[^a-zA-Z0-9_~.-]|\z)`)
)

func (s Scanner) Version() int {
	return 2
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"q~"}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Azure
}

func (s Scanner) Description() string {
	return serviceprincipal.Description
}

// FromData will find and optionally verify Azure secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds client secrets in the input, with one candidate per client and tenant ID they could pair with.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	clientSecrets := findSecretMatches(dataStr)
	if len(clientSecrets) == 0 {
		return nil, nil
	}
	clientIds := azure_entra.FindClientIdMatches(dataStr)
	tenantIds := azure_entra.FindTenantIdMatches(dataStr)

	return DetectCandidates(clientSecrets, clientIds, tenantIds), nil
}

// Verify checks the client secret with the candidate's client and tenant ID.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}
	return VerifyCandidate(ctx, client, candidate)
}

// DetectCandidates returns one candidate per client secret, client ID and tenant ID, skipping pairs where the client
// ID is the tenant ID. A secret with no such pair gets one candidate with no client or tenant.
func DetectCandidates(clientSecrets, clientIds, tenantIds map[string]struct{}) []detectors.Candidate {
	secrets := slices.Sorted(maps.Keys(clientSecrets))
	clients := slices.Sorted(maps.Keys(clientIds))
	tenants := slices.Sorted(maps.Keys(tenantIds))

	var candidates []detectors.Candidate
	for _, clientSecret := range secrets {
		paired := false
		for _, clientId := range clients {
			for _, tenantId := range tenants {
				if clientId == tenantId {
					continue
				}
				candidates = append(candidates, createCandidate(tenantId, clientId, clientSecret))
				paired = true
			}
		}
		if !paired {
			candidates = append(candidates, createCandidate("", "", clientSecret))
		}
	}
	return candidates
}

// VerifyCandidate checks a candidate from DetectCandidates with its own client and tenant ID. A candidate without
// both can't be verified.
func VerifyCandidate(ctx context.Context, client *http.Client, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	clientSecret := candidate.SecretParts["key"]
	clientId := candidate.VerificationContext["client_id"]
	tenantId := candidate.VerificationContext["tenant_id"]
	if clientId == "" || tenantId == "" {
		return detectors.VerificationResult{}, nil
	}

	exists, err := azure_entra.TenantExists(logContext.AddLogger(ctx), client, tenantId)
	if err != nil {
		return detectors.VerificationResult{}, err
	}
	if !exists {
		return detectors.VerificationResult{}, nil
	}

	isVerified, extraData, err := serviceprincipal.VerifyCredentials(ctx, client, tenantId, clientId, clientSecret)
	switch {
	case err == nil:
		return detectors.VerificationResult{Verified: isVerified, ExtraData: extraData}, nil
	case errors.Is(err, serviceprincipal.ErrSecretInvalid),
		errors.Is(err, serviceprincipal.ErrSecretExpired),
		errors.Is(err, serviceprincipal.ErrTenantNotFound),
		errors.Is(err, serviceprincipal.ErrClientNotFoundInTenant):
		// Azure says this secret doesn't work with this client and tenant.
		return detectors.VerificationResult{}, nil
	default:
		return detectors.VerificationResult{}, err
	}
}

// createCandidate returns the candidate for a client secret and the client and tenant it pairs with, if any.
func createCandidate(tenantId string, clientId string, clientSecret string) detectors.Candidate {
	c := detectors.Candidate{
		DetectorType: detector_typepb.DetectorType_Azure,
		RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
		SecretParts:  map[string]string{"key": clientSecret},
		Redacted:     clientSecret[:5] + "...",
	}

	// Tenant ID is required for verification, but it may not always be present.
	// e.g., ACR or Azure SQL use client id+secret without tenant.
	if clientId != "" && tenantId != "" {
		c.VerificationContext = map[string]string{"client_id": clientId, "tenant_id": tenantId}

		var sb strings.Builder
		sb.WriteString(`{`)
		sb.WriteString(`"clientSecret":"` + clientSecret + `"`)
		sb.WriteString(`,"clientId":"` + clientId + `"`)
		sb.WriteString(`,"tenantId":"` + tenantId + `"`)
		sb.WriteString(`}`)
		c.RawV2Bytes = []byte(sb.String())
	}
	return c
}

func findSecretMatches(data string) map[string]struct{} {
	uniqueMatches := make(map[string]struct{})
	for _, match := range SecretPat.FindAllStringSubmatch(data, -1) {
		uniqueMatches[match[1]] = struct{}{}
	}
	return uniqueMatches
}
