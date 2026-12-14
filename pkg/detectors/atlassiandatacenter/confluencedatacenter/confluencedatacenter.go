package confluencedatacenter

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/trufflesecurity/trufflehog/v3/pkg/cache/simple"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/atlassiandatacenter"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	detectors.DefaultMultiPartCredentialProvider
	detectors.EndpointSetter
	client *http.Client
}

var (
	_ detectors.Detector           = (*Scanner)(nil)
	_ detectors.EndpointCustomizer = (*Scanner)(nil)
)

func (Scanner) CloudEndpoint() string { return "" }

var (
	defaultClient = detectors.DetectorHttpClientWithLocalAddresses

	keywords = []string{"confluence", "atlassian", "wiki"}

	// 44-char base64 PAT; decoded form must match the structural check in atlassiandatacenter.IsStructuralPAT.
	tokenPat = atlassiandatacenter.GetDCTokenPat(keywords)
	urlPat   = atlassiandatacenter.GetURLPat(keywords)

	invalidHosts = simple.NewCache[struct{}]()
	errNoHost    = errors.New("no such host")
)

func (s Scanner) Keywords() []string {
	return keywords
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_ConfluenceDataCenter
}

func (s Scanner) Description() string {
	return "Confluence Data Center is Atlassian's self-hosted wiki product. Personal Access Tokens (PATs) authenticate via Bearer auth against the REST API and grant access scoped to the issuing user."
}

func (s Scanner) getClient() *http.Client {
	return s.VerificationClient(cmp.Or(s.client, defaultClient))
}

func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect pairs every Confluence Data Center PAT in the input with every URL not cached as unreachable. A token with
// no such URL is reported on its own.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	uniqueTokens := make(map[string]struct{})
	for _, m := range tokenPat.FindAllStringSubmatch(dataStr, -1) {
		if _, seen := uniqueTokens[m[1]]; seen {
			continue
		}
		if atlassiandatacenter.IsStructuralPAT(m[1]) {
			uniqueTokens[m[1]] = struct{}{}
		}
	}
	if len(uniqueTokens) == 0 {
		return nil, nil
	}

	allURLs := atlassiandatacenter.FindEndpoints(dataStr, urlPat, s.Endpoints)

	// Filter hosts cached as unreachable from prior calls once up front.
	// Hosts that become unreachable during verification are reported by
	// Verify as errNoHost.
	liveURLs := make([]string, 0, len(allURLs))
	for _, u := range allURLs {
		if !invalidHosts.Exists(u) {
			liveURLs = append(liveURLs, u)
		}
	}

	var candidates []detectors.Candidate
	for token := range uniqueTokens {
		for _, baseURL := range liveURLs {
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_ConfluenceDataCenter,
				RawSpec:      detectors.RawSpec{Keys: []string{"token"}},
				SecretParts: map[string]string{
					"token": token,
					"url":   baseURL,
				},
				RawV2Spec: &detectors.RawSpec{Keys: []string{"token", "url"}, Delimiter: ":"},
				ExtraData: map[string]string{
					"base_url": baseURL,
				},
			})
		}

		if len(liveURLs) == 0 {
			// No reachable URL in context — emit an unverified token-only
			// result and annotate why we couldn't verify.
			candidates = append(candidates, detectors.Candidate{
				DetectorType: detector_typepb.DetectorType_ConfluenceDataCenter,
				RawSpec:      detectors.RawSpec{Keys: []string{"token"}},
				SecretParts:  map[string]string{"token": token},
				RawV2Spec:    &detectors.RawSpec{Keys: []string{"token"}},
				ExtraData: map[string]string{
					"verification_note": "no reachable Confluence Data Center URL found in context; token reported unverified",
				},
			})
		}
	}

	return candidates, nil
}

// Verify checks a PAT against its URL. A token-only candidate has no URL and is left unverified.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	baseURL, ok := candidate.SecretParts["url"]
	if !ok {
		return detectors.VerificationResult{}, nil
	}
	if invalidHosts.Exists(baseURL) {
		return detectors.VerificationResult{VerificationError: errNoHost}, nil
	}

	isVerified, vErr := verifyPAT(ctx, s.getClient(), baseURL, candidate.SecretParts["token"])
	if errors.Is(vErr, errNoHost) {
		invalidHosts.Set(baseURL, struct{}{})
	}
	return detectors.VerificationResult{Verified: isVerified, VerificationError: vErr}, nil
}

func verifyPAT(ctx context.Context, client *http.Client, baseURL, token string) (bool, error) {
	endpoint := strings.TrimRight(baseURL, "/") + "/rest/api/user/current"

	isVerified, _, err := atlassiandatacenter.MakeVerifyRequest(ctx, client, endpoint, token)
	if err != nil {
		if strings.Contains(err.Error(), "no such host") {
			return false, errNoHost
		}
		return false, err
	}
	return isVerified, nil
}
