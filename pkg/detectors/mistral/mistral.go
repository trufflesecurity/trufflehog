package mistral

import (
	"context"
	"fmt"
	"io"
	"net/http"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

const (
	verifyURL        = "https://api.mistral.ai/v1/models"
	rotationGuideURL = "https://docs.mistral.ai/admin/identity-access/api-keys"
	contextKeyword   = "mistral"
)

var (
	defaultClient = detectors.NewClientWithDedup(detectors.DetectorHttpClientWithNoLocalAddresses)

	// Mistral API keys are 32 alphanumeric characters without a distinctive
	// prefix. Require the provider keyword within the same 40-character
	// proximity window used by detectors.PrefixRegex, in either direction.
	// The forward pattern covers environment and SDK configurations. The
	// reverse direction only accepts the specific api.mistral.ai host, and the
	// dedicated Authorization pattern covers a Bearer token after a longer API
	// path such as /v1/chat/completions.
	prefixKeyPat        = regexp.MustCompile(detectors.PrefixRegex([]string{contextKeyword}) + `\b([A-Za-z0-9]{32})\b`)
	apiHostSuffixPat    = regexp.MustCompile(`\b([A-Za-z0-9]{32})\b(?:.|[\n\r]){0,40}?(?i:api\.mistral\.ai)\b`)
	authAfterAPIHostPat = regexp.MustCompile(`(?i)api\.mistral\.ai(?:.|[\n\r]){0,80}?authorization\s*:\s*bearer\s+([A-Za-z0-9]{32})\b`)
)

type Scanner struct {
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.ResultVerifier = (*Scanner)(nil)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{contextKeyword}
}

// FromData finds Mistral API keys and optionally verifies them.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, match := range prefixKeyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueMatches[match[1]] = struct{}{}
	}
	for _, match := range apiHostSuffixPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueMatches[match[1]] = struct{}{}
	}
	for _, match := range authAfterAPIHostPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueMatches[match[1]] = struct{}{}
	}

	for match := range uniqueMatches {
		result := detectors.Result{
			DetectorType: detector_typepb.DetectorType_MistralAI,
			Raw:          []byte(match),
			Redacted:     match[:8] + "...",
			ExtraData: map[string]string{
				"rotation_guide": rotationGuideURL,
			},
			SecretParts: map[string]string{"key": match},
		}

		if verify {
			s.VerifyResult(ctx, &result)
		}

		results = append(results, result)
	}

	return results, nil
}

// VerifyResult verifies one extracted key. The verification cache uses this
// method to verify only results that are not cached yet.
func (s Scanner) VerifyResult(ctx context.Context, result *detectors.Result) {
	client := s.verificationClient()
	key := string(result.Raw)
	verified, err := verifyMatch(ctx, client, key)
	result.Verified = verified
	result.SetVerificationError(err, key)
}

// verificationClient keeps the shared deduplication transport while reading
// the current detector timeout. NewClientWithDedup copies the base client's
// Timeout at construction time, so a later OverrideDetectorTimeout would not
// otherwise reach the clone.
func (s Scanner) verificationClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	client := *defaultClient
	client.Timeout = detectors.DetectorHttpClientWithNoLocalAddresses.Timeout
	return &client
}

func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, error) {
	// Listing models is a read-only request and does not consume tokens.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	res, err := detectors.DoWithDedup(client, detector_typepb.DetectorType_MistralAI, token, req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	default:
		// TruffleHog's verification contract classifies anything other than
		// the explicit verified/invalid responses as indeterminate, including
		// rate limits and server errors. Transient conditions must not be
		// reported as determinately invalid credentials.
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_MistralAI
}

func (s Scanner) Description() string {
	return "Mistral AI is a platform that offers large language models through an API. Mistral AI API keys can be used to access these models."
}
