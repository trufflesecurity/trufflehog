package langfuse

import (
	"context"
	"fmt"
	"io"
	"net/http"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	publicKey     = regexp.MustCompile(detectors.PrefixRegex([]string{"langfuse"}) + `\b(pk-lf-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`)
	secretKey     = regexp.MustCompile(detectors.PrefixRegex([]string{"langfuse"}) + `\b(sk-lf-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`)
)

func (s Scanner) Keywords() []string {
	return []string{"pk-lf-", "sk-lf-"}
}

// FromData will find and optionally verify Langfuse secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Langfuse secrets in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate
	dataStr := string(input.Data)

	publicKeyMatches := make(map[string]struct{})
	for _, match := range publicKey.FindAllStringSubmatch(dataStr, -1) {
		publicKeyMatches[match[1]] = struct{}{}
	}

	secretKeyMatches := make(map[string]struct{})
	for _, match := range secretKey.FindAllStringSubmatch(dataStr, -1) {
		secretKeyMatches[match[1]] = struct{}{}
	}

	for pkMatch := range publicKeyMatches {
		for skMatch := range secretKeyMatches {
			s1 := detectors.Candidate{
				VerificationContext: map[string]string{"pkMatch": pkMatch},
				DetectorType:        detector_typepb.DetectorType_Langfuse,
				RawSpec:             detectors.RawSpec{Keys: []string{"key"}},
				SecretParts:         map[string]string{"key": skMatch},
			}

			candidates = append(candidates, s1)
		}
	}

	return candidates, nil
}

// Verify checks a Langfuse secret against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	skMatch := candidate.SecretParts["key"]
	pkMatch := candidate.VerificationContext["pkMatch"]
	var result detectors.VerificationResult

	client := s.client
	if client == nil {
		client = defaultClient
	}

	isVerified, verificationErr := verifyMatch(ctx, client, pkMatch, skMatch)
	result.Verified = isVerified
	if verificationErr != nil {
		result.VerificationError = verificationErr
	}
	return result, nil
}

func verifyMatch(ctx context.Context, client *http.Client, pkMatch string, skMatch string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://cloud.langfuse.com/api/public/projects", nil)
	if err != nil {
		return false, err
	}

	req.SetBasicAuth(pkMatch, skMatch)
	res, err := client.Do(req)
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
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Langfuse
}

func (s Scanner) Description() string {
	return "Langfuse is a platform for building and scaling AI applications. Langfuse API keys can be used to access these services."
}
