package circleci

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.EndpointSetter
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.EndpointCustomizer = (*Scanner)(nil)
var _ detectors.Versioner = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()

	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"circle"}) + `([a-fA-F0-9]{40})`)
)

func (s Scanner) getClient() *http.Client {
	if s.client != nil {
		return s.VerificationClient(s.client)
	}

	return s.VerificationClient(defaultClient)
}

func (Scanner) Version() int { return 1 }

func (Scanner) CloudEndpoint() string { return "https://circleci.com" }

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"circle"}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Circle
}

func (s Scanner) Description() string {
	return "CircleCI is a continuous integration and delivery platform used to build, test, and deploy software. CircleCI tokens can be used to interact with the CircleCI API and access various resources and functionalities."
}

// FromData will find and optionally verify Circle secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds CircleCI tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var uniqueTokens = make(map[string]struct{})

	for _, match := range keyPat.FindAllStringSubmatch(string(input.Data), -1) {
		uniqueTokens[match[1]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueTokens))
	for token := range uniqueTokens {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Circle,
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
			SecretParts:  map[string]string{"key": token},
			ExtraData: map[string]string{
				"Version": strconv.Itoa(s.Version()),
			},
		})
	}
	return candidates, nil
}

// Verify checks a CircleCI token against each configured endpoint.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	token := candidate.SecretParts["key"]
	// https://circleci.com/docs/api/#authentication
	var verificationErr error
	for _, endpoint := range s.Endpoints() {
		isVerified, endpointErr := VerifyCircleCIToken(ctx, s.getClient(), endpoint, token)
		if isVerified {
			return detectors.VerificationResult{Verified: true}, nil
		}
		if verificationErr == nil && endpointErr != nil {
			verificationErr = endpointErr
		}
	}
	return detectors.VerificationResult{VerificationError: verificationErr}, nil
}

func VerifyCircleCIToken(ctx context.Context, client *http.Client, baseURL string, token string) (bool, error) {
	verifyURL := strings.TrimRight(baseURL, "/") + "/api/v2/me"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, http.NoBody)
	if err != nil {
		return false, err
	}

	req.Header.Add("Accept", "application/json;")
	req.Header.Add("Circle-Token", token)

	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}

	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
}
