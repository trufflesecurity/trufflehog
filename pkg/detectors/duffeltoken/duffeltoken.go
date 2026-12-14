package duffeltoken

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

// Compile-time interface check
var _ detectors.Detector = (*Scanner)(nil)

var (
	defaultClient = detectors.NewClientWithDedup(common.SaneHttpClient())

	// Duffel test token pattern
	// Format: (duffel_test_ or duffel_live_)  + 43 alphanumeric / dash / underscore characters
	duffelTestTokenPat = regexp.MustCompile(
		`\b(duffel_(test|live)_[A-Za-z0-9_-]{43})(?:$|[^A-Za-z0-9_-])`,
	)
)

// Keywords used for fast pre-filtering
func (s Scanner) Keywords() []string {
	return []string{"duffel_test_", "duffel_live_"}
}

func (s Scanner) getClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return defaultClient
}

// FromData scans for Duffel test tokens and optionally verifies them
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds unique Duffel test tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	uniqueTokens := make(map[string]struct{})
	for _, match := range duffelTestTokenPat.FindAllStringSubmatch(string(input.Data), -1) {
		uniqueTokens[match[1]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueTokens))
	for token := range uniqueTokens {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_DuffelToken,
			Redacted:     token[:15] + "...",
			SecretParts: map[string]string{
				"token": token,
			},
			RawSpec: detectors.RawSpec{Keys: []string{"token"}},
		})
	}
	return candidates, nil
}

// Verify checks a Duffel token against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	verified, err := verifyDuffelToken(
		ctx,
		s.getClient(),
		candidate.SecretParts["token"],
	)
	return detectors.VerificationResult{Verified: verified, VerificationError: err}, nil
}

func verifyDuffelToken(
	ctx context.Context,
	client *http.Client,
	token string,
) (bool, error) {

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		"https://api.duffel.com/identity/customer/users?limit=1",
		http.NoBody,
	)
	if err != nil {
		return false, err
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Duffel-Version", "v2")
	req.Header.Set("Accept", "application/json")

	res, err := detectors.DoWithDedup(client, detector_typepb.DetectorType_DuffelToken, token, req)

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
		// Token invalid or revoked
		return false, nil

	case http.StatusForbidden:
		// Token valid but insufficient permissions - treat as verified since the token is active
		return true, nil

	default:
		return false, fmt.Errorf(
			"unexpected HTTP response status %d",
			res.StatusCode,
		)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_DuffelToken
}

func (s Scanner) Description() string {
	return "Duffel is a flight search and booking API service. Duffel API tokens can be used to access and interact with flight search and booking APIs in test environments."
}
