package shippo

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
	defaultClient = common.SaneHttpClient()

	// Shippo live tokens:
	// Format: shippo_live_ or shippo_test_ + 40 hex characters
	shippoLiveTokenPat = regexp.MustCompile(
		`\b(shippo_(live|test)_[a-f0-9]{40})\b`,
	)
)

// Keywords used for fast pre-filtering
func (s Scanner) Keywords() []string {
	return []string{"shippo_live_", "shippo_test_"}
}

func (s Scanner) getClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return defaultClient
}

// FromData scans for Shippo live API tokens and optionally verifies them
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Shippo live API tokens in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	var candidates []detectors.Candidate

	dataStr := string(input.Data)

	uniqueTokens := make(map[string]struct{})
	for _, match := range shippoLiveTokenPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueTokens[match[1]] = struct{}{}
	}

	for token := range uniqueTokens {
		result := detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Shippo,
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
			Redacted:     token[:12] + "...",
			SecretParts: map[string]string{
				"key": token,
			},
		}

		candidates = append(candidates, result)
	}

	return candidates, nil
}

// Verify checks one of the Shippo live API tokens against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	token := candidate.SecretParts["key"]
	var verification detectors.VerificationResult
	verified, verificationErr := verifyShippoToken(
		ctx,
		s.getClient(),
		token,
	)
	verification.VerificationError = verificationErr
	verification.Verified = verified
	return verification, nil
}

func verifyShippoToken(
	ctx context.Context,
	client *http.Client,
	token string,
) (bool, error) {

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		"https://api.goshippo.com/shippo-accounts?page=1&results=1",
		http.NoBody,
	)
	if err != nil {
		return false, err
	}

	req.Header.Set("Authorization", "ShippoToken "+token)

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
	case http.StatusUnauthorized, http.StatusForbidden:
		// Token invalid or revoked
		return false, nil
	default:
		return false, fmt.Errorf(
			"unexpected HTTP response status %d",
			res.StatusCode,
		)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Shippo
}

func (s Scanner) Description() string {
	return "Shippo is a shipping API platform. Shippo live API tokens can be used to authenticate API requests and manage shipping operations."
}
