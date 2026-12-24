package vercel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

// Ensure the Scanner satisfies the interfaces at compile time.
var _ detectors.Detector = (*Scanner)(nil)
var _ detectors.Versioner = (*Scanner)(nil)

func (Scanner) Version() int { return 2 }

var (
	defaultClient = common.SaneHttpClient()

	// Prefixed tokens, issued since February 2026: personal access (vcp_), integration (vci_) and app access (vca_).
	// https://vercel.com/changelog/new-token-formats-and-secret-scanning
	keyPat = regexp.MustCompile(`\b(vc[pia]_[a-zA-Z0-9_-]{56})(?:[^a-zA-Z0-9_-]|\z)`)
)

func (s Scanner) getClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return defaultClient
}

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"vcp_", "vci_", "vca_"}
}

// FromData will find and optionally verify Vercel secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	uniqueTokens := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(string(data), -1) {
		uniqueTokens[match[1]] = struct{}{}
	}

	for token := range uniqueTokens {
		result := detectors.Result{
			DetectorType: detector_typepb.DetectorType_Vercel,
			Raw:          []byte(token),
			SecretParts:  map[string]string{"key": token},
			ExtraData:    map[string]string{"version": strconv.Itoa(s.Version())},
		}

		if verify {
			verified, verificationErr := verifyToken(ctx, s.getClient(), token)
			result.Verified = verified
			result.SetVerificationError(verificationErr, token)
		}

		results = append(results, result)
	}

	return results, nil
}

// verifyToken calls https://vercel.com/docs/rest-api/user/get-the-user
func verifyToken(ctx context.Context, client *http.Client, token string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.vercel.com/v2/user", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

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
	case http.StatusForbidden:
		// An unknown token gets a 403 with "invalidToken": true. Any other 403 says nothing certain about the token.
		var body struct {
			Error struct {
				InvalidToken bool `json:"invalidToken"`
			} `json:"error"`
		}
		if err := json.NewDecoder(res.Body).Decode(&body); err == nil && body.Error.InvalidToken {
			return false, nil
		}
		return false, fmt.Errorf("unexpected HTTP 403 response")
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Vercel
}

func (s Scanner) Description() string {
	return "Vercel is a platform for frontend frameworks and static sites, built to integrate with your headless content, commerce, or database. Vercel API keys can be used to access and manage your Vercel projects and deployments."
}
