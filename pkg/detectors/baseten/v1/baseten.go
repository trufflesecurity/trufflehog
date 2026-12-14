package baseten

import (
	"context"
	"encoding/json"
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
var _ detectors.Versioner = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()
	// Keys issued before the b10_ prefix: https://docs.baseten.co/organization/api-keys#api-key-format
	keyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"baseten"}) + `\b([A-Za-z0-9]{8}\.[A-Za-z0-9]{32})\b`)
)

type userInfo struct {
	UserID        string `json:"user_id"`
	Email         string `json:"email"`
	Name          string `json:"name"`
	WorkspaceName string `json:"workspace_name"`
}

func (s Scanner) Version() int {
	return 1
}

func (s Scanner) Keywords() []string {
	return []string{"baseten"}
}

// FromData will find and optionally verify Baseten secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds Baseten API keys in the input.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(string(input.Data), -1) {
		uniqueMatches[match[1]] = struct{}{}
	}

	candidates := make([]detectors.Candidate, 0, len(uniqueMatches))
	for match := range uniqueMatches {
		candidates = append(candidates, detectors.Candidate{
			DetectorType: detector_typepb.DetectorType_Baseten,
			RawSpec:      detectors.RawSpec{Keys: []string{"key"}},
			ExtraData: map[string]string{
				"rotation_guide": "https://docs.baseten.co/reference/management-api/api-keys/delete-an-api-key",
				"version":        fmt.Sprintf("%d", s.Version()),
			},
			SecretParts: map[string]string{"key": match},
		})
	}
	return candidates, nil
}

// Verify checks a Baseten API key against the API.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	client := s.client
	if client == nil {
		client = defaultClient
	}

	isVerified, extraData, err := verifyMatch(ctx, client, candidate.SecretParts["key"])
	return detectors.VerificationResult{Verified: isVerified, ExtraData: extraData, VerificationError: err}, nil
}

func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, map[string]string, error) {
	// Returns 401 for invalid or revoked keys and 403 for valid keys lacking permission (as of 2026-10-28).
	// https://docs.baseten.co/reference/management-api/overview
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.baseten.co/v1/users/me", nil)
	if err != nil {
		return false, nil, err
	}
	req.Header.Add("Authorization", "Bearer "+token)

	res, err := client.Do(req)
	if err != nil {
		return false, nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		var user userInfo
		if err := json.NewDecoder(res.Body).Decode(&user); err != nil {
			return true, nil, nil
		}
		extraData := map[string]string{
			"user_id":        user.UserID,
			"email":          user.Email,
			"name":           user.Name,
			"workspace_name": user.WorkspaceName,
		}
		for k, v := range extraData {
			if v == "" {
				delete(extraData, k)
			}
		}
		return true, extraData, nil
	case http.StatusForbidden:
		// Valid credentials lacking permission for this endpoint; the key is still live.
		return true, nil, nil
	case http.StatusUnauthorized:
		return false, nil, nil
	default:
		return false, nil, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_Baseten
}

func (s Scanner) Description() string {
	return "Baseten is a platform for deploying and serving machine learning models. Baseten API keys grant access to model inference and the management API for a user or workspace."
}
