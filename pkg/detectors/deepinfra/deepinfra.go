package deepinfra

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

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
	// DeepInfra keys have no fixed prefix and no documented length, so a match is only
	// accepted directly after the word "deepinfra": an optional API/key/token suffix,
	// then an assignment or quoting characters, then the key.
	keyPat = regexp.MustCompile(`(?i:deepinfra(?:[_.\-]?api)?(?:[_.\-]?(?:key|token))?)["']?[ \t]*(?::=|=>|[=:])?[ \t]*["']?\b([A-Za-z0-9]{32,64})\b`)
)

// Keywords are used for efficiently pre-filtering chunks.
func (s Scanner) Keywords() []string {
	return []string{"deepinfra"}
}

// FromData will find and optionally verify DeepInfra secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		uniqueMatches[match[1]] = struct{}{}
	}

	for match := range uniqueMatches {
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_DeepInfra,
			Raw:          []byte(match),
			ExtraData: map[string]string{
				"rotation_guide": "https://docs.deepinfra.com/account/authentication",
			},
			SecretParts: map[string]string{"key": match},
		}

		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}

			isVerified, verificationErr := verifyMatch(ctx, client, match)
			s1.Verified = isVerified
			s1.SetVerificationError(verificationErr, match)
		}

		results = append(results, s1)
	}

	return
}

// missingScopeMessage is what DeepInfra returns, with a 403, when a key
// authenticates but was not granted the scope that /v1/me requires.
const missingScopeMessage = "does not have the 'account:read' scope"

func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.deepinfra.com/v1/me", nil)
	if err != nil {
		return false, err
	}
	req.Header.Add("Authorization", "Bearer "+token)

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
		body, err := io.ReadAll(io.LimitReader(res.Body, 4096))
		if err != nil {
			return false, err
		}
		if strings.Contains(string(body), missingScopeMessage) {
			return true, nil
		}
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	default:
		return false, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_DeepInfra
}

func (s Scanner) Description() string {
	return "DeepInfra is an inference platform for hosted AI models. DeepInfra API keys grant access to model inference and account APIs, billed to the key owner."
}
