package refreshtoken

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/azure_entra"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
	detectors.DefaultMultiPartCredentialProvider
}

// Ensure the Scanner satisfies the interface at compile time.
var _ interface {
	detectors.Detector
	detectors.MaxSecretSizeProvider
	detectors.StartOffsetProvider
} = (*Scanner)(nil)

var (
	defaultClient = common.SaneHttpClient()

	refreshTokenPat = regexp.MustCompile(`\b[01]\.A[\w-]{50,}(?:\.\d)?\.Ag[\w-]{250,}(?:\.A[\w-]{200,})?`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"0.A", "1.A"}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_AzureRefreshToken
}

func (s Scanner) Description() string {
	return "Azure Entra ID refresh tokens provide long-lasting access to an account."
}

func (Scanner) MaxSecretSize() int64 { return 2048 }

func (Scanner) StartOffset() int64 { return 4096 }

// FromData will find and optionally verify Azure RefreshToken secrets in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	return detectors.FromData(ctx, s, verify, data)
}

// Detect finds refresh tokens in the input, with one candidate per client and tenant ID they could pair with. When no
// client or tenant ID is found, the candidates use the default one.
func (s Scanner) Detect(_ context.Context, input detectors.DetectInput) ([]detectors.Candidate, error) {
	dataStr := string(input.Data)

	tokenMatches := findTokenMatches(dataStr)
	if len(tokenMatches) == 0 {
		return nil, nil
	}
	clientMatches := azure_entra.FindClientIdMatches(dataStr)
	if len(clientMatches) == 0 {
		clientMatches[defaultClientId] = struct{}{}
	}
	tenantMatches := azure_entra.FindTenantIdMatches(dataStr)
	if len(tenantMatches) == 0 {
		tenantMatches[defaultTenantId] = struct{}{}
	}
	tokens := slices.Sorted(maps.Keys(tokenMatches))
	clientIds := slices.Sorted(maps.Keys(clientMatches))
	tenantIds := slices.Sorted(maps.Keys(tenantMatches))

	candidates := make([]detectors.Candidate, 0, len(tokens)*len(clientIds)*len(tenantIds))
	for _, token := range tokens {
		for _, clientId := range clientIds {
			for _, tenantId := range tenantIds {
				candidates = append(candidates, createCandidate(token, clientId, tenantId))
			}
		}
	}
	return candidates, nil
}

// Verify checks the refresh token with the candidate's client and tenant ID.
func (s Scanner) Verify(ctx context.Context, candidate detectors.Candidate) (detectors.VerificationResult, error) {
	token := candidate.SecretParts["key"]
	clientId := candidate.VerificationContext["client_id"]
	tenantId := candidate.VerificationContext["tenant_id"]

	client := s.client
	if client == nil {
		client = defaultClient
	}

	exists, err := azure_entra.TenantExists(logContext.AddLogger(ctx), client, tenantId)
	if err != nil {
		return detectors.VerificationResult{}, err
	}
	if !exists {
		return detectors.VerificationResult{}, nil
	}

	isVerified, extraData, err := verifyMatch(ctx, client, token, clientId, tenantId)
	switch {
	case err == nil:
		return detectors.VerificationResult{Verified: isVerified, ExtraData: extraData}, nil
	case errors.Is(err, ErrTenantNotFound),
		errors.Is(err, ErrClientNotFoundInTenant),
		errors.Is(err, ErrTokenExpired),
		errors.Is(err, ErrTokenRevoked):
		// Azure says this token doesn't work with this client and tenant.
		return detectors.VerificationResult{}, nil
	default:
		return detectors.VerificationResult{}, err
	}
}

const defaultTenantId = "common"
const defaultClientId = "d3590ed6-52b3-4102-aeff-aad2292ab01c" // Microsoft Office

var (
	ErrTokenExpired           = errors.New("token expired")
	ErrTokenRevoked           = errors.New("token revoked")
	ErrTenantNotFound         = errors.New("tenant not found")
	ErrClientNotFoundInTenant = errors.New("application was not found in tenant")
)

// https://learn.microsoft.com/en-us/advertising/guides/authentication-oauth-get-tokens?view=bingads-13#refresh-accesstoken
func verifyMatch(ctx context.Context, client *http.Client, refreshToken string, clientId string, tenantId string) (bool, map[string]string, error) {
	data := url.Values{}
	data.Set("client_id", clientId)
	data.Set("scope", "https://graph.microsoft.com/.default")
	data.Set("refresh_token", refreshToken)
	data.Set("grant_type", "refresh_token")

	tokenUrl := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", tenantId)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenUrl, bytes.NewBufferString(data.Encode()))
	if err != nil {
		return false, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	res, err := client.Do(req)
	if err != nil {
		return false, nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	// Refresh token is valid.
	if res.StatusCode == http.StatusOK {
		var okResp successResponse
		if err := json.NewDecoder(res.Body).Decode(&okResp); err != nil {
			return false, nil, err
		}

		extraData := map[string]string{
			"Tenant": tenantId,
			"Client": clientId,
			"Scope":  okResp.Scope,
		}

		// Add claims from the access token.
		token, _ := jwt.Parse(okResp.AccessToken, nil)
		if token != nil {
			claims := token.Claims.(jwt.MapClaims)

			if app := fmt.Sprint(claims["app_displayname"]); app != "" {
				extraData["Application"] = app
			}

			// The user information can be in a few claims.
			switch {
			case claims["email"] != nil:
				extraData["User"] = fmt.Sprint(claims["email"])
			case claims["upn"] != nil:
				extraData["User"] = fmt.Sprint(claims["upn"])
			case claims["unique_name"]:
				extraData["User"] = fmt.Sprint(claims["unique_name"])
			}
		}
		return true, extraData, nil
	}

	// Credentials *probably* aren't valid.
	var errResp errorResponse
	if err := json.NewDecoder(res.Body).Decode(&errResp); err != nil {
		return false, nil, err
	}

	switch res.StatusCode {
	case http.StatusBadRequest:
		// Error codes can be looked up by removing the `AADSTS` prefix.
		// https://login.microsoftonline.com/error?code=9002313
		d := errResp.Description
		switch {
		case strings.HasPrefix(d, "AADSTS70008:"),
			strings.HasPrefix(d, "AADSTS700082:"),
			strings.HasPrefix(d, "AADSTS70043:"):
			// https://login.microsoftonline.com/error?code=70008
			// https://login.microsoftonline.com/error?code=700082
			// https://login.microsoftonline.com/error?code=70043
			return false, nil, ErrTokenExpired
		case strings.HasPrefix(d, "AADSTS50173:"):
			// https://login.microsoftonline.com/error?code=50173
			// Token was explicitly revoked by the user or an administrator.
			return false, nil, ErrTokenRevoked
		case strings.HasPrefix(d, "AADSTS700016:"):
			// https://login.microsoftonline.com/error?code=700016
			return false, nil, ErrClientNotFoundInTenant
		case strings.HasPrefix(d, "AADSTS90002:"):
			// https://login.microsoftonline.com/error?code=90002
			return false, nil, ErrTenantNotFound
		case strings.HasPrefix(d, "AADSTS9002313:"):
			// This seems to be a generic "invalid token" error code.
			// 'invalid_grant': AADSTS9002313: Invalid request. Request is malformed or invalid.
			return false, nil, nil
		default:
			return false, nil, fmt.Errorf("unexpected error '%s': %s", errResp.Error, errResp.Description)
		}
	case http.StatusUnauthorized:
		// The secret is determinately not verified (nothing to do)
		return false, nil, nil
	default:
		return false, nil, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}
}

type successResponse struct {
	Scope       string `json:"scope"`
	AccessToken string `json:"access_token"`
}

type errorResponse struct {
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

// region Helper methods.
func findTokenMatches(data string) map[string]struct{} {
	uniqueMatches := make(map[string]struct{})
	for _, match := range refreshTokenPat.FindAllStringSubmatch(data, -1) {
		m := match[0]
		if detectors.StringShannonEntropy(m) < 4 {
			continue
		}
		uniqueMatches[m] = struct{}{}
	}
	return uniqueMatches
}

// createCandidate returns the candidate for a refresh token and the client and tenant it pairs with. RawV2 names the
// client and tenant only if neither is a default, as only then were both found alongside the token.
func createCandidate(refreshToken, clientId, tenantId string) detectors.Candidate {
	c := detectors.Candidate{
		DetectorType:        detector_typepb.DetectorType_AzureRefreshToken,
		RawSpec:             detectors.RawSpec{Keys: []string{"key"}},
		SecretParts:         map[string]string{"key": refreshToken},
		VerificationContext: map[string]string{"client_id": clientId, "tenant_id": tenantId},
	}

	if clientId != defaultClientId && tenantId != defaultTenantId {
		var sb strings.Builder
		sb.WriteString(`{`)
		sb.WriteString(`"refreshToken":"` + refreshToken + `"`)
		sb.WriteString(`,"clientId":"` + clientId + `"`)
		sb.WriteString(`,"tenantId":"` + tenantId + `"`)
		sb.WriteString(`}`)
		c.RawV2Bytes = []byte(sb.String())
	}

	return c
}

// endregion
