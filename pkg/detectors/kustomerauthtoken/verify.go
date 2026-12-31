package kustomerauthtoken

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

const (
	defaultValidateTokenURL = "https://api.kustomerapp.com/v1/auth/validate/token"
	maxRedirectHops         = 3
	maxResponseBody         = 64 * 1024
)

// validateTokenURL is the first-hop validate endpoint (overridden in tests).
var validateTokenURL = defaultValidateTokenURL

type validateResponse struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			UserID string   `json:"userId"`
			OrgID  string   `json:"orgId"`
			Roles  []string `json:"roles"`
		} `json:"attributes"`
	} `json:"data"`
}

func isAllowedKustomerAPIHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return strings.HasSuffix(host, ".kustomerapp.com") || host == "api.kustomerapp.com"
}

func verifyAuthToken(ctx context.Context, client *http.Client, token string) (bool, map[string]string, error) {
	reqURL := validateTokenURL
	for hop := 0; hop <= maxRedirectHops; hop++ {
		verified, extra, nextURL, err := validateTokenOnce(ctx, client, reqURL, token)
		if nextURL != "" {
			if hop == maxRedirectHops {
				return false, nil, fmt.Errorf("too many redirects")
			}
			reqURL = nextURL
			continue
		}
		return verified, extra, err
	}
	return false, nil, fmt.Errorf("too many redirects")
}

func validateTokenOnce(ctx context.Context, client *http.Client, reqURL, token string) (verified bool, extra map[string]string, redirectURL string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return false, nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	res, err := detectors.DoWithDedup(client, detector_typepb.DetectorType_KustomerAuthToken, token, req)
	if err != nil {
		return false, nil, "", err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	switch res.StatusCode {
	case http.StatusOK:
		body, readErr := io.ReadAll(io.LimitReader(res.Body, maxResponseBody))
		if readErr != nil {
			return false, nil, "", readErr
		}
		var parsed validateResponse
		if unmarshalErr := json.Unmarshal(body, &parsed); unmarshalErr != nil {
			return false, nil, "", fmt.Errorf("invalid validate response: %w", unmarshalErr)
		}
		if parsed.Data.Type != "auth-validation" {
			return false, nil, "", fmt.Errorf("unexpected data type %q", parsed.Data.Type)
		}
		extra = map[string]string{
			"user_id": parsed.Data.Attributes.UserID,
			"org_id":  parsed.Data.Attributes.OrgID,
		}
		if roles := parsed.Data.Attributes.Roles; len(roles) > 0 {
			extra["roles"] = strings.Join(roles, ",")
		}
		return true, extra, "", nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return false, nil, "", nil
	default:
		if !isPodRedirectStatus(res.StatusCode) {
			return false, nil, "", fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
		}
		loc := res.Header.Get("Location")
		if loc == "" {
			return false, nil, "", fmt.Errorf("redirect without Location header")
		}
		next, parseErr := resolveRedirectURL(reqURL, loc)
		if parseErr != nil {
			return false, nil, "", parseErr
		}
		if next.Scheme != "https" || !isAllowedKustomerAPIHost(next.Hostname()) {
			return false, nil, "", fmt.Errorf("redirect to untrusted host %q", next.Hostname())
		}
		return false, nil, next.String(), nil
	}
}

// isPodRedirectStatus reports cross-pod redirect responses from api.kustomerapp.com.
// GET validate/token uses 301 for tokens homed in another region; 302/307 also appear;
// 308 is documented for non-GET methods and is followed here for robustness.
func isPodRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently, // 301
		http.StatusFound,              // 302
		http.StatusTemporaryRedirect,  // 307
		http.StatusPermanentRedirect:  // 308
		return true
	default:
		return false
	}
}

func resolveRedirectURL(base, location string) (*url.URL, error) {
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	rel, err := url.Parse(location)
	if err != nil {
		return nil, err
	}
	return baseURL.ResolveReference(rel), nil
}