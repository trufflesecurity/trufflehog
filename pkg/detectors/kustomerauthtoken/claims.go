package kustomerauthtoken

import (
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/golang-jwt/jwt/v5"
)

const (
	claimIssAPI      = "urn:api"
	claimAudConsumer = "urn:consumer"
	claimAudPrivate   = "urn:private"
	claimIDInternal   = "internal"
	claimTypeEdge     = "edge-session"
	claimTypeMFA      = "mfa"
	audEventProv      = "urn:kustomer:event-provenance"
)

var mongoObjectIDPat = regexp.MustCompile(`^[0-9a-f]{24}$`)

// isAuthTokenJWT reports whether decoded header and claims match Kustomer AuthToken JWT rules.
func isAuthTokenJWT(header map[string]any, claims jwt.MapClaims) bool {
	iss, ok := stringClaim(claims, "iss")
	if !ok || iss != claimIssAPI {
		return false
	}
	if !audienceAllowed(claims) {
		return false
	}
	if typ, ok := stringClaim(claims, "typ"); ok {
		if typ == claimTypeEdge || typ == claimTypeMFA {
			return false
		}
	}
	id, okID := stringClaim(claims, "id")
	user, okUser := stringClaim(claims, "user")
	org, okOrg := stringClaim(claims, "org")
	if !okID || !okUser || !okOrg {
		return false
	}
	if id == claimIDInternal {
		return false
	}
	if !mongoObjectIDPat.MatchString(id) || !mongoObjectIDPat.MatchString(user) || !mongoObjectIDPat.MatchString(org) {
		return false
	}
	if _, hasCustomer := claims["customer"]; hasCustomer && !okUser {
		return false
	}
	if _, hasVerified := claims["verified"]; hasVerified && !okUser {
		return false
	}
	_ = header // kst is optional metadata only; shape is validated via claims.
	return true
}

func audienceAllowed(claims jwt.MapClaims) bool {
	raw, ok := claims["aud"]
	if !ok {
		return false
	}
	switch v := raw.(type) {
	case string:
		return isAllowedAudience(v)
	case []any:
		if len(v) == 0 {
			return false
		}
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok || !isAllowedAudience(s) {
				return false
			}
		}
		return true
	case []string:
		if len(v) == 0 {
			return false
		}
		for _, s := range v {
			if !isAllowedAudience(s) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func isAllowedAudience(aud string) bool {
	if aud == claimAudConsumer || aud == claimAudPrivate {
		return true
	}
	if strings.HasPrefix(aud, "urn:kustomer") {
		return false
	}
	if strings.Contains(aud, "event-provenance") {
		return false
	}
	if aud == audEventProv {
		return false
	}
	return false
}

func stringClaim(claims jwt.MapClaims, key string) (string, bool) {
	raw, ok := claims[key]
	if !ok {
		return "", false
	}
	s, ok := raw.(string)
	if !ok || s == "" {
		return "", false
	}
	return s, true
}

func headerString(header map[string]any, key string) (string, bool) {
	if header == nil {
		return "", false
	}
	raw, ok := header[key]
	if !ok {
		return "", false
	}
	s, ok := raw.(string)
	if !ok || s == "" {
		return "", false
	}
	return s, true
}