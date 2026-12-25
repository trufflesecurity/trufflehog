package verifierauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/custom_detectorspb"
)

// defaultTokenLifetime is applied when the identity provider omits
// expires_in from its token response. RFC 6749 makes expires_in optional,
// and oauth2 leaves Expiry zero in that case, which ReuseTokenSource treats
// as "never expires". Without a default, one token would be reused for the
// life of the process and every verification would fail once the IdP
// expired it.
const defaultTokenLifetime = 5 * time.Minute

// ropcTokenSource performs the OAuth2 Resource Owner Password Credentials
// exchange (RFC 6749 section 4.3). It only fetches; caching and refresh are
// layered on top by ReuseTokenSource, and failure backoff by
// tokenErrorCache.
type ropcTokenSource struct {
	conf     *oauth2.Config
	username string
	password string
	// client performs the token request. It is deliberately separate from
	// the detector's client: the token endpoint is the identity provider
	// that issues tokens for the auth proxy, not a verification endpoint, so
	// detector-specific transport rules (such as blocking private IPs) do
	// not apply to it.
	client *http.Client
	now    func() time.Time
	logger func() logr.Logger
}

// newROPCTokenSource builds an unwrapped ROPC token source. Client
// credentials are sent in the request body (AuthStyleInParams) rather than
// as HTTP basic auth, which is what password-grant deployments of the
// identity providers we target expect.
func newROPCTokenSource(
	tokenEndpoint string,
	ropc *custom_detectorspb.ROPCConfig,
	client *http.Client,
	now func() time.Time,
	logger func() logr.Logger,
) *ropcTokenSource {
	return &ropcTokenSource{
		conf: &oauth2.Config{
			ClientID:     ropc.GetClientId(),
			ClientSecret: ropc.GetClientSecret(),
			Endpoint: oauth2.Endpoint{
				TokenURL:  tokenEndpoint,
				AuthStyle: oauth2.AuthStyleInParams,
			},
			Scopes: strings.Fields(ropc.GetScope()),
		},
		username: ropc.GetUsername(),
		password: ropc.GetPassword(),
		client:   client,
		now:      now,
		logger:   logger,
	}
}

// Token fetches a new access token.
//
// oauth2.TokenSource.Token takes no context, so the request context is
// rooted in Background and the HTTP client travels on it under the
// oauth2.HTTPClient key, which is how the oauth2 package selects a client.
// The client's timeout is what bounds a hung identity provider.
func (s *ropcTokenSource) Token() (*oauth2.Token, error) {
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, s.client)

	s.logger().V(2).Info("requesting verifier access token")
	tok, err := s.conf.PasswordCredentialsToken(ctx, s.username, s.password)
	if err != nil {
		return nil, fmt.Errorf("ropc token request failed: %w", err)
	}

	applyDefaultLifetime(tok, s.now, s.logger())
	return tok, nil
}

// applyDefaultLifetime gives tok an expiry when the identity provider sent
// none. See defaultTokenLifetime.
func applyDefaultLifetime(tok *oauth2.Token, now func() time.Time, logger logr.Logger) {
	if tok.Expiry.IsZero() {
		tok.Expiry = now().Add(defaultTokenLifetime)
		logger.V(1).Info("identity provider did not return expires_in; using default token lifetime",
			"default_lifetime", defaultTokenLifetime,
		)
	}
	logger.V(1).Info("obtained verifier access token", "expires_at", tok.Expiry)
}

const (
	// clientAssertionType identifies a JWT client assertion (RFC 7523
	// section 2.2).
	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// clientAssertionLifetime only has to cover one token request, plus some
	// clock difference between the scanner and the identity provider.
	clientAssertionLifetime = time.Minute
	// minRSAKeyBits is the smallest RSA key RFC 7518 section 3.3 allows for
	// RS256.
	minRSAKeyBits = 2048
)

// parseSigningKey reads a PEM private key and picks the signing method that
// goes with it. Errors never include any of the input.
func parseSigningKey(pemKey string) (crypto.Signer, jwt.SigningMethod, error) {
	block, _ := pem.Decode([]byte(pemKey))
	if block == nil {
		return nil, nil, errors.New("not a PEM-encoded private key")
	}

	var parsed any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, nil, errors.New("unsupported PEM block; expected an unencrypted private key")
	}
	if err != nil {
		return nil, nil, errors.New("could not parse private key; it may be damaged or encrypted")
	}

	switch key := parsed.(type) {
	case *rsa.PrivateKey:
		if bits := key.N.BitLen(); bits < minRSAKeyBits {
			return nil, nil, fmt.Errorf("RSA key is %d bits; at least %d are required", bits, minRSAKeyBits)
		}
		return key, jwt.SigningMethodRS256, nil
	case *ecdsa.PrivateKey:
		if key.Curve != elliptic.P256() {
			return nil, nil, errors.New("EC key must use the P-256 curve")
		}
		return key, jwt.SigningMethodES256, nil
	default:
		return nil, nil, errors.New("unsupported key type; expected RSA or EC P-256")
	}
}

// clientCredentialsTokenSource performs the OAuth2 client credentials grant
// (RFC 6749 section 4.4), authenticating with private_key_jwt (RFC 7523).
// Like ropcTokenSource, it only fetches.
type clientCredentialsTokenSource struct {
	tokenEndpoint string
	clientID      string
	audience      string
	keyID         string
	scopes        []string
	key           crypto.Signer
	method        jwt.SigningMethod
	client        *http.Client
	now           func() time.Time
	logger        func() logr.Logger
}

func newClientCredentialsTokenSource(
	tokenEndpoint string,
	cc *custom_detectorspb.ClientCredentialsConfig,
	key crypto.Signer,
	method jwt.SigningMethod,
	client *http.Client,
	now func() time.Time,
	logger func() logr.Logger,
) *clientCredentialsTokenSource {
	audience := cc.GetAudience()
	if audience == "" {
		audience = tokenEndpoint
	}
	return &clientCredentialsTokenSource{
		tokenEndpoint: tokenEndpoint,
		clientID:      cc.GetClientId(),
		audience:      audience,
		keyID:         cc.GetKeyId(),
		scopes:        strings.Fields(cc.GetScope()),
		key:           key,
		method:        method,
		client:        client,
		now:           now,
		logger:        logger,
	}
}

// Token signs a new client assertion and exchanges it for an access token.
// The clientcredentials config is built per call because its EndpointParams
// are fixed, and an identity provider may refuse an assertion it has already
// seen.
func (s *clientCredentialsTokenSource) Token() (*oauth2.Token, error) {
	assertion, err := s.signAssertion()
	if err != nil {
		return nil, fmt.Errorf("could not sign client assertion: %w", err)
	}

	conf := &clientcredentials.Config{
		ClientID: s.clientID,
		TokenURL: s.tokenEndpoint,
		Scopes:   s.scopes,
		EndpointParams: url.Values{
			"client_assertion_type": {clientAssertionType},
			"client_assertion":      {assertion},
		},
		// Never auto-detect: that tries basic auth first, then repeats the
		// request with the same assertion.
		AuthStyle: oauth2.AuthStyleInParams,
	}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, s.client)

	s.logger().V(2).Info("requesting verifier access token")
	tok, err := conf.Token(ctx)
	if err != nil {
		// oauth2 puts the response body in its error, and this error is
		// logged, so drop it if the server echoed the assertion back.
		if strings.Contains(err.Error(), assertion) {
			err = errors.New("identity provider rejected the request (response omitted: it contains the client assertion)")
		}
		return nil, fmt.Errorf("client credentials token request failed: %w", err)
	}
	applyDefaultLifetime(tok, s.now, s.logger())
	return tok, nil
}

// signAssertion builds the JWT described in RFC 7523 section 3.
func (s *clientCredentialsTokenSource) signAssertion() (string, error) {
	now := s.now()
	// MapClaims rather than RegisteredClaims, which encodes aud as an array.
	// Identity providers that follow the RFC 7523 update need a plain string.
	token := jwt.NewWithClaims(s.method, jwt.MapClaims{
		"iss": s.clientID,
		"sub": s.clientID,
		"aud": s.audience,
		"iat": now.Unix(),
		"exp": now.Add(clientAssertionLifetime).Unix(),
		"jti": uuid.NewString(),
	})
	if s.keyID != "" {
		token.Header["kid"] = s.keyID
	}
	return token.SignedString(s.key)
}

// Backoff bounds for tokenErrorCache. The window starts small so a brief
// IdP blip clears quickly, and is capped so that wrong credentials cost at
// most one failed login per maxTokenErrorBackoff, which keeps the scanner
// from tripping the identity provider's account lockout policy.
const (
	minTokenErrorBackoff = 5 * time.Second
	maxTokenErrorBackoff = 5 * time.Minute
)

// tokenErrorCache remembers the most recent token fetch failure and answers
// with it, without contacting the IdP, until a backoff window passes.
// ReuseTokenSource already caches successful tokens; this is the
// counterpart for failures.
//
// It never sleeps. Callers inside a window get the cached error
// immediately, so a failing or hung IdP turns verification for the affected
// auth config into fast "unable to verify" results instead of tying up the
// shared detector worker pool behind token request timeouts. The window
// doubles on each consecutive failure up to maxTokenErrorBackoff and resets
// on the first success.
type tokenErrorCache struct {
	base      oauth2.TokenSource
	now       func() time.Time
	onFailure func(err error, retryIn time.Duration)

	mu      sync.Mutex
	lastErr error
	retryAt time.Time
	window  time.Duration
}

func newTokenErrorCache(base oauth2.TokenSource, now func() time.Time, onFailure func(error, time.Duration)) *tokenErrorCache {
	return &tokenErrorCache{base: base, now: now, onFailure: onFailure}
}

// Token returns a fresh token from the base source, or the cached failure
// while a backoff window is open.
//
// The mutex is held across the base fetch so that, when a window expires,
// exactly one caller makes the next attempt and the rest observe its
// outcome. ReuseTokenSource provides the same serialization in production;
// holding the lock here keeps this type correct on its own.
func (c *tokenErrorCache) Token() (*oauth2.Token, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.lastErr != nil && c.now().Before(c.retryAt) {
		return nil, fmt.Errorf("token fetch failed recently; next attempt after %s: %w",
			c.retryAt.Format(time.RFC3339), c.lastErr)
	}

	tok, err := c.base.Token()
	if err != nil {
		if c.window == 0 {
			c.window = minTokenErrorBackoff
		} else {
			c.window = min(2*c.window, maxTokenErrorBackoff)
		}
		c.lastErr = err
		c.retryAt = c.now().Add(c.window)
		if c.onFailure != nil {
			c.onFailure(err, c.window)
		}
		return nil, err
	}

	c.lastErr = nil
	c.window = 0
	return tok, nil
}
