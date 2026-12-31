package kustomerauthtoken

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testID   = "507f1f77bcf86cd799439011"
	testUser = "507f191e810c19729de860ea"
	testOrg  = "507f191e810c19729de860eb"
)

func validAuthTokenClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss": "urn:api",
		"aud": "urn:consumer",
		"id":  testID,
		"user": testUser,
		"org":  testOrg,
	}
}

func signTestToken(t *testing.T, claims jwt.MapClaims, header map[string]any) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	for k, v := range header {
		token.Header[k] = v
	}
	out, err := token.SignedString([]byte("unit-test-secret"))
	require.NoError(t, err)
	return out
}

func TestIsAuthTokenJWT(t *testing.T) {
	tests := []struct {
		name    string
		claims  jwt.MapClaims
		header  map[string]any
		want    bool
	}{
		{
			name:   "valid consumer aud",
			claims: validAuthTokenClaims(),
			want:   true,
		},
		{
			name: "valid private aud",
			claims: func() jwt.MapClaims {
				c := validAuthTokenClaims()
				c["aud"] = "urn:private"
				return c
			}(),
			want: true,
		},
		{
			name: "valid aud array",
			claims: func() jwt.MapClaims {
				c := validAuthTokenClaims()
				c["aud"] = []string{"urn:consumer"}
				return c
			}(),
			want: true,
		},
		{
			name: "wrong iss",
			claims: func() jwt.MapClaims {
				c := validAuthTokenClaims()
				c["iss"] = "urn:kustomer"
				return c
			}(),
			want: false,
		},
		{
			name: "edge-session typ",
			claims: func() jwt.MapClaims {
				c := validAuthTokenClaims()
				c["typ"] = "edge-session"
				return c
			}(),
			want: false,
		},
		{
			name: "mfa typ",
			claims: func() jwt.MapClaims {
				c := validAuthTokenClaims()
				c["typ"] = "mfa"
				return c
			}(),
			want: false,
		},
		{
			name: "internal id",
			claims: func() jwt.MapClaims {
				c := validAuthTokenClaims()
				c["id"] = "internal"
				return c
			}(),
			want: false,
		},
		{
			name: "event-provenance aud",
			claims: func() jwt.MapClaims {
				c := validAuthTokenClaims()
				c["aud"] = "urn:kustomer:event-provenance"
				return c
			}(),
			want: false,
		},
		{
			name: "customer without user",
			claims: jwt.MapClaims{
				"iss":      "urn:api",
				"aud":      "urn:consumer",
				"id":       testID,
				"org":      testOrg,
				"customer": "507f191e810c19729de860ec",
			},
			want: false,
		},
		{
			name: "verified without user",
			claims: jwt.MapClaims{
				"iss":      "urn:api",
				"aud":      "urn:consumer",
				"id":       testID,
				"org":      testOrg,
				"verified": true,
			},
			want: false,
		},
		{
			name: "missing org",
			claims: jwt.MapClaims{
				"iss":  "urn:api",
				"aud":  "urn:consumer",
				"id":   testID,
				"user": testUser,
			},
			want: false,
		},
		{
			name:   "optional kst header",
			claims: validAuthTokenClaims(),
			header: map[string]any{"kst": "kapi_us1"},
			want:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isAuthTokenJWT(tt.header, tt.claims)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestFromData_DecodeTier(t *testing.T) {
	token := signTestToken(t, validAuthTokenClaims(), nil)
	data := []byte("kustomer api key = " + token)

	results, err := Scanner{}.FromData(t.Context(), false, data)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, token, string(results[0].Raw))
	assert.Equal(t, testID, results[0].SecretParts["auth_token_id"])
	assert.False(t, results[0].Verified)
}

func TestFromData_RejectsGenericJWT(t *testing.T) {
	token := signTestToken(t, jwt.MapClaims{
		"iss": "https://example.com",
		"sub": "user",
	}, nil)
	data := []byte("kustomer " + token)

	results, err := Scanner{}.FromData(t.Context(), false, data)
	require.NoError(t, err)
	assert.Empty(t, results)
}