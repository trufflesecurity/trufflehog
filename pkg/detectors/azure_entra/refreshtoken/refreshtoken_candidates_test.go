package refreshtoken

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/paritytest"
)

const (
	testClientA = "16ed71fb-067e-47d9-b4bc-7656b14f1c5e"
	testClientB = "1b730954-1685-4b74-9bfd-dac224a7b894"
	testTenantA = "31d1b7f4-4c4c-44cf-8d4e-b63e8512543e"
	testTenantB = "16515984-9303-47f6-a59f-917611c8cb2b"
)

// testToken returns a refresh token that matches the pattern, made distinct by |seed|.
func testToken(seed string) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	return "0.A" + seed + alphabet[:55] + ".Ag" + strings.Repeat(alphabet, 5)
}

func rawV2(token, client, tenant string) string {
	return fmt.Sprintf(`{"refreshToken":"%s","clientId":"%s","tenantId":"%s"}`, token, client, tenant)
}

func TestDetect_Candidates(t *testing.T) {
	tokenA, tokenB := testToken("a"), testToken("b")

	tests := map[string]struct {
		input string
		// RawV2 of each candidate, or "" for none, and the client and tenant it verifies with.
		want [][3]string
	}{
		"every token, client and tenant": {
			input: "client_id=" + testClientA + "\nclient_id=" + testClientB + "\ntenant_id=" + testTenantA +
				"\ntenant_id=" + testTenantB + "\nrefresh_token=" + tokenA + "\nrefresh_token=" + tokenB + "\n",
			want: func() [][3]string {
				var want [][3]string
				for _, token := range []string{tokenA, tokenB} {
					for _, client := range []string{testClientA, testClientB} {
						for _, tenant := range []string{testTenantA, testTenantB} {
							want = append(want, [3]string{rawV2(token, client, tenant), client, tenant})
						}
					}
				}
				return want
			}(),
		},
		"defaults when no client or tenant is found": {
			input: "refresh_token=" + tokenA + "\n",
			want:  [][3]string{{"", defaultClientId, defaultTenantId}},
		},
		"default tenant": {
			input: "client_id=" + testClientA + "\nclient_id=" + testClientB + "\nrefresh_token=" + tokenA + "\n",
			want: [][3]string{
				{"", testClientA, defaultTenantId},
				{"", testClientB, defaultTenantId},
			},
		},
		"default client": {
			input: "tenant_id=" + testTenantA + "\nrefresh_token=" + tokenA + "\n",
			want:  [][3]string{{"", defaultClientId, testTenantA}},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			candidates, err := Scanner{}.Detect(context.Background(), detectors.DetectInputFromBytes([]byte(tc.input)))
			require.NoError(t, err)

			got := make([][3]string, 0, len(candidates))
			for _, c := range candidates {
				raw, rawV2 := Scanner{}.Raw(c.SecretParts)
				assert.Equal(t, c.SecretParts["key"], string(raw))
				// A default client or tenant is left out of the parts, and Verify falls back to it.
				clientId := cmp.Or(c.SecretParts["client_id"], defaultClientId)
				tenantId := cmp.Or(c.SecretParts["tenant_id"], defaultTenantId)
				got = append(got, [3]string{string(rawV2), clientId, tenantId})
			}
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(status int, body map[string]string) *http.Response {
	rec := httptest.NewRecorder()
	rec.WriteHeader(status)
	_ = json.NewEncoder(rec).Encode(body)
	return rec.Result()
}

// newAzureClient answers the tenant lookup with 200 and the token request with the status and body from |token|.
func newAzureClient(token func(r *http.Request) (int, map[string]string)) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			return jsonResponse(http.StatusOK, nil), nil
		}
		return jsonResponse(token(r)), nil
	})}
}

func tokenError(description string) func(*http.Request) (int, map[string]string) {
	return func(*http.Request) (int, map[string]string) {
		return http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": description}
	}
}

func TestVerify_Outcomes(t *testing.T) {
	tests := []struct {
		name         string
		client       *http.Client
		wantVerified bool
		wantErr      bool
	}{
		{
			name: "verified",
			client: newAzureClient(func(*http.Request) (int, map[string]string) {
				return http.StatusOK, map[string]string{"scope": "openid", "access_token": "x"}
			}),
			wantVerified: true,
		},
		{name: "expired", client: newAzureClient(tokenError("AADSTS70008: The refresh token has expired."))},
		{name: "revoked", client: newAzureClient(tokenError("AADSTS50173: The provided grant has expired."))},
		{name: "client not found in tenant", client: newAzureClient(tokenError("AADSTS700016: Application not found."))},
		{name: "tenant not found by token endpoint", client: newAzureClient(tokenError("AADSTS90002: Tenant not found."))},
		{name: "invalid token", client: newAzureClient(tokenError("AADSTS9002313: Invalid request."))},
		{name: "unexpected error", client: newAzureClient(tokenError("AADSTS12345: Something else.")), wantErr: true},
		{
			name: "tenant does not exist",
			client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet {
					t.Fatal("unexpected token request for a missing tenant")
				}
				return jsonResponse(http.StatusBadRequest, nil), nil
			})},
		},
		{
			name: "tenant lookup fails",
			client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("network down")
			})},
			wantErr: true,
		},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// A tenant per case, so the shared tenant cache doesn't carry answers between cases.
			tenant := fmt.Sprintf("b1b2c3d4-0000-4000-8000-%012d", i)
			candidate := createCandidate(testToken("a"), testClientA, tenant)

			result, err := Scanner{client: tc.client}.Verify(context.Background(), candidate)

			assert.Equal(t, tc.wantVerified, result.Verified)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			if tc.wantVerified {
				assert.Equal(t, tenant, result.ExtraData["Tenant"])
				assert.Equal(t, testClientA, result.ExtraData["Client"])
			}
		})
	}
}

// Each candidate is checked with its own pair only, so only the result naming the pair that worked is verified.
func TestVerify_OnlyOwnPair(t *testing.T) {
	const (
		tenantA = "c7f8a9b0-2c3d-4e5f-9a1b-6c7d8e9f0a1b"
		tenantB = "c1e2f3a4-5b6c-4d7e-8f90-a1b2c3d4e5f6"
	)
	token := testToken("a")
	data := "tenant_id=" + tenantA + "\ntenant_id=" + tenantB + "\nclient_id=" + testClientA + "\nclient_id=" + testClientB +
		"\nrefresh_token=" + token + "\n"

	client := newAzureClient(func(r *http.Request) (int, map[string]string) {
		_ = r.ParseForm()
		if r.PostForm.Get("client_id") == testClientB && strings.HasPrefix(r.URL.Path, "/"+tenantB+"/") {
			return http.StatusOK, map[string]string{"access_token": "x"}
		}
		return tokenError("AADSTS700016: Application not found.")(r)
	})

	results, err := paritytest.DetectThenVerify(context.Background(), Scanner{client: client}, true, []byte(data))
	require.NoError(t, err)
	require.Len(t, results, 4)
	for _, r := range results {
		require.NoError(t, r.VerificationError())
		assert.Equal(t, string(r.RawV2) == rawV2(token, testClientB, tenantB), r.Verified, string(r.RawV2))
	}
}
