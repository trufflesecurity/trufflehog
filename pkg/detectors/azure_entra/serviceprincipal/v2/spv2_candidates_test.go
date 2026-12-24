package v2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/paritytest"
)

const (
	secretA = "R028Q~ZOKzgCYyhr1ZJNNKhP8gUcD3Dpy2jMqaXf"
	secretB = "aZ78Q~C~--E4dgsHZklBWtAw0mdajUHAaXXG5cq-"
	clientA = "1474bfe8-663c-486e-9daf-f1f580302218"
	clientB = "8595f61a-109a-497d-8c8f-566b733e95fe"
)

func rawV2(secret, client, tenant string) string {
	return fmt.Sprintf(`{"clientSecret":"%s","clientId":"%s","tenantId":"%s"}`, secret, client, tenant)
}

// Every secret is paired with every client and tenant, and each result names its own pair.
func TestDetect_CrossProduct(t *testing.T) {
	const (
		tenantA = "608e4ac4-2ca8-40dd-a046-4064540a1cde"
		tenantB = "7a1c2b3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	)
	data := "tenant_id: " + tenantA + "\nclient_id: " + clientA + "\nclient_secret: " + secretA + "\n" +
		"tenant_id: " + tenantB + "\nclient_id: " + clientB + "\nclient_secret: " + secretB + "\n"

	results, err := paritytest.DetectThenVerify(context.Background(), Scanner{}, false, []byte(data))
	require.NoError(t, err)

	got := make([]string, 0, len(results))
	for _, r := range results {
		assert.False(t, r.Verified)
		assert.Equal(t, string(r.Raw), r.SecretParts["key"])
		assert.Equal(t, rawV2(r.SecretParts["key"], r.SecretParts["client_id"], r.SecretParts["tenant_id"]), string(r.RawV2))
		got = append(got, string(r.RawV2))
	}
	var want []string
	for _, secret := range []string{secretA, secretB} {
		for _, client := range []string{clientA, clientB} {
			for _, tenant := range []string{tenantA, tenantB} {
				want = append(want, rawV2(secret, client, tenant))
			}
		}
	}
	assert.ElementsMatch(t, want, got)
}

// A UUID read as both a client and a tenant is never paired with itself.
func TestDetect_ClientIsNeverTheTenant(t *testing.T) {
	const tenant = "608e4ac4-2ca8-40dd-a046-4064540a1cde"
	clientIds := map[string]struct{}{tenant: {}, clientA: {}}
	tenantIds := map[string]struct{}{tenant: {}}

	candidates := DetectCandidates(map[string]struct{}{secretA: {}}, clientIds, tenantIds)

	require.Len(t, candidates, 1)
	_, gotRawV2 := Scanner{}.Raw(candidates[0].SecretParts)
	assert.Equal(t, rawV2(secretA, clientA, tenant), string(gotRawV2))
	assert.Equal(t, map[string]string{"key": secretA, "client_id": clientA, "tenant_id": tenant}, candidates[0].SecretParts)
}

// A secret with no client and tenant pair is reported alone, and verifying it makes no request.
func TestDetect_SecretWithoutPair(t *testing.T) {
	tests := map[string]struct {
		clientIds, tenantIds map[string]struct{}
	}{
		"no tenant":           {clientIds: map[string]struct{}{clientA: {}}},
		"no client":           {tenantIds: map[string]struct{}{clientB: {}}},
		"only self-pairings":  {clientIds: map[string]struct{}{clientA: {}}, tenantIds: map[string]struct{}{clientA: {}}},
		"no client or tenant": {},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			candidates := DetectCandidates(map[string]struct{}{secretA: {}}, tc.clientIds, tc.tenantIds)
			require.Len(t, candidates, 1)
			c := candidates[0]
			raw, rawV2 := Scanner{}.Raw(c.SecretParts)
			assert.Equal(t, secretA, string(raw))
			assert.Nil(t, rawV2)

			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unexpected request")
				return nil, nil
			})}
			result, err := VerifyCandidate(context.Background(), client, c)
			require.NoError(t, err)
			assert.False(t, result.Verified)
		})
	}
}

// roundTripFunc lets a test script the HTTP responses directly.
func jsonResponse(status int, body map[string]string) *http.Response {
	rec := httptest.NewRecorder()
	rec.WriteHeader(status)
	_ = json.NewEncoder(rec).Encode(body)
	return rec.Result()
}

func tokenError(status int, description string) *http.Response {
	return jsonResponse(status, map[string]string{"error": "invalid_client", "error_description": description})
}

// newAzureClient answers the tenant lookup with 200 and the token request with |token|.
func newAzureClient(token func(r *http.Request) *http.Response) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			return jsonResponse(http.StatusOK, nil), nil
		}
		return token(r), nil
	})}
}

func TestVerifyCandidate_Outcomes(t *testing.T) {
	tests := []struct {
		name         string
		client       *http.Client
		wantVerified bool
		wantErr      bool
	}{
		{
			name: "verified",
			client: newAzureClient(func(*http.Request) *http.Response {
				return jsonResponse(http.StatusOK, map[string]string{"access_token": "eyJhbGciOiJub25lIn0.e30."})
			}),
			wantVerified: true,
		},
		{
			name: "invalid secret",
			client: newAzureClient(func(*http.Request) *http.Response {
				return tokenError(http.StatusUnauthorized, "AADSTS7000215: Invalid client secret provided.")
			}),
		},
		{
			name: "expired secret",
			client: newAzureClient(func(*http.Request) *http.Response {
				return tokenError(http.StatusUnauthorized, "AADSTS7000222: The provided client secret keys for app are expired.")
			}),
		},
		{
			name: "client not found in tenant",
			client: newAzureClient(func(*http.Request) *http.Response {
				return tokenError(http.StatusBadRequest, "AADSTS700016: Application not found.")
			}),
		},
		{
			name: "tenant not found by token endpoint",
			client: newAzureClient(func(*http.Request) *http.Response {
				return tokenError(http.StatusBadRequest, "AADSTS90002: Tenant not found.")
			}),
		},
		{
			name: "conditional access policy",
			client: newAzureClient(func(*http.Request) *http.Response {
				return tokenError(http.StatusBadRequest, "AADSTS53003: Access blocked by Conditional Access policies.")
			}),
			wantErr: true,
		},
		{
			name: "unexpected status",
			client: newAzureClient(func(*http.Request) *http.Response {
				return tokenError(http.StatusInternalServerError, "")
			}),
			wantErr: true,
		},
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
			tenant := fmt.Sprintf("a1b2c3d4-0000-4000-8000-%012d", i)
			candidate := createCandidate(tenant, clientA, secretA)

			result, err := VerifyCandidate(context.Background(), tc.client, candidate)

			assert.Equal(t, tc.wantVerified, result.Verified)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			if tc.wantVerified {
				assert.Equal(t, tenant, result.ExtraData["tenant"])
				assert.Equal(t, clientA, result.ExtraData["client"])
			}
		})
	}
}

// Each candidate is checked with its own pair only, so the verified result is the one whose RawV2 names the pair that
// worked, and the other pairs stay unverified.
func TestVerify_OnlyOwnPair(t *testing.T) {
	const (
		tenantA = "e7f8a9b0-2c3d-4e5f-9a1b-6c7d8e9f0a1b"
		tenantB = "d1e2f3a4-5b6c-4d7e-8f90-a1b2c3d4e5f6"
	)
	data := "tenant_id: " + tenantA + "\ntenant_id: " + tenantB + "\nclient_id: " + clientA + "\nclient_id: " + clientB +
		"\nclient_secret: " + secretA + "\n"

	var (
		mu       sync.Mutex
		attempts []string
	)
	client := newAzureClient(func(r *http.Request) *http.Response {
		_ = r.ParseForm()
		tenant := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")[0]
		mu.Lock()
		attempts = append(attempts, r.PostForm.Get("client_id")+"@"+tenant)
		mu.Unlock()
		if r.PostForm.Get("client_id") == clientB && tenant == tenantB {
			return jsonResponse(http.StatusOK, map[string]string{"access_token": "x"})
		}
		return tokenError(http.StatusBadRequest, "AADSTS700016: Application not found.")
	})

	results, err := paritytest.DetectThenVerify(context.Background(), Scanner{client: client}, true, []byte(data))
	require.NoError(t, err)
	require.Len(t, results, 4)

	for _, r := range results {
		require.NoError(t, r.VerificationError())
		if string(r.RawV2) == rawV2(secretA, clientB, tenantB) {
			assert.True(t, r.Verified)
			assert.Equal(t, tenantB, r.ExtraData["tenant"])
			assert.Equal(t, clientB, r.ExtraData["client"])
		} else {
			assert.False(t, r.Verified, string(r.RawV2))
		}
	}
	assert.ElementsMatch(t, []string{
		clientA + "@" + tenantA, clientA + "@" + tenantB, clientB + "@" + tenantA, clientB + "@" + tenantB,
	}, attempts)
}
