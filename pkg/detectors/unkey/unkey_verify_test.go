package unkey

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
)

// The valid, key-not-found, insufficient-permissions, expired, and
// key-disabled bodies were captured 2026-12-05 from the Unkey API at commit
// 0005ec750, with request IDs and flag data trimmed. The workspace bodies use
// the same shape with types from Unkey's error codes. The rest are synthetic.
const (
	bodyValid               = `{"data":{"app_v2":{"enabled":true}},"meta":{"requestId":"req_x"}}`
	bodyKeyNotFound         = `{"error":{"detail":"The provided root key is invalid.","status":401,"title":"Unauthorized","type":"https://unkey.com/docs/errors/unkey/authentication/key_not_found"},"meta":{"requestId":"req_x"}}`
	bodyInsufficientPerms   = `{"error":{"detail":"Missing permission: 'unkey:v1:{ws}:flags#read'.","status":403,"title":"Insufficient Permissions","type":"https://unkey.com/docs/errors/unkey/authorization/insufficient_permissions"},"meta":{"requestId":"req_x"}}`
	bodyExpired             = `{"error":{"detail":"The provided root key is invalid.","status":403,"title":"Forbidden","type":"https://unkey.com/docs/errors/unkey/authorization/forbidden"},"meta":{"requestId":"req_x"}}`
	bodyKeyDisabled         = `{"error":{"detail":"The provided root key is invalid. The key is disabled.","status":403,"title":"Key is disabled","type":"https://unkey.com/docs/errors/unkey/authorization/key_disabled"},"meta":{"requestId":"req_x"}}`
	bodyWorkspaceNotFound   = `{"error":{"detail":"The requested workspace does not exist.","status":404,"title":"Not Found","type":"https://unkey.com/docs/errors/unkey/data/workspace_not_found"},"meta":{"requestId":"req_x"}}`
	bodyRouteNotFound       = `{"error":{"status":404,"title":"Not Found","type":"https://unkey.com/docs/errors/unkey/application/route_not_found"}}`
	bodyWorkspaceDisabled   = `{"error":{"detail":"The workspace is disabled.","status":403,"title":"Forbidden","type":"https://unkey.com/docs/errors/unkey/authorization/workspace_disabled"},"meta":{"requestId":"req_x"}}`
	bodyUnknownForbidden    = `{"error":{"status":403,"type":"https://unkey.com/docs/errors/unkey/something/new"}}`
	bodyRateLimited         = `{"error":{"status":429,"title":"Too Many Requests"}}`
	bodyCloudflareChallenge = `<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>`
)

func TestUnkey_Verify(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantVerified bool
		wantErr      bool
	}{
		{name: "live key with permission", status: http.StatusOK, body: bodyValid, wantVerified: true},
		{name: "live key without permission", status: http.StatusForbidden, body: bodyInsufficientPerms, wantVerified: true},
		{name: "missing or revoked key", status: http.StatusUnauthorized, body: bodyKeyNotFound},
		{name: "expired key", status: http.StatusForbidden, body: bodyExpired},
		{name: "disabled key", status: http.StatusForbidden, body: bodyKeyDisabled},
		{name: "disabled workspace", status: http.StatusForbidden, body: bodyWorkspaceDisabled},
		{name: "deleted workspace", status: http.StatusNotFound, body: bodyWorkspaceNotFound},
		{name: "unknown 404 type", status: http.StatusNotFound, body: bodyRouteNotFound, wantErr: true},
		{name: "unknown 403 type", status: http.StatusForbidden, body: bodyUnknownForbidden, wantErr: true},
		{name: "unparseable 403", status: http.StatusForbidden, body: bodyCloudflareChallenge, wantErr: true},
		{name: "rate limited", status: http.StatusTooManyRequests, body: bodyRateLimited, wantErr: true},
		{name: "server error", status: http.StatusInternalServerError, body: "", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var gotMethod, gotPath, gotAuth, gotBody string
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.Path
				gotAuth = r.Header.Get("Authorization")
				b, _ := io.ReadAll(r.Body)
				gotBody = string(b)
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			t.Cleanup(ts.Close)

			verified, err := verifyMatch(context.Background(), ts.Client(), ts.URL, fixtureKey)
			if verified != test.wantVerified {
				t.Errorf("verified = %v, want %v", verified, test.wantVerified)
			}
			if (err != nil) != test.wantErr {
				t.Errorf("err = %v, wantErr %v", err, test.wantErr)
			}
			if gotMethod != http.MethodPost || gotPath != "/v2/workspace.getFlags" || gotBody != "{}" {
				t.Errorf("request = %s %s %q, want POST /v2/workspace.getFlags \"{}\"", gotMethod, gotPath, gotBody)
			}
			if gotAuth != "Bearer "+fixtureKey {
				t.Errorf("Authorization = %q", gotAuth)
			}
		})
	}
}

// The engine drops unverified results that its default false-positive check
// flags. Every root key contains "key_", which is on that wordlist.
func TestUnkey_RealKeysAreNotFalsePositives(t *testing.T) {
	d := Scanner{}
	results, err := detectors.DetectAndVerify(context.Background(), d, false, []byte(fixtureKey))
	if err != nil || len(results) != 1 {
		t.Fatalf("FromData = %d results, err %v", len(results), err)
	}

	if isFP, reason := detectors.GetFalsePositiveCheck(d)(results[0]); isFP {
		t.Fatalf("fixture key flagged as false positive: %s", reason)
	}
}
