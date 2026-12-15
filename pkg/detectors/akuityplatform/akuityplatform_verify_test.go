package akuityplatform

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

const testKeyID = "k3x9m2p7q4w8z1ab"

// The invalid-credential and unauthenticated bodies were captured 2026-12-15
// from https://akuity.cloud/api/v1/organizations. The rest are synthetic, in
// the same grpc-gateway shape.
const (
	bodyValid             = `{"organizations":[{"id":"o1a2b3c4d5e6f7g8","name":"example"}]}`
	bodyInvalidCredential = `{"code":16,"message":"invalid credential","details":[]}`
	bodyExpiredCredential = `{"code":16,"message":"expired credential","details":[]}`
	bodyIPNotAllowed      = `{"code":7,"message":"the credential is not permitted for this request","details":[]}`
	bodyOtherForbidden    = `{"code":13,"message":"internal","details":[]}`
	bodyRateLimited       = `{"code":8,"message":"too many requests","details":[]}`
	bodyProxyChallenge    = `<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>`
)

func TestAkuityPlatform_Verify(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantVerified bool
		wantErr      bool
	}{
		{name: "live key", status: http.StatusOK, body: bodyValid, wantVerified: true},
		{name: "200 from a proxy or captive portal", status: http.StatusOK, body: bodyProxyChallenge, wantErr: true},
		{name: "200 JSON without organizations", status: http.StatusOK, body: `{"status":"ok"}`, wantErr: true},
		{name: "live key outside its IP allowlist", status: http.StatusForbidden, body: bodyIPNotAllowed, wantVerified: true},
		{name: "missing, revoked or mistyped key", status: http.StatusUnauthorized, body: bodyInvalidCredential},
		{name: "expired key", status: http.StatusUnauthorized, body: bodyExpiredCredential},
		{name: "unknown 403 code", status: http.StatusForbidden, body: bodyOtherForbidden, wantErr: true},
		{name: "unparseable 403", status: http.StatusForbidden, body: bodyProxyChallenge, wantErr: true},
		{name: "rate limited", status: http.StatusTooManyRequests, body: bodyRateLimited, wantErr: true},
		{name: "server error", status: http.StatusInternalServerError, body: "", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var gotMethod, gotPath, gotID, gotSecret string
			var gotBasic bool
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.Path
				gotID, gotSecret, gotBasic = r.BasicAuth()
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			t.Cleanup(ts.Close)

			verified, err := verifyMatch(context.Background(), ts.Client(), ts.URL, testKeyID, us1Secret)
			if verified != test.wantVerified {
				t.Errorf("verified = %v, want %v", verified, test.wantVerified)
			}
			if (err != nil) != test.wantErr {
				t.Errorf("err = %v, wantErr %v", err, test.wantErr)
			}
			if gotMethod != http.MethodGet || gotPath != "/api/v1/organizations" {
				t.Errorf("request = %s %s, want GET /api/v1/organizations", gotMethod, gotPath)
			}
			if !gotBasic || gotID != testKeyID || gotSecret != us1Secret {
				t.Errorf("basic auth = %v %q:%q, want %q:%q", gotBasic, gotID, gotSecret, testKeyID, us1Secret)
			}
		})
	}
}

// fakeRegion accepts only the given ID and secret, and records the IDs it was
// asked about.
func fakeRegion(t *testing.T, liveID, liveSecret string, status int) (*httptest.Server, *[]string) {
	t.Helper()
	var seen []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, _ := r.BasicAuth()
		seen = append(seen, id)
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		if id == liveID && secret == liveSecret {
			_, _ = w.Write([]byte(bodyValid))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(bodyInvalidCredential))
	}))
	t.Cleanup(ts.Close)
	return ts, &seen
}

func TestAkuityPlatform_FromDataVerifies(t *testing.T) {
	const otherID = "zz00yy11xx22ww33"

	t.Run("pairs the secret with the key ID that verifies", func(t *testing.T) {
		us, _ := fakeRegion(t, testKeyID, us1Secret, 0)
		d := Scanner{client: us.Client(), baseURLs: map[string]string{"us1": us.URL}}
		input := "akuity_api_key_id: " + otherID + "\nAKUITY_API_KEY_ID=" + testKeyID + "\nAKUITY_API_KEY_SECRET=" + us1Secret

		results, err := d.FromData(context.Background(), true, []byte(input))
		if err != nil || len(results) != 1 {
			t.Fatalf("FromData = %d results, err %v", len(results), err)
		}
		r := results[0]
		if !r.Verified || r.VerificationError() != nil {
			t.Fatalf("verified = %v, err = %v, want verified", r.Verified, r.VerificationError())
		}
		if r.SecretParts["key_id"] != testKeyID || string(r.RawV2) != testKeyID+us1Secret {
			t.Errorf("key_id = %q, RawV2 = %q", r.SecretParts["key_id"], r.RawV2)
		}
	})

	t.Run("routes each secret to the region in its tag", func(t *testing.T) {
		us, usSeen := fakeRegion(t, testKeyID, us1Secret, 0)
		eu, euSeen := fakeRegion(t, testKeyID, eu1Secret, 0)
		d := Scanner{client: us.Client(), baseURLs: map[string]string{"us1": us.URL, "eu1": eu.URL}}
		input := "AKUITY_API_KEY_ID=" + testKeyID + "\nAKUITY_API_KEY_SECRET=" + eu1Secret

		results, err := d.FromData(context.Background(), true, []byte(input))
		if err != nil || len(results) != 1 || !results[0].Verified {
			t.Fatalf("FromData = %+v, err %v, want one verified result", results, err)
		}
		if len(*usSeen) != 0 || len(*euSeen) != 1 {
			t.Errorf("requests: us1 %d, eu1 %d, want 0 and 1", len(*usSeen), len(*euSeen))
		}
	})

	t.Run("a revoked key is unverified without an error", func(t *testing.T) {
		us, _ := fakeRegion(t, "nothingmatches00", us1Secret, 0)
		d := Scanner{client: us.Client(), baseURLs: map[string]string{"us1": us.URL}}
		input := "AKUITY_API_KEY_ID=" + testKeyID + "\nAKUITY_API_KEY_SECRET=" + us1Secret

		results, err := d.FromData(context.Background(), true, []byte(input))
		if err != nil || len(results) != 1 {
			t.Fatalf("FromData = %d results, err %v", len(results), err)
		}
		if results[0].Verified || results[0].VerificationError() != nil {
			t.Errorf("verified = %v, err = %v, want unverified without error", results[0].Verified, results[0].VerificationError())
		}
	})

	t.Run("an unexpected response is an indeterminate error", func(t *testing.T) {
		us, _ := fakeRegion(t, testKeyID, us1Secret, http.StatusBadGateway)
		d := Scanner{client: us.Client(), baseURLs: map[string]string{"us1": us.URL}}
		input := "AKUITY_API_KEY_ID=" + testKeyID + "\nAKUITY_API_KEY_SECRET=" + us1Secret

		results, err := d.FromData(context.Background(), true, []byte(input))
		if err != nil || len(results) != 1 {
			t.Fatalf("FromData = %d results, err %v", len(results), err)
		}
		if results[0].Verified || results[0].VerificationError() == nil {
			t.Errorf("verified = %v, err = %v, want an indeterminate error", results[0].Verified, results[0].VerificationError())
		}
	})

	t.Run("no request without a key ID", func(t *testing.T) {
		us, seen := fakeRegion(t, testKeyID, us1Secret, 0)
		d := Scanner{client: us.Client(), baseURLs: map[string]string{"us1": us.URL}}

		results, err := d.FromData(context.Background(), true, []byte("AKUITY_API_KEY_SECRET="+us1Secret))
		if err != nil || len(results) != 1 || results[0].Verified || results[0].VerificationError() != nil {
			t.Fatalf("FromData = %+v, err %v, want one unverified result", results, err)
		}
		if len(*seen) != 0 {
			t.Errorf("sent %d requests, want 0", len(*seen))
		}
	})

	t.Run("self-hosted and unknown tags are never sent anywhere", func(t *testing.T) {
		us, seen := fakeRegion(t, testKeyID, us1Secret, 0)
		d := Scanner{client: us.Client(), baseURLs: map[string]string{"us1": us.URL}}
		input := "AKUITY_API_KEY_ID=" + testKeyID + "\n" + sh0Secret + "\n" + eu1Secret

		results, err := d.FromData(context.Background(), true, []byte(input))
		if err != nil || len(results) != 2 {
			t.Fatalf("FromData = %d results, err %v", len(results), err)
		}
		for _, r := range results {
			if r.Verified || r.VerificationError() != nil {
				t.Errorf("%s verified = %v, err = %v, want unverified without error", r.Raw, r.Verified, r.VerificationError())
			}
		}
		if len(*seen) != 0 {
			t.Errorf("sent %d requests, want 0", len(*seen))
		}
	})

	t.Run("tries IDs named as key IDs first and caps the requests", func(t *testing.T) {
		us, seen := fakeRegion(t, testKeyID, us1Secret, 0)
		d := Scanner{client: us.Client(), baseURLs: map[string]string{"us1": us.URL}}
		input := ""
		for i := range maxIDsPerSecret + 5 {
			input += fmt.Sprintf("https://akuity.cloud/orgs/%016d\n", i)
		}
		input += "AKUITY_API_KEY_ID=" + testKeyID + "\nAKUITY_API_KEY_SECRET=" + us1Secret

		results, err := d.FromData(context.Background(), true, []byte(input))
		if err != nil || len(results) != 1 || !results[0].Verified {
			t.Fatalf("FromData = %+v, err %v, want one verified result", results, err)
		}
		if len(*seen) != 1 || (*seen)[0] != testKeyID {
			t.Errorf("asked about %v, want only %s", *seen, testKeyID)
		}
	})

	t.Run("caps the requests when no key ID verifies", func(t *testing.T) {
		us, seen := fakeRegion(t, "nothingmatches00", us1Secret, 0)
		d := Scanner{client: us.Client(), baseURLs: map[string]string{"us1": us.URL}}
		input := ""
		for i := range maxIDsPerSecret + 5 {
			input += fmt.Sprintf("https://akuity.cloud/orgs/%016d\n", i)
		}
		input += us1Secret

		if _, err := d.FromData(context.Background(), true, []byte(input)); err != nil {
			t.Fatal(err)
		}
		if len(*seen) != maxIDsPerSecret {
			t.Errorf("sent %d requests, want %d", len(*seen), maxIDsPerSecret)
		}
	})
}
