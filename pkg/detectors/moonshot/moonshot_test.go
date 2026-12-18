package moonshot

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

func TestFromData(t *testing.T) {
	s := Scanner{}
	ctx := context.Background()

	validPrefixed := "sk-ms-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKL"
	validLegacy := "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKL"

	tests := []struct {
		name string
		data string
		want []string
	}{
		{
			name: "prefixed key",
			data: "MOONSHOT_API_KEY=" + validPrefixed,
			want: []string{validPrefixed},
		},
		{
			name: "legacy sk- key",
			data: "kimi_key=" + validLegacy,
			want: []string{validLegacy},
		},
		{
			name: "deduplicates repeated keys",
			data: validPrefixed + " " + validPrefixed,
			want: []string{validPrefixed},
		},
		{
			name: "rejects too short key",
			data: "sk-ms-short123",
			want: nil,
		},
		{
			name: "rejects too long key",
			data: validPrefixed + "X",
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			results, err := s.FromData(ctx, false, []byte(tc.data))
			if err != nil {
				t.Fatalf("FromData() error = %v", err)
			}
			var got []string
			for _, r := range results {
				if r.DetectorType != detector_typepb.DetectorType_Moonshot {
					t.Errorf("DetectorType = %v, want %v", r.DetectorType, detector_typepb.DetectorType_Moonshot)
				}
				if gotKey := r.SecretParts["key"]; gotKey != string(r.Raw) {
					t.Errorf("SecretParts[key] = %q, want %q", gotKey, r.Raw)
				}
				got = append(got, string(r.Raw))
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("matches mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestVerifyKey(t *testing.T) {
	ctx := context.Background()
	key := "sk-ms-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKL"

	type mockResp struct {
		status int
		body   string
	}

	makeServer := func(resp mockResp) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Authorization"); got != "Bearer "+key {
				t.Errorf("Authorization header = %q, want %q", got, "Bearer "+key)
			}
			w.WriteHeader(resp.status)
			if resp.body != "" {
				_, _ = w.Write([]byte(resp.body))
			}
		}))
	}

	permDeniedBody := `{"error":{"message":"IP not in allowlist","type":"permission_denied_error"}}`

	tests := []struct {
		name         string
		resps        []mockResp
		wantVerified bool
		wantErr      bool
	}{
		{
			name:         "200 on first region",
			resps:        []mockResp{{status: http.StatusOK}, {status: http.StatusUnauthorized}},
			wantVerified: true,
			wantErr:      false,
		},
		{
			name:         "401 on first region, 200 on second",
			resps:        []mockResp{{status: http.StatusUnauthorized}, {status: http.StatusOK}},
			wantVerified: true,
			wantErr:      false,
		},
		{
			name:         "403 permission_denied_error (IP-restricted key)",
			resps:        []mockResp{{status: http.StatusForbidden, body: permDeniedBody}, {status: http.StatusUnauthorized}},
			wantVerified: true,
			wantErr:      false,
		},
		{
			name:         "401 on first region, 403 permission_denied_error on second",
			resps:        []mockResp{{status: http.StatusUnauthorized}, {status: http.StatusForbidden, body: permDeniedBody}},
			wantVerified: true,
			wantErr:      false,
		},
		{
			name:         "403 with other error type is indeterminate",
			resps:        []mockResp{{status: http.StatusForbidden, body: `{"error":{"type":"other_error"}}`}, {status: http.StatusUnauthorized}},
			wantVerified: false,
			wantErr:      true,
		},
		{
			name:         "403 with non-JSON body is indeterminate",
			resps:        []mockResp{{status: http.StatusForbidden, body: "<html>Forbidden</html>"}, {status: http.StatusUnauthorized}},
			wantVerified: false,
			wantErr:      true,
		},
		{
			name:         "401 on all regions",
			resps:        []mockResp{{status: http.StatusUnauthorized}, {status: http.StatusUnauthorized}},
			wantVerified: false,
			wantErr:      false,
		},
		{
			name:         "500 on first region, 401 on second",
			resps:        []mockResp{{status: http.StatusInternalServerError}, {status: http.StatusUnauthorized}},
			wantVerified: false,
			wantErr:      true,
		},
		{
			name:         "500 on first region, 200 on second",
			resps:        []mockResp{{status: http.StatusInternalServerError}, {status: http.StatusOK}},
			wantVerified: true,
			wantErr:      false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var urls []string
			for _, resp := range tc.resps {
				srv := makeServer(resp)
				defer srv.Close()
				urls = append(urls, srv.URL)
			}

			verified, err := verifyKey(ctx, http.DefaultClient, urls, key)
			if verified != tc.wantVerified {
				t.Errorf("verified = %v, want %v", verified, tc.wantVerified)
			}
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

var _ detectors.Detector = (*Scanner)(nil)
