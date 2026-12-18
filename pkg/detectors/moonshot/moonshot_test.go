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

	makeServer := func(status int) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Authorization"); got != "Bearer "+key {
				t.Errorf("Authorization header = %q, want %q", got, "Bearer "+key)
			}
			w.WriteHeader(status)
		}))
	}

	tests := []struct {
		name         string
		statuses     []int
		wantVerified bool
		wantErr      bool
	}{
		{
			name:         "200 on first region",
			statuses:     []int{http.StatusOK, http.StatusUnauthorized},
			wantVerified: true,
			wantErr:      false,
		},
		{
			name:         "401 on first region, 200 on second",
			statuses:     []int{http.StatusUnauthorized, http.StatusOK},
			wantVerified: true,
			wantErr:      false,
		},
		{
			name:         "401 on all regions",
			statuses:     []int{http.StatusUnauthorized, http.StatusUnauthorized},
			wantVerified: false,
			wantErr:      false,
		},
		{
			name:         "500 on first region, 401 on second",
			statuses:     []int{http.StatusInternalServerError, http.StatusUnauthorized},
			wantVerified: false,
			wantErr:      true,
		},
		{
			name:         "500 on first region, 200 on second",
			statuses:     []int{http.StatusInternalServerError, http.StatusOK},
			wantVerified: true,
			wantErr:      false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var urls []string
			for _, st := range tc.statuses {
				srv := makeServer(st)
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
