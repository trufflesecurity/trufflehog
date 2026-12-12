package privacy

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
)

func TestPrivacy_VerifyStatusCodes(t *testing.T) {
	const sampleInput = "privacy_api_key = 12345678-1234-1234-1234-1234567890ab"

	tests := []struct {
		name                string
		statusCode          int
		wantVerified        bool
		wantVerificationErr bool
	}{
		{name: "200 OK verifies", statusCode: http.StatusOK, wantVerified: true, wantVerificationErr: false},
		{name: "401 unauthorized is unverified without error", statusCode: http.StatusUnauthorized, wantVerified: false, wantVerificationErr: false},
		{name: "403 forbidden is unverified without error (#3694)", statusCode: http.StatusForbidden, wantVerified: false, wantVerificationErr: false},
		{name: "404 unexpected status returns verification error", statusCode: http.StatusNotFound, wantVerified: false, wantVerificationErr: true},
		{name: "500 server error returns verification error", statusCode: http.StatusInternalServerError, wantVerified: false, wantVerificationErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Scanner{client: common.ConstantResponseHttpClient(tt.statusCode, "")}
			results, err := s.FromData(context.Background(), true, []byte(sampleInput))
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.Equal(t, tt.wantVerified, results[0].Verified)
			if tt.wantVerificationErr {
				require.Error(t, results[0].VerificationError())
			} else {
				require.NoError(t, results[0].VerificationError())
			}
		})
	}
}
