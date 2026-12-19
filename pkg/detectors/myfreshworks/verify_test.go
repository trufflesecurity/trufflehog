package myfreshworks

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
)

func TestVerifyMyfreshworks_StatusCodes(t *testing.T) {
	tests := []struct {
		name        string
		statusCode  int
		body        string
		wantValid   bool
		wantErr     bool
	}{
		{name: "200 valid JSON", statusCode: http.StatusOK, body: `{"filters":[]}`, wantValid: true, wantErr: false},
		{name: "200 invalid JSON", statusCode: http.StatusOK, body: `<html>not json</html>`, wantValid: false, wantErr: false},
		{name: "401 unauthorized", statusCode: http.StatusUnauthorized, wantValid: false, wantErr: false},
		{name: "403 forbidden", statusCode: http.StatusForbidden, wantValid: false, wantErr: false},
		{name: "404 nonexistent subdomain (#3678)", statusCode: http.StatusNotFound, wantValid: false, wantErr: false},
		{name: "500 server error", statusCode: http.StatusInternalServerError, wantValid: false, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := common.ConstantResponseHttpClient(tt.statusCode, tt.body)
			verified, err := verifyMyfreshworks(context.Background(), client, "AbCdEfGhIjKlMnOpQrStUv", "example")
			require.Equal(t, tt.wantValid, verified)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
