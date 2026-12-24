package privatekey

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
)

func TestPrivateKey_P224ECKeySkipsSSHWithoutVerificationError(t *testing.T) {
	p224Key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)

	der, err := x509.MarshalECPrivateKey(p224Key)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: der,
	})

	t.Run("SSH verifiers classify unsupported curve as errUnsupportedSSHKey", func(t *testing.T) {
		_, err := VerifyGitHubUser(context.Background(), p224Key)
		require.True(t, errors.Is(err, errUnsupportedSSHKey), "expected errUnsupportedSSHKey, got: %v", err)

		_, err = VerifyGitLabUser(context.Background(), p224Key)
		require.True(t, errors.Is(err, errUnsupportedSSHKey), "expected errUnsupportedSSHKey, got: %v", err)
	})

	t.Run("FromData with verify=true produces no SSH verification error for P-224 key", func(t *testing.T) {
		prevClient := client
		client = &http.Client{
			Transport: common.FakeTransport{
				CreateResponse: func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						Request:    req,
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"CertificateResults":[],"GitHubSSHResults":[]}`)),
					}, nil
				},
			},
		}
		t.Cleanup(func() { client = prevClient })

		s := Scanner{}
		results, err := s.FromData(context.Background(), true, pemBytes)
		require.NoError(t, err)
		require.Len(t, results, 1)
		require.False(t, results[0].Verified)
		require.NoError(t, results[0].VerificationError(), "P-224 EC key should not fail with SSH curve error")
	})
}
