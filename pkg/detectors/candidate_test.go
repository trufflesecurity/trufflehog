package detectors

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

func TestRawSpecBytes(t *testing.T) {
	parts := map[string]string{"id": "AKIA", "secret": "s3cr3t", "empty": ""}

	tests := []struct {
		name string
		spec RawSpec
		want []byte
	}{
		{name: "no keys", spec: RawSpec{}, want: nil},
		{name: "one key", spec: RawSpec{Keys: []string{"secret"}}, want: []byte("s3cr3t")},
		{name: "joined in order", spec: RawSpec{Keys: []string{"id", "secret"}, Delimiter: ":"}, want: []byte("AKIA:s3cr3t")},
		{name: "no delimiter", spec: RawSpec{Keys: []string{"secret", "id"}}, want: []byte("s3cr3tAKIA")},
		{name: "missing key is empty", spec: RawSpec{Keys: []string{"id", "missing"}, Delimiter: ":"}, want: []byte("AKIA:")},
		{name: "empty value", spec: RawSpec{Keys: []string{"empty"}}, want: []byte("")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.spec.Bytes(parts))
		})
	}
}

func TestCandidateRaw(t *testing.T) {
	parts := map[string]string{"id": "AKIA", "secret": "s3cr3t"}

	t.Run("spec", func(t *testing.T) {
		c := Candidate{SecretParts: parts, RawSpec: RawSpec{Keys: []string{"id"}}}
		assert.Equal(t, []byte("AKIA"), c.Raw())
	})
	t.Run("bytes override spec", func(t *testing.T) {
		c := Candidate{SecretParts: parts, RawSpec: RawSpec{Keys: []string{"id"}}, RawBytes: []byte("custom")}
		assert.Equal(t, []byte("custom"), c.Raw())
	})
}

func TestCandidateRawV2(t *testing.T) {
	parts := map[string]string{"id": "AKIA", "secret": "s3cr3t"}

	t.Run("no spec", func(t *testing.T) {
		c := Candidate{SecretParts: parts}
		assert.Nil(t, c.RawV2())
	})
	t.Run("spec", func(t *testing.T) {
		c := Candidate{SecretParts: parts, RawV2Spec: &RawSpec{Keys: []string{"id", "secret"}, Delimiter: ":"}}
		assert.Equal(t, []byte("AKIA:s3cr3t"), c.RawV2())
	})
	t.Run("bytes override spec", func(t *testing.T) {
		c := Candidate{
			SecretParts: parts,
			RawV2Spec:   &RawSpec{Keys: []string{"id", "secret"}, Delimiter: ":"},
			RawV2Bytes:  []byte("custom"),
		}
		assert.Equal(t, []byte("custom"), c.RawV2())
	})
}

func TestCandidateToResult(t *testing.T) {
	t.Run("unverified", func(t *testing.T) {
		c := Candidate{
			DetectorType: detector_typepb.DetectorType_AWS,
			DetectorName: "custom",
			Redacted:     "AKIA",
			ExtraData:    map[string]string{"account": "123"},
			SecretParts:  map[string]string{"id": "AKIA", "secret": "s3cr3t"},
			RawSpec:      RawSpec{Keys: []string{"id"}},
			RawV2Spec:    &RawSpec{Keys: []string{"id", "secret"}, Delimiter: ":"},
			VerificationContext: map[string]string{
				"payload": "not copied",
			},
		}

		r := c.ToResult(VerificationResult{})

		assert.Equal(t, detector_typepb.DetectorType_AWS, r.DetectorType)
		assert.Equal(t, "custom", r.DetectorName)
		assert.False(t, r.Verified)
		assert.Equal(t, []byte("AKIA"), r.Raw)
		assert.Equal(t, []byte("AKIA:s3cr3t"), r.RawV2)
		assert.Equal(t, "AKIA", r.Redacted)
		assert.Equal(t, map[string]string{"account": "123"}, r.ExtraData)
		assert.Equal(t, map[string]string{"id": "AKIA", "secret": "s3cr3t"}, r.SecretParts)
		assert.NoError(t, r.VerificationError())
		assert.Empty(t, r.GetPrimarySecretValue())
	})

	t.Run("nil maps stay nil", func(t *testing.T) {
		r := Candidate{RawSpec: RawSpec{Keys: []string{"key"}}}.ToResult(VerificationResult{})
		assert.Nil(t, r.ExtraData)
		assert.Nil(t, r.SecretParts)
	})

	t.Run("verification merges and does not alias", func(t *testing.T) {
		c := Candidate{
			ExtraData:   map[string]string{"a": "1", "b": "2"},
			SecretParts: map[string]string{"key": "k"},
			RawSpec:     RawSpec{Keys: []string{"key"}},
		}

		r := c.ToResult(VerificationResult{
			Verified:    true,
			ExtraData:   map[string]string{"b": "3", "c": "4"},
			SecretParts: map[string]string{"token": "t"},
		})

		assert.True(t, r.Verified)
		assert.Equal(t, map[string]string{"a": "1", "b": "3", "c": "4"}, r.ExtraData)
		assert.Equal(t, map[string]string{"key": "k", "token": "t"}, r.SecretParts)
		assert.Equal(t, map[string]string{"a": "1", "b": "2"}, c.ExtraData)
		assert.Equal(t, map[string]string{"key": "k"}, c.SecretParts)
	})

	t.Run("verification error redacts every secret", func(t *testing.T) {
		c := Candidate{
			SecretParts:   map[string]string{"id": "myid", "secret": "mysecret", "empty": ""},
			RawSpec:       RawSpec{Keys: []string{"id"}},
			PrimarySecret: "primary",
		}

		r := c.ToResult(VerificationResult{
			VerificationError: errors.New("bad myid mysecret primary"),
		})

		assert.EqualError(t, r.VerificationError(), "bad [REDACTED] [REDACTED] [REDACTED]")
		assert.Equal(t, "primary", r.GetPrimarySecretValue())
	})
}
