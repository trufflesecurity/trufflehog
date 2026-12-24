package detectors

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

// partsDetector builds Raw from the "id" part and RawV2 from "id" and "secret", like a two-part detector.
type partsDetector struct{ *fakeDetectVerifier }

func (s partsDetector) Raw(parts map[string]string) ([]byte, []byte) {
	return []byte(parts["id"]), []byte(parts["id"] + ":" + parts["secret"])
}

func TestCandidateFromParts(t *testing.T) {
	d := &fakeDetectVerifier{detectorType: detector_typepb.DetectorType_AWS}

	t.Run("fills only what Verify reads", func(t *testing.T) {
		parts := map[string]string{"key": "k", "id": "i"}
		c, err := CandidateFromParts(d, "custom", parts)
		require.NoError(t, err)
		assert.Equal(t, Candidate{
			DetectorType: detector_typepb.DetectorType_AWS,
			DetectorName: "custom",
			SecretParts:  map[string]string{"key": "k", "id": "i"},
		}, c)

		parts["key"] = "changed"
		assert.Equal(t, "k", c.SecretParts["key"], "the candidate keeps a copy of the parts")
	})

	t.Run("no parts", func(t *testing.T) {
		_, err := CandidateFromParts(d, "", nil)
		assert.Error(t, err)
	})

	t.Run("rebuilds the scan's Raw and RawV2", func(t *testing.T) {
		pd := partsDetector{&fakeDetectVerifier{}}
		scanned := Candidate{SecretParts: map[string]string{"id": "AKIA", "secret": "s3cr3t"}, Redacted: "AKIA"}
		want := scanned.ToResult(pd, VerificationResult{})

		rebuilt, err := CandidateFromParts(pd, "", want.SecretParts)
		require.NoError(t, err)
		got := rebuilt.ToResult(pd, VerificationResult{})
		assert.Equal(t, want.Raw, got.Raw)
		assert.Equal(t, want.RawV2, got.RawV2)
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
		}

		r := c.ToResult(partsDetector{&fakeDetectVerifier{}}, VerificationResult{})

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
		r := Candidate{}.ToResult(&fakeDetectVerifier{}, VerificationResult{})
		assert.Nil(t, r.ExtraData)
		assert.Nil(t, r.SecretParts)
	})

	t.Run("verification merges and does not alias", func(t *testing.T) {
		c := Candidate{
			ExtraData:   map[string]string{"a": "1", "b": "2"},
			SecretParts: map[string]string{"key": "k"},
		}

		r := c.ToResult(&fakeDetectVerifier{}, VerificationResult{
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
			PrimarySecret: "primary",
		}

		r := c.ToResult(partsDetector{&fakeDetectVerifier{}}, VerificationResult{
			VerificationError: errors.New("bad myid mysecret primary"),
		})

		assert.EqualError(t, r.VerificationError(), "bad [REDACTED] [REDACTED] [REDACTED]")
		assert.Equal(t, "primary", r.GetPrimarySecretValue())
	})
}
