package detectors

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type fakeDetectVerifier struct {
	candidates []Candidate
	detectErr  error
	verify     func(Candidate) (VerificationResult, error)
	gotInput   DetectInput
	verified   []string
}

func (f *fakeDetectVerifier) Detect(_ context.Context, input DetectInput) ([]Candidate, error) {
	f.gotInput = input
	return f.candidates, f.detectErr
}

func (f *fakeDetectVerifier) Verify(_ context.Context, c Candidate) (VerificationResult, error) {
	f.verified = append(f.verified, c.SecretParts["key"])
	return f.verify(c)
}

func (f *fakeDetectVerifier) FromData(ctx context.Context, verify bool, data []byte) ([]Result, error) {
	return FromData(ctx, f, verify, data)
}

func (f *fakeDetectVerifier) Keywords() []string { return nil }
func (f *fakeDetectVerifier) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType(0)
}
func (f *fakeDetectVerifier) Description() string { return "" }

func keyCandidate(key string) Candidate {
	return Candidate{SecretParts: map[string]string{"key": key}, RawSpec: RawSpec{Keys: []string{"key"}}}
}

func TestFromData(t *testing.T) {
	ctx := context.Background()

	t.Run("passes the data to Detect", func(t *testing.T) {
		d := &fakeDetectVerifier{}
		_, err := FromData(ctx, d, false, []byte("data"))
		require.NoError(t, err)
		assert.Equal(t, DetectInput{Data: []byte("data")}, d.gotInput)
	})

	t.Run("no candidates", func(t *testing.T) {
		results, err := FromData(ctx, &fakeDetectVerifier{}, true, nil)
		require.NoError(t, err)
		assert.Nil(t, results)
	})

	t.Run("detect error", func(t *testing.T) {
		d := &fakeDetectVerifier{candidates: []Candidate{keyCandidate("a")}, detectErr: assert.AnError}
		results, err := FromData(ctx, d, true, nil)
		assert.ErrorIs(t, err, assert.AnError)
		assert.Nil(t, results)
		assert.Empty(t, d.verified)
	})

	t.Run("without verify", func(t *testing.T) {
		d := &fakeDetectVerifier{candidates: []Candidate{keyCandidate("a"), keyCandidate("b")}}
		results, err := FromData(ctx, d, false, nil)
		require.NoError(t, err)
		require.Len(t, results, 2)
		assert.Equal(t, []byte("a"), results[0].Raw)
		assert.Equal(t, []byte("b"), results[1].Raw)
		assert.False(t, results[0].Verified)
		assert.Empty(t, d.verified)
	})

	t.Run("with verify", func(t *testing.T) {
		d := &fakeDetectVerifier{
			candidates: []Candidate{keyCandidate("good"), keyCandidate("bad"), keyCandidate("broken")},
			verify: func(c Candidate) (VerificationResult, error) {
				switch c.SecretParts["key"] {
				case "good":
					return VerificationResult{Verified: true, ExtraData: map[string]string{"user": "me"}}, nil
				case "bad":
					return VerificationResult{VerificationError: errors.New("timeout for bad")}, nil
				default:
					return VerificationResult{}, errors.New("request with broken failed")
				}
			},
		}

		results, err := FromData(ctx, d, true, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"good", "bad", "broken"}, d.verified)
		require.Len(t, results, 3)

		assert.True(t, results[0].Verified)
		assert.Equal(t, map[string]string{"user": "me"}, results[0].ExtraData)
		assert.NoError(t, results[0].VerificationError())

		assert.False(t, results[1].Verified)
		assert.EqualError(t, results[1].VerificationError(), "timeout for [REDACTED]")

		assert.False(t, results[2].Verified)
		assert.EqualError(t, results[2].VerificationError(), "request with [REDACTED] failed")
	})
}
