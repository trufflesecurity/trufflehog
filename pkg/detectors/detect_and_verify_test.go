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
	detectorType detector_typepb.DetectorType
	candidates   []Candidate
	detectErr    error
	verify       func(Candidate) (VerificationResult, error)
	gotInput     DetectInput
	verified     []string
}

func (f *fakeDetectVerifier) Detect(_ context.Context, input DetectInput) ([]Candidate, error) {
	f.gotInput = input
	return f.candidates, f.detectErr
}

func (f *fakeDetectVerifier) Verify(_ context.Context, c Candidate) (VerificationResult, error) {
	f.verified = append(f.verified, c.SecretParts["key"])
	return f.verify(c)
}

func (f *fakeDetectVerifier) Keywords() []string { return nil }
func (f *fakeDetectVerifier) Type() detector_typepb.DetectorType {
	return f.detectorType
}
func (f *fakeDetectVerifier) Description() string { return "" }

func keyCandidate(key string) Candidate {
	return Candidate{SecretParts: map[string]string{"key": key}, RawSpec: RawSpec{Keys: []string{"key"}}}
}

func TestDetectAndVerify(t *testing.T) {
	ctx := context.Background()

	t.Run("passes the data to Detect", func(t *testing.T) {
		d := &fakeDetectVerifier{}
		_, err := DetectAndVerify(ctx, d, false, []byte("data"))
		require.NoError(t, err)
		assert.Equal(t, DetectInput{Data: []byte("data")}, d.gotInput)
	})

	t.Run("no candidates", func(t *testing.T) {
		results, err := DetectAndVerify(ctx, &fakeDetectVerifier{}, true, nil)
		require.NoError(t, err)
		assert.Nil(t, results)
	})

	t.Run("detect error", func(t *testing.T) {
		d := &fakeDetectVerifier{candidates: []Candidate{keyCandidate("a")}, detectErr: assert.AnError}
		results, err := DetectAndVerify(ctx, d, true, nil)
		assert.ErrorIs(t, err, assert.AnError)
		assert.Nil(t, results)
		assert.Empty(t, d.verified)
	})

	t.Run("without verify", func(t *testing.T) {
		d := &fakeDetectVerifier{candidates: []Candidate{keyCandidate("a"), keyCandidate("b")}}
		results, err := DetectAndVerify(ctx, d, false, nil)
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

		results, err := DetectAndVerify(ctx, d, true, nil)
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

// fakeLegacyDetector is a fakeDetectVerifier that keeps its own FromData.
type fakeLegacyDetector struct {
	fakeDetectVerifier
	results     []Result
	err         error
	gotVerify   bool
	gotData     []byte
	fromDataRan bool
}

func (f *fakeLegacyDetector) FromData(_ context.Context, verify bool, data []byte) ([]Result, error) {
	f.fromDataRan = true
	f.gotVerify = verify
	f.gotData = data
	return f.results, f.err
}

var _ LegacyDetector = (*fakeLegacyDetector)(nil)

func TestDetectAndVerify_LegacyDetector(t *testing.T) {
	ctx := context.Background()

	t.Run("calls FromData instead of Detect and Verify", func(t *testing.T) {
		d := &fakeLegacyDetector{
			fakeDetectVerifier: fakeDetectVerifier{candidates: []Candidate{keyCandidate("from detect")}},
			results:            []Result{{Raw: []byte("from FromData")}},
		}
		results, err := DetectAndVerify(ctx, d, true, []byte("data"))
		require.NoError(t, err)
		assert.Equal(t, []Result{{Raw: []byte("from FromData")}}, results)
		assert.True(t, d.fromDataRan)
		assert.True(t, d.gotVerify)
		assert.Equal(t, []byte("data"), d.gotData)
		assert.Nil(t, d.gotInput.Data, "Detect ran")
		assert.Empty(t, d.verified, "Verify ran")
	})

	t.Run("returns FromData's error", func(t *testing.T) {
		d := &fakeLegacyDetector{err: assert.AnError}
		_, err := DetectAndVerify(ctx, d, false, nil)
		assert.ErrorIs(t, err, assert.AnError)
		assert.False(t, d.gotVerify)
	})
}
