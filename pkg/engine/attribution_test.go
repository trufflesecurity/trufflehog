package engine

import (
	stdctx "context"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/trufflesecurity/trufflehog/v3/pkg/cache/simple"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/decoders"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/launchdarkly"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/postmark"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/robinhoodcrypto"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/snykkey"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
	"github.com/trufflesecurity/trufflehog/v3/pkg/verificationcache"
)

const (
	firstUUID  = "11111111-1111-4111-8111-111111111111"
	secondUUID = "22222222-2222-4222-8222-222222222222"
)

type recordedCall struct {
	issuer  detector_typepb.DetectorType
	key     string
	private string
}

// Delegate to the unchanged detector for extraction only. At the verification
// boundary record every credential a legacy whole-window replay would send.
type recordingScanner struct {
	detectors.Detector
	calls *[]recordedCall
}

func (d recordingScanner) FromData(ctx stdctx.Context, verify bool, b []byte) ([]detectors.Result, error) {
	results, err := d.Detector.FromData(ctx, false, b)
	if verify {
		for i, r := range results {
			*d.calls = append(*d.calls, recordedCall{d.Type(), r.SecretParts["key"], r.SecretParts["private_key"]})
			results[i].Verified = true
		}
	}
	return results, err
}

type attributionScan struct {
	detectors                 []detectors.Detector
	cache                     verificationcache.ResultCache
	lookup                    IssuerLookup
	refresh, disabled, filter bool
}

func (s attributionScan) run(t *testing.T, text string) ([]recordedCall, []detectors.ResultWithMetadata) {
	t.Helper()
	var calls []recordedCall
	var ds []detectors.Detector
	for _, d := range s.detectors {
		ds = append(ds, recordingScanner{d, &calls})
	}
	ctx := context.Background()
	e := &Engine{
		AhoCorasickCore: ahocorasick.NewAhoCorasickCore(ds),
		sourceManager:   sources.NewManager(sources.WithBufferedOutput(1)),
		decoders:        []decoders.Decoder{&decoders.UTF8{}, &decoders.Base64{}}, maxDecodeDepth: 1,
		verificationCache: verificationcache.New(s.cache, nil), verify: true, filterUnverified: s.filter, issuerLookup: s.lookup,
		verificationOverlapChunksChan: make(chan verificationOverlapChunk, 8),
		detectableChunksChan:          make(chan detectableChunk, 8), results: make(chan detectors.ResultWithMetadata, 64),
	}
	chunk := &sources.Chunk{Data: []byte(text), SourceVerify: !s.disabled, SourceID: 17, JobID: 19}
	if s.refresh {
		chunk.SecretID = 1
	}
	e.ScanChunk(chunk)
	require.NoError(t, e.sourceManager.Wait())
	overlapDone, detectDone := make(chan struct{}), make(chan struct{})
	go func() { defer close(detectDone); e.detectorWorker(ctx) }()
	go func() { defer close(overlapDone); e.verificationOverlapWorker(ctx) }()
	e.scannerWorker(ctx)
	close(e.verificationOverlapChunksChan)
	<-overlapDone
	close(e.detectableChunksChan)
	<-detectDone
	close(e.results)
	var out []detectors.ResultWithMetadata
	for r := range e.results {
		out = append(out, r)
	}
	return calls, out
}

func TestAttributionMixedUUIDs(t *testing.T) {
	ds := []detectors.Detector{snykkey.Scanner{}, postmark.Scanner{}}
	for _, reverse := range []bool{false, true} {
		if reverse {
			slices.Reverse(ds)
		}
		scan := attributionScan{detectors: ds, filter: true}
		text := "snyk postmark " + firstUUID + "\nsnyk " + secondUUID
		calls, out := scan.run(t, text)
		require.Equal(t, []recordedCall{{snykIssuer, secondUUID, ""}}, calls)
		require.Len(t, out, 3)
		for _, r := range out {
			if string(r.Raw) == firstUUID {
				require.True(t, r.VerificationSkipped)
				require.EqualError(t, r.VerificationError(), errOverlap.Error())
			} else {
				require.True(t, r.Verified)
			}
		}
	}
}

func TestAttributionLookupAndCache(t *testing.T) {
	s := attributionScan{detectors: []detectors.Detector{snykkey.Scanner{}, postmark.Scanner{}}, cache: simple.NewCache[detectors.Result]()}
	text := "postmark snyk " + firstUUID
	s.lookup = func(source sources.SourceID, job sources.JobID, key [32]byte) (detector_typepb.DetectorType, bool) {
		return postmarkIssuer, source == 17 && job == 19 && key == sha256.Sum256([]byte(firstUUID))
	}
	expected := []recordedCall{{postmarkIssuer, firstUUID, ""}}
	calls, results := s.run(t, text)
	require.Equal(t, expected, calls)
	require.Len(t, results, 2)
	for _, r := range results {
		require.NotEqual(t, errOverlap, r.VerificationError())
	}
	calls, results = s.run(t, text)
	require.Empty(t, calls)
	require.Len(t, results, 2)
	for _, r := range results {
		require.Equal(t, r.DetectorType == postmarkIssuer, r.VerificationFromCache)
	}
	s.refresh = true
	calls, _ = s.run(t, text)
	require.Equal(t, expected, calls)
	s.lookup = nil
	for _, force := range []bool{false, true} {
		s.refresh = force
		calls, results = s.run(t, text)
		require.Empty(t, calls)
		require.Len(t, results, 2)
		for _, r := range results {
			require.True(t, r.VerificationSkipped)
			require.False(t, r.VerificationFromCache)
		}
	}
}

func TestAttributionSeparateWindowsAndDisabledCompetitor(t *testing.T) {
	text := "postmark " + firstUUID + strings.Repeat(" ", 1500) + "snyk " + firstUUID
	for _, ds := range [][]detectors.Detector{{snykkey.Scanner{}}, {postmark.Scanner{}}, {snykkey.Scanner{}, postmark.Scanner{}}} {
		calls, out := (attributionScan{detectors: ds}).run(t, text)
		require.Empty(t, calls)
		require.Len(t, out, len(ds))
		for _, r := range out {
			require.True(t, r.VerificationSkipped)
		}
	}
}

func TestAttributionNestedAndStandalone(t *testing.T) {
	lead := strings.Repeat(" ", 800)
	inner := "api-" + firstUUID
	standalone := "sdk-" + secondUUID
	text := lead + "rh-" + inner + " " + standalone
	s := attributionScan{detectors: []detectors.Detector{launchdarkly.Scanner{}}}
	expected := []recordedCall{{detector_typepb.DetectorType_LaunchDarkly, standalone, ""}}
	calls, out := s.run(t, text)
	require.Equal(t, expected, calls)
	require.Len(t, out, 2)
	for _, r := range out {

		if string(r.Raw) == inner {
			require.True(t, r.VerificationSkipped)
			require.EqualError(t, r.VerificationError(), errNested.Error())
		}
	}
	s.detectors = append(s.detectors, robinhoodcrypto.Scanner{})
	fakePart := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\xff", 32)))
	calls, _ = s.run(t, text+" "+fakePart)
	require.ElementsMatch(t, append(expected, recordedCall{detector_typepb.DetectorType_RobinhoodCrypto, "rh-" + inner, fakePart}), calls)
}

func TestAttributionRespectsVerificationPolicy(t *testing.T) {
	s := attributionScan{detectors: []detectors.Detector{snykkey.Scanner{}}, disabled: true}
	calls, out := s.run(t, "snyk "+firstUUID)
	require.Empty(t, calls)
	require.Len(t, out, 1)
	require.True(t, out[0].VerificationSkipped)
	require.NoError(t, out[0].VerificationError())
}

func TestAttributionAcrossDecodedViews(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("postmark " + firstUUID))
	s := attributionScan{detectors: []detectors.Detector{snykkey.Scanner{}, postmark.Scanner{}}}
	calls, out := s.run(t, "snyk "+firstUUID+"\n"+encoded)
	require.Empty(t, calls)
	require.GreaterOrEqual(t, len(out), 2)
	for _, r := range out {
		require.True(t, r.VerificationSkipped)
	}
}

func TestAttributionKeepsDistinctVerifiedKeys(t *testing.T) {
	s := attributionScan{detectors: []detectors.Detector{snykkey.Scanner{}, postmark.Scanner{}}, filter: true}
	text := "snyk " + firstUUID + "\nsnyk " + secondUUID
	calls, out := s.run(t, text)
	require.Len(t, calls, 2)
	require.Len(t, out, 2)
	for _, r := range out {
		require.True(t, r.Verified)
	}
}

func TestAttributionCacheHitBesidePendingAndMiss(t *testing.T) {
	s := attributionScan{detectors: []detectors.Detector{snykkey.Scanner{}, postmark.Scanner{}}, cache: simple.NewCache[detectors.Result]()}
	fresh := "33333333-3333-4333-8333-333333333333"
	calls, _ := s.run(t, "postmark "+secondUUID)
	require.Len(t, calls, 1)
	calls, out := s.run(t, "snyk postmark "+firstUUID+"\npostmark "+secondUUID+"\npostmark "+fresh)
	// A legacy detector can rerun a warm credential beside a miss.
	// Neither replay may include the disputed value.
	require.Contains(t, calls, recordedCall{postmarkIssuer, fresh, ""})
	for _, c := range calls {
		require.NotEqual(t, firstUUID, c.key)
	}
	require.Len(t, out, 4)
	for _, r := range out {
		require.Equal(t, string(r.Raw) == firstUUID, r.VerificationSkipped)
	}
}

// A detector with no per-result verification method, outside the four named formats.
type labelScanner struct {
	passthroughDetector
	repeat bool
}

func (d labelScanner) FromData(_ stdctx.Context, _ bool, data []byte) (out []detectors.Result, err error) {
	for _, word := range strings.Fields(string(data)) {
		parts := strings.SplitN(word, "=", 2)
		if len(parts) != 2 || parts[1] == "" || !strings.Contains(parts[0], d.keywords[0]) {
			continue
		}
		out = append(out, detectors.Result{DetectorType: d.Type(), Raw: []byte(parts[1]), SecretParts: map[string]string{"key": parts[1]}})
	}
	if d.repeat && len(out) == 1 {
		out = append(out, out[0])
	}
	return
}

func TestAttributionLegacyDetector(t *testing.T) {
	a := labelScanner{passthroughDetector: passthroughDetector{detectorType: -10, keywords: []string{"alpha"}}}
	b := labelScanner{passthroughDetector: passthroughDetector{detectorType: -20, keywords: []string{"beta"}}}
	for _, unsafe := range []bool{false, true} {
		a.repeat = unsafe
		s := attributionScan{detectors: []detectors.Detector{a, b}}
		calls, results := s.run(t, "alphabeta=ambiguous alpha=independent")
		require.Len(t, results, 3)
		if unsafe {
			require.Empty(t, calls)
			for _, r := range results {
				if string(r.Raw) == "independent" {
					require.EqualError(t, r.VerificationError(), errIsolation.Error())
				}
			}
		} else {
			require.Equal(t, []recordedCall{{-10, "independent", ""}}, calls)
		}
	}
}

func TestAttributionLaterWindowCannotReenableHeldKey(t *testing.T) {
	a := labelScanner{passthroughDetector: passthroughDetector{detectorType: -10, keywords: []string{"alpha"}}}
	b := labelScanner{passthroughDetector: passthroughDetector{detectorType: -20, keywords: []string{"beta"}}}
	scan := attributionScan{detectors: []detectors.Detector{a, b}}
	for _, text := range []string{
		"alphabeta=ambiguous" + strings.Repeat(" ", 1700) + "alpha=independent",
		"alpha=independent" + strings.Repeat(" ", 1700) + "alphabeta=ambiguous",
	} {
		calls, out := scan.run(t, text)
		require.Len(t, out, 3)
		require.Equal(t, []recordedCall{{-10, "independent", ""}}, calls)
	}
}
