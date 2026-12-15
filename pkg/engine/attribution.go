package engine

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/postmark"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/snykkey"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// IssuerLookup is an optional concurrency-safe local lookup. Only return a
// binding established independently for this source, job and exact credential.
// The input is a SHA-256 fingerprint. Never log it or transmit it externally.
type IssuerLookup func(sources.SourceID, sources.JobID, [sha256.Size]byte) (detector_typepb.DetectorType, bool)

const (
	snykIssuer     = detector_typepb.DetectorType_SnykKey
	postmarkIssuer = detector_typepb.DetectorType_Postmark
)

var errIsolation = errors.New("verification pending: could not isolate credential from another match")
var errNested = errors.New("verification skipped: match inside a Robinhood API identifier")
var errOwner = errors.New("verification skipped: credential belongs to a different issuer")

// These formats can conflict even when the competing detector is excluded or
// cannot emit a complete multipart result. All other multi-detector matches go
// through the same plan without needing a provider-specific registration.
func needsFormatCheck(d detector_typepb.DetectorType) bool {
	return d == snykIssuer || d == postmarkIssuer || d == detector_typepb.DetectorType_LaunchDarkly
}

type candidateWindow struct {
	view      *verificationOverlapChunk
	detector  *ahocorasick.DetectorMatch
	data      []byte
	results   []detectors.Result
	start     int           // byte offset of data in view.chunk.Data
	blocked   map[int]error // by result index, never by value across occurrences
	masks     []byteRange
	ambiguous bool
}

// The plan and all raw values are scoped to a single input chunk. No job
// reaches the verification cache until every decoded view has contributed.
type attributionPlan struct {
	windows []candidateWindow
	claims  map[chunkSecretKey]struct{}
	owners  map[chunkSecretKey]bool
}

func identity(r detectors.Result) string {
	if len(r.RawV2) > 0 {
		return string(r.RawV2)
	}
	return string(r.Raw)
}

func localResults(ctx context.Context, d detectors.Detector, data []byte) ([]detectors.Result, error) {
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, "detector", d.Type().String()), 2*time.Second)
	defer cancel()
	return fromDataWithoutVerifyRecoveringPanic(ctx, d, data)
}

func (p *attributionPlan) collect(ctx context.Context, view *verificationOverlapChunk) {
	var snyk, post bool
	for _, d := range view.detectors {
		for i, data := range d.Matches() {
			results, err := localResults(ctx, d.Detector, data)
			if err != nil {
				if !errors.Is(err, errDetectorPanic) {
					ctx.Logger().Error(err, "error collecting detector claims")
				}
				chunksDropped.WithLabelValues("verification_overlap", "detector_error", view.chunk.SourceType.String()).Inc()
			}
			if len(results) == 0 {
				continue
			}
			p.windows = append(p.windows, candidateWindow{view: view, detector: d, data: data, results: results, start: d.MatchOffset(i)})
			if p.claims == nil {
				p.claims = make(map[chunkSecretKey]struct{})
			}
			for _, r := range results {
				p.claims[chunkSecretKey{identity(r), d.Key}] = struct{}{}
			}
			snyk = snyk || d.Type() == snykIssuer
			post = post || d.Type() == postmarkIssuer
		}
	}
	// A local syntax check can veto a route, but cannot enable an excluded verifier.
	if snyk != post {
		var other detectors.Detector = postmark.Scanner{}
		if post {
			other = snykkey.Scanner{}
		}
		results, err := localResults(ctx, other, view.chunk.Data)
		key := ahocorasick.CreateDetectorKey(other)
		if err != nil {
			for k := range p.claims {
				if k.detectorKey.Type() == snykIssuer || k.detectorKey.Type() == postmarkIssuer {
					p.claims[chunkSecretKey{k.secret, key}] = struct{}{}
				}
			}
			return
		}
		for _, r := range results {
			p.claims[chunkSecretKey{identity(r), key}] = struct{}{}
		}
	}
}

// Include individual credential components only when another detector claims
// that value as its entire credential. A shared host or user alone is insufficient.
func (p *attributionPlan) addParts() {
	primary := make(map[string]bool, len(p.claims))
	for k := range p.claims {
		primary[k.secret] = true
	}
	for _, w := range p.windows {
		for _, r := range w.results {
			for name, part := range r.SecretParts {
				if part != "" && primary[part] && sensitivePart(w.detector.Type(), name) {
					p.claims[chunkSecretKey{part, w.detector.Key}] = struct{}{}
				}
			}
		}
	}
}

func (p *attributionPlan) dispatch(ctx context.Context, e *Engine, wg *sync.WaitGroup) {
	if len(p.windows) == 0 {
		return
	}
	p.addParts()
	decisions := make(map[chunkSecretKey]error, len(p.claims))
	for key := range p.claims {
		if likelyDuplicate(ctx, key, p.claims) {
			decisions[key] = errOverlap
		}
	}
	// Resolve a tie once per value, independent of map iteration or detector order.
	if e.issuerLookup != nil {
		c := p.windows[0].view.chunk
		type binding struct {
			issuer detector_typepb.DetectorType
			known  bool
		}
		owners := make(map[string]binding)
		p.owners = make(map[chunkSecretKey]bool)
		for k := range p.claims {
			b, ok := owners[k.secret]
			if !ok {
				b.issuer, b.known = e.issuerLookup(c.SourceID, c.JobID, sha256.Sum256([]byte(k.secret)))
				owners[k.secret] = b
			}
			if b.known {
				if k.detectorKey.Type() == b.issuer {
					delete(decisions, k)
					p.owners[k] = true
				} else {
					decisions[k] = errOwner
				}
			}
		}
	}
	p.checkContainment(e)
	for _, w := range p.windows {
		w.dispatch(ctx, e, wg, decisions)
	}
}

func (w candidateWindow) dispatch(ctx context.Context, e *Engine, wg *sync.WaitGroup, decisions map[chunkSecretKey]error) {
	c, d := w.view.chunk, w.detector
	emit := func(r detectors.Result, reason error) {
		r.VerificationSkipped = true
		r.SetVerificationError(reason)
		e.processResult(ctx, r, c, w.view.decoder, d.Description(), detectors.GetFalsePositiveCheck(d.Detector))
	}
	// Some detectors collapse identical occurrences. Preserve a standalone
	// occurrence only when local extraction still produces the same result
	// after all protected occurrences have been masked. The usual multiset
	// check before dispatch remains mandatory.
	if w.ambiguous && len(w.masks) > 0 {
		if remaining, err := localResults(ctx, d.Detector, w.maskedData()); err == nil {
			for i, r := range w.results {
				if w.blocked[i] == nil {
					continue
				}
				for j, b := range remaining {
					if sameCandidate(r, b) {
						delete(w.blocked, i)
						remaining[j] = remaining[len(remaining)-1]
						remaining = remaining[:len(remaining)-1]
						break
					}
				}
			}
		}
	}
	var allowed, held []detectors.Result
	for i, r := range w.results {
		reason := decisions[chunkSecretKey{identity(r), d.Key}]
		for name, part := range r.SecretParts {
			if !sensitivePart(d.Type(), name) {
				continue
			}
			if other := decisions[chunkSecretKey{part, d.Key}]; other != nil {
				reason = other
				break
			}
		}
		globalHold := reason != nil
		if blocked := w.blocked[i]; blocked != nil {
			reason = blocked
		}
		if reason == nil {
			allowed = append(allowed, r)
			continue
		}
		if e.verificationOverlapTracker != nil {
			e.verificationOverlapTracker.Add(1)
		}
		if globalHold {
			held = append(held, r)
		}
		emit(r, reason)
	}
	if len(allowed) == 0 {
		return
	}
	data := w.data
	if len(held) > 0 || len(w.masks) > 0 {
		data = w.isolate(ctx, allowed, held)
		if data == nil {
			for _, r := range allowed {
				emit(r, errIsolation)
			}
			return
		}
	}
	wg.Add(1)
	e.detectableChunksChan <- detectableChunk{
		chunk: c, detector: d, decoder: w.view.decoder, selected: data, selectedStart: w.start,
		verify: e.shouldVerifyChunk(c.SourceVerify, d, e.detectorVerificationOverrides), wgDoneFn: wg.Done,
	}
}

// Legacy FromData verifies a whole window. On mixed windows only, blank the
// rejected values in a private copy and require local re-extraction to reproduce
// exactly the approved multiset, including the same parts and endpoint metadata.
// Never fall back to submitting the original mixed window.
func (w candidateWindow) isolate(ctx context.Context, allowed, held []detectors.Result) []byte {
	data := w.maskedData()
	for _, r := range held {
		value := []byte(effectiveSecret(&r))
		if len(value) == 0 || !bytes.Contains(w.data, value) {
			return nil
		}
		for start := 0; start < len(data); {
			i := bytes.Index(data[start:], value)
			if i < 0 {
				break
			}
			start += i
			for j := range value {
				data[start+j] = ' '
			}
			start += len(value)
		}
	}
	got, err := localResults(ctx, w.detector.Detector, data)
	if err != nil || len(got) != len(allowed) {
		return nil
	}
	for _, a := range allowed {
		found := false
		for i, b := range got {
			if sameCandidate(a, b) {
				got[i] = got[len(got)-1]
				got = got[:len(got)-1]
				found = true
				break
			}
		}
		if !found {
			return nil
		}
	}
	return data
}

func (w candidateWindow) maskedData() []byte {
	data := bytes.Clone(w.data)
	for _, span := range w.masks {
		for i := span.start; i < span.end; i++ {
			data[i] = ' '
		}
	}
	return data
}

func sameCandidate(a, b detectors.Result) bool {
	return a.DetectorType == b.DetectorType && a.DetectorName == b.DetectorName &&
		bytes.Equal(a.Raw, b.Raw) && bytes.Equal(a.RawV2, b.RawV2) &&
		maps.Equal(a.SecretParts, b.SecretParts) && maps.Equal(a.ExtraData, b.ExtraData)
}
