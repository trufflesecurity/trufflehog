package engine

import (
	"bytes"
	"cmp"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/google/uuid"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	pb "github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

var errFragment = errors.New("verification skipped: credential overlaps protected key material in this occurrence")

// These pairs share an exact credential by design. The payment intent uses
// Stripe's own API key. The private key checks use fingerprints or a local
// signature, not a transfer of the PEM to a second service. This does not
// transfer a verification verdict or excuse a third, unrelated claim.
func compatibleClaims(a, b pb.DetectorType) bool {
	if a == pb.DetectorType_PrivateKey || a == pb.DetectorType_Stripe {
		a, b = b, a
	}
	switch b {
	case pb.DetectorType_PrivateKey:
		return a == pb.DetectorType_Coinbase || a == pb.DetectorType_GitHubApp
	case pb.DetectorType_Stripe:
		return a == pb.DetectorType_StripePaymentIntent
	}
	return false
}

// SecretParts has detector-specific names. Only exclude known metadata.
// Unknown fields retain the existing, conservative exact-match protection.
func sensitivePart(t pb.DetectorType, name string) bool {
	switch t {
	case pb.DetectorType_AWS, pb.DetectorType_AWSSessionKey:
		return name != "access_key_id"
	case pb.DetectorType_Coinbase:
		return name != "key_name"
	case pb.DetectorType_AzureStorage:
		return name != "account_name"
	case pb.DetectorType_AzureCosmosDBKeyIdentifiable:
		return name != "account_url"
	case pb.DetectorType_SQLServer, pb.DetectorType_Redis, pb.DetectorType_URI, pb.DetectorType_BitbucketAppPassword, pb.DetectorType_Couchbase, pb.DetectorType_FTP:
		switch name {
		case "host", "username", "user", "port", "database", "server":
			return false
		}
	}
	return true
}

type byteRange struct{ start, end int }
type sourceMatch struct {
	byteRange
	window    *candidateWindow
	index     int
	related   []int // other results sharing a non-unique source span
	kind      pb.DetectorType
	protected bool
}

func (m sourceMatch) block(reason error) {
	w := m.window
	if w == nil {
		return
	}
	if w.blocked == nil {
		w.blocked = make(map[int]error)
	}
	if w.blocked[m.index] == nil {
		w.blocked[m.index] = reason
	}
	for _, i := range m.related {
		if w.blocked[i] == nil {
			w.blocked[i] = reason
		}
	}
	w.masks = append(w.masks, byteRange{m.start - w.start, m.end - w.start})
}

// The encryption envelope is useful evidence even when its detector was
// excluded, parsing failed, or the key is encrypted. Do not claim arbitrary
// Base64 or an unbounded suffix following an incomplete header.
var pemHeader = regexp.MustCompile(`-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----`)

func hasPrivateKeyHeader(data []byte) bool {
	return bytes.Contains(data, []byte("PRIVATE KEY-----")) && bytes.Contains(data, []byte("-----BEGIN "))
}

func keyEnvelopes(data []byte) (out []sourceMatch) {
	if !hasPrivateKeyHeader(data) {
		return nil
	}
	headers := pemHeader.FindAllSubmatchIndex(data, -1)
	for i, h := range headers {
		limit := len(data)
		if i+1 < len(headers) {
			limit = headers[i+1][0]
		}
		footer := []byte("-----END " + string(data[h[2]:h[3]]) + "-----")
		end := bytes.Index(data[h[1]:limit], footer)
		if end <= 0 {
			continue
		}
		out = append(out, sourceMatch{byteRange: byteRange{h[0], h[1] + end + len(footer)}, kind: pb.DetectorType_PrivateKey, protected: true})
	}
	return out
}

// Only mark fields with reviewed structure. A whole connection string, a
// concatenated cache identity, or a generic opaque string proves no issuer.
func protectedToken(t pb.DetectorType, raw string) bool {
	switch t {
	case pb.DetectorType_AzureCosmosDBKeyIdentifiable, pb.DetectorType_JWT, pb.DetectorType_Stripe, pb.DetectorType_RobinhoodCrypto, pb.DetectorType_BitbucketAppPassword, pb.DetectorType_LaunchDarkly:
		return true
	case pb.DetectorType_Github:
		return strings.HasPrefix(raw, "ghp_") || strings.HasPrefix(raw, "github_pat_") || strings.HasPrefix(raw, "gho_") || strings.HasPrefix(raw, "ghs_") || strings.HasPrefix(raw, "ghu_") || strings.HasPrefix(raw, "ghr_")
	case pb.DetectorType_Gitlab:
		return strings.HasPrefix(raw, "glpat-")
	case pb.DetectorType_Slack:
		return strings.HasPrefix(raw, "xox")
	}
	return false
}

// The primary match is source text when supplied. RawV2 can be synthesized
// from distant fields and must never be treated as a byte range.
func (w *candidateWindow) sourceMatches(out []sourceMatch, owners map[chunkSecretKey]bool) []sourceMatch {
	kind := w.detector.Type()
	groups := make(map[string][]int)
	for i := range w.results {
		r := &w.results[i]
		value := effectiveSecret(r)
		if value != "" {
			// An extractor that supplies an exact window-relative offset
			// takes precedence over locating repeated text by value.
			pos := int(r.ChunkOffset())
			if r.HasChunkOffset() && pos >= 0 && pos <= len(w.data)-len(value) && bytes.Equal(w.data[pos:pos+len(value)], []byte(value)) {
				r.SetChunkOffset(int64(w.start + pos))
				out = append(out, sourceMatch{byteRange: byteRange{w.start + pos, w.start + pos + len(value)}, window: w, index: i, kind: kind,
					protected: protectedToken(kind, value) || owners[chunkSecretKey{value, w.detector.Key}]})
			} else {
				groups[value] = append(groups[value], i)
			}
		}
		// Separate key material often lies outside the primary identifier.
		for name, part := range r.SecretParts {
			if part == "" || part == value {
				continue
			}
			switch name {
			case "private_key", "secret_access_key", "session_token", "account_key":
				span := sourceMatch{window: w, index: i, kind: kind, protected: true}
				for pos := range literalPositions(w.data, part) {
					span.byteRange = byteRange{w.start + pos, w.start + pos + len(part)}
					out = append(out, span)
				}
			}
		}
	}
	for value, indices := range groups {
		matches := bytes.Count(w.data, []byte(value))
		if matches == 0 {
			continue
		}
		span := sourceMatch{window: w, kind: kind, protected: protectedToken(kind, value) || owners[chunkSecretKey{value, w.detector.Key}]}
		n := 0
		for pos := range literalPositions(w.data, value) {
			span.byteRange = byteRange{w.start + pos, w.start + pos + len(value)}
			if matches == len(indices) {
				span.index = indices[n]
				w.results[span.index].SetChunkOffset(int64(span.start))
			} else {
				// A detector can coalesce duplicate values or return one
				// result per pairing. Recheck only the surviving occurrences.
				span.index, span.related = indices[0], indices[1:]
				if matches > 1 {
					w.ambiguous = true
				}
			}
			out = append(out, span)
			n++
		}
	}
	return out
}

func literalPositions(data []byte, value string) func(func(int) bool) {
	return func(yield func(int) bool) {
		if value == "" {
			return
		}
		for offset := 0; offset < len(data); {
			pos := bytes.Index(data[offset:], []byte(value))
			if pos < 0 || !yield(offset+pos) {
				return
			}
			offset += pos + len(value)
		}
	}
}

func usesLocalKey(t pb.DetectorType) bool {
	switch t {
	case pb.DetectorType_PrivateKey, pb.DetectorType_Coinbase, pb.DetectorType_GitHubApp, pb.DetectorType_GCP:
		return true
	}
	return false
}

// A provider password may be the userinfo of a legitimate service URL. Do
// not forward it to an arbitrary host just because the URL match is longer.
func sameBitbucketEndpoint(r detectors.Result) bool {
	u, err := url.Parse(identity(r))
	return err == nil && u.Scheme == "https" && (u.Port() == "" || u.Port() == "443") &&
		(strings.EqualFold(u.Hostname(), "bitbucket.org") || strings.EqualFold(u.Hostname(), "api.bitbucket.org"))
}

// A Cosmos account is sometimes reached through a MongoDB connection.
// Only accept the exact account host parsed from the connection authority.
// A path, query parameter or DNS suffix containing its name is insufficient.
func matchingCosmosHost(outer, inner sourceMatch) bool {
	if outer.kind != pb.DetectorType_MongoDB || inner.kind != pb.DetectorType_AzureCosmosDBKeyIdentifiable {
		return false
	}
	u, err := url.Parse(string(outer.window.results[outer.index].Raw))
	if err != nil || u.User == nil || (u.Scheme != "mongodb" && u.Scheme != "mongodb+srv") {
		return false
	}
	r := inner.window.results[inner.index]
	password, ok := u.User.Password()
	host := r.SecretParts["account_url"]
	return ok && password == string(r.Raw) && host != "" && strings.EqualFold(u.Hostname(), host)
}

func checkNested(outer, inner sourceMatch) {
	if outer.kind == inner.kind || compatibleClaims(outer.kind, inner.kind) {
		return
	}
	if outer.kind == pb.DetectorType_RobinhoodCrypto && inner.kind == pb.DetectorType_LaunchDarkly &&
		outer.start+3 == inner.start && outer.end == inner.end {
		inner.block(errNested)
		return
	}
	if outer.protected && !usesLocalKey(inner.kind) {
		inner.block(errFragment)
	}
	if inner.protected && outer.window != nil && !usesLocalKey(outer.kind) {
		if outer.kind == pb.DetectorType_URI && inner.kind == pb.DetectorType_BitbucketAppPassword &&
			sameBitbucketEndpoint(outer.window.results[outer.index]) {
			return
		}
		if matchingCosmosHost(outer, inner) {
			return
		}
		outer.block(errFragment)
	}
}

func (p *attributionPlan) checkContainment(e *Engine) {
	// collect appends consecutive windows for each view. Never compare byte
	// offsets across decoded views, even when their lengths happen to agree.
	for ws := p.windows; len(ws) > 0; {
		view := ws[0].view
		n := 1
		for n < len(ws) && ws[n].view == view {
			n++
		}
		group := ws[:n]
		ws = ws[n:]
		data := view.chunk.Data
		spans := keyEnvelopes(data)
		if n == 1 && len(spans) == 0 && group[0].detector.Type() != pb.DetectorType_LaunchDarkly {
			continue
		}
		for i := range group {
			spans = group[i].sourceMatches(spans, p.owners)
		}
		slices.SortFunc(spans, func(a, b sourceMatch) int {
			if c := cmp.Compare(a.start, b.start); c != 0 {
				return c
			}
			return cmp.Compare(b.end, a.end)
		})
		for i, outer := range spans {
			if outer.kind == pb.DetectorType_LaunchDarkly && outer.start >= 3 &&
				bytes.Equal(data[outer.start-3:outer.start], []byte("rh-")) {
				raw := data[outer.start:outer.end]
				if len(raw) == 40 && bytes.HasPrefix(raw, []byte("api-")) && uuid.Validate(string(raw[4:])) == nil {
					outer.block(errNested)
				}
			}
			for _, inner := range spans[i+1:] {
				if inner.start >= outer.end {
					break
				}
				if inner.end > outer.end || inner.byteRange == outer.byteRange || inner.kind == outer.kind {
					continue
				}
				atomic.AddUint64(&e.metrics.SubstringMatches, 1)
				checkNested(outer, inner)
			}
		}
	}
}

// Re-extraction and cache lookups can return new result objects. Recover
// positions from the exact bytes submitted, including any masked occurrences.
func assignSelectedOffsets(data []byte, start int, results []detectors.Result) {
	next := make(map[string]int)
	for i := range results {
		r := &results[i]
		key := effectiveSecret(r)
		if key == "" {
			continue
		}
		if r.HasChunkOffset() {
			pos := int(r.ChunkOffset())
			if pos >= 0 && pos <= len(data)-len(key) && bytes.Equal(data[pos:pos+len(key)], []byte(key)) {
				r.SetChunkOffset(int64(start + pos))
				continue
			}
		}
		from := next[key]
		pos := bytes.Index(data[from:], []byte(key))
		if pos < 0 {
			continue
		}
		pos += from
		r.SetChunkOffset(int64(start + pos))
		next[key] = pos + len(key)
	}
}
