package paritytest

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
)

// CheckRoundTrip checks that a LegacyDetector's stored secrets can be verified again: that every Result its FromData
// returns has the parts Verify needs and that d.Raw rebuilds its Raw and RawV2 from them. For each input, without
// verification, it checks every FromData result r:
//
//   - d.Raw(r.SecretParts) returns r.Raw and r.RawV2, so a candidate rebuilt from the parts gets the same identity.
//   - Some candidate from d.Detect has the same Raw and RawV2, and r.SecretParts contain its SecretParts, so the
//     parts Verify reads are stored. Parts named in optional may be left out of r, for detectors whose FromData drops
//     a value it isn't sure of, such as a client ID when several were found; the candidate is then compared without
//     them, and Verify must do without them too.
//
// The inputs come from the package's test files, as the parity inputs did: each file's text, each of its string
// literals, and all of them joined, each alone and after each of d's keywords. CheckRoundTrip skips the test if no
// input gives FromData a result without verification, as for a detector that reports only verified secrets.
func CheckRoundTrip(t *testing.T, d detectors.LegacyDetector, optional ...string) {
	t.Helper()
	configureEndpoints(d)

	inputs, err := testFileInputs(".")
	require.NoError(t, err)

	checked := 0
	for _, input := range inputs {
		variants := []string{input}
		for _, kw := range d.Keywords() {
			variants = append(variants, kw+" = "+input)
		}
		for _, data := range variants {
			if checkRoundTrip(t, d, []byte(data), optional) {
				checked++
			}
		}
	}
	if checked == 0 {
		t.Skip("no input from the package's test files gave FromData a result without verification")
	}
}

// checkRoundTrip checks one input, and reports whether FromData returned any results for it.
func checkRoundTrip(t *testing.T, d detectors.LegacyDetector, data []byte, optional []string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	results, err := d.FromData(ctx, false, data)
	if err != nil || len(results) == 0 {
		return false
	}
	candidates, err := d.Detect(ctx, detectors.DetectInputFromBytes(data))
	require.NoError(t, err)

	for _, r := range results {
		raw, rawV2 := d.Raw(r.SecretParts)
		if !assert.Equal(t, string(r.Raw), string(raw), "Raw from the parts of a FromData result, input:\n%s", data) ||
			!assert.Equal(t, string(r.RawV2), string(rawV2), "RawV2 from the parts of a FromData result, input:\n%s", data) {
			continue
		}
		assert.True(t, hasCandidateFor(d, candidates, r, optional),
			"no candidate from Detect has Raw %q, RawV2 %q and parts that FromData's %v contain, input:\n%s",
			r.Raw, r.RawV2, keys(r.SecretParts), data)
	}
	return true
}

// hasCandidateFor reports whether a candidate has r's Raw and RawV2 and parts that r's contain, once the optional
// parts r lacks are removed from the candidate.
func hasCandidateFor(d detectors.Detector, candidates []detectors.Candidate, r detectors.Result, optional []string) bool {
	for _, c := range candidates {
		parts := maps.Clone(c.SecretParts)
		for _, k := range optional {
			if _, ok := r.SecretParts[k]; !ok {
				delete(parts, k)
			}
		}
		raw, rawV2 := d.Raw(parts)
		if string(raw) == string(r.Raw) && string(rawV2) == string(r.RawV2) && containsParts(r.SecretParts, parts) {
			return true
		}
	}
	return false
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// testFileInputs returns inputs collected from the _test.go files in dir: each file's text, each string literal of at
// least 8 bytes, and all of a file's literals joined by newlines.
func testFileInputs(dir string) ([]string, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		return nil, err
	}
	var inputs []string
	for _, path := range paths {
		src, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		inputs = append(inputs, string(src))
		var literals []string
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			if s, err := strconv.Unquote(lit.Value); err == nil && len(s) >= 8 {
				literals = append(literals, s)
			}
			return true
		})
		inputs = append(inputs, literals...)
		if len(literals) > 1 {
			inputs = append(inputs, strings.Join(literals, "\n"))
		}
	}
	return inputs, nil
}
