package paritytest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
)

// GoldenPath is where each detector package keeps the results recorded from its FromData before it switched to Detect
// and Verify, relative to the package directory.
const GoldenPath = "testdata/parity.json"

// Result is the part of a detectors.Result that detection decides, in a form that compares and serializes stably.
type Result struct {
	DetectorName      string            `json:"detector_name,omitempty"`
	Raw               string            `json:"raw"`
	RawV2             string            `json:"raw_v2,omitempty"`
	Redacted          string            `json:"redacted,omitempty"`
	ExtraData         map[string]string `json:"extra_data,omitempty"`
	SecretParts       map[string]string `json:"secret_parts,omitempty"`
	StructuredData    string            `json:"structured_data,omitempty"`
	PrimarySecret     string            `json:"primary_secret,omitempty"`
	Verified          bool              `json:"verified,omitempty"`
	VerificationError string            `json:"verification_error,omitempty"`
}

// Case is one input and the results FromData returned for it without verification.
type Case struct {
	Input   string   `json:"input"`
	Results []Result `json:"results"`
}

// Golden maps a detector's Key to its recorded cases.
type Golden map[string][]Case

// Key names a detector in a Golden: its type, and its version if it has one.
func Key(d detectors.Detector) string {
	key := d.Type().String()
	if v, ok := d.(detectors.Versioner); ok {
		key = fmt.Sprintf("%s/v%d", key, v.Version())
	}
	return key
}

// Normalize converts results to Results, sorted by Raw and RawV2. Empty maps become nil.
func Normalize(results []detectors.Result) ([]Result, error) {
	out := make([]Result, 0, len(results))
	for _, r := range results {
		nr := Result{
			DetectorName:  r.DetectorName,
			Raw:           string(r.Raw),
			RawV2:         string(r.RawV2),
			Redacted:      r.Redacted,
			ExtraData:     r.ExtraData,
			SecretParts:   r.SecretParts,
			PrimarySecret: r.GetPrimarySecretValue(),
			Verified:      r.Verified,
		}
		// The golden files are JSON, which can't tell an empty map from a missing one.
		if len(nr.ExtraData) == 0 {
			nr.ExtraData = nil
		}
		if len(nr.SecretParts) == 0 {
			nr.SecretParts = nil
		}
		if r.StructuredData != nil {
			// protojson's output isn't stable, so re-encode it with encoding/json, which sorts keys.
			b, err := protojson.Marshal(r.StructuredData)
			if err != nil {
				return nil, err
			}
			var v any
			if err := json.Unmarshal(b, &v); err != nil {
				return nil, err
			}
			if b, err = json.Marshal(v); err != nil {
				return nil, err
			}
			nr.StructuredData = string(b)
		}
		if err := r.VerificationError(); err != nil {
			nr.VerificationError = err.Error()
		}
		out = append(out, nr)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Raw+"\x00"+out[i].RawV2 < out[j].Raw+"\x00"+out[j].RawV2
	})
	return out, nil
}

// Check runs DetectAndVerify without verification on each input recorded for d in the package's GoldenPath, and
// checks that it returns the results recorded from d's FromData before d switched to Detect and Verify. A result's
// SecretParts may gain parts the recorded one lacked, since Verify needs every value in SecretParts; every other field,
// Raw and RawV2 included, must match. It configures d's endpoints the way defaults.DefaultDetectors does, since the
// results were recorded from those detectors.
//
// Verification is off, so Check sends no requests. It can't see a change in the verification requests a detector
// makes or in how it handles verification errors.
func Check(t *testing.T, d detectors.Detector) {
	t.Helper()
	raw, err := os.ReadFile(GoldenPath)
	require.NoError(t, err)
	var golden Golden
	require.NoError(t, json.Unmarshal(raw, &golden))

	// Configure endpoints the way defaults.DefaultDetectors does, which is how the results were recorded.
	configureEndpoints(d)

	cases, ok := golden[Key(d)]
	require.True(t, ok, "%s has no cases for %s", GoldenPath, Key(d))
	for i, c := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		results, err := detectors.DetectAndVerify(ctx, d, false, []byte(c.Input))
		cancel()
		require.NoError(t, err, "case %d", i)
		got, err := Normalize(results)
		require.NoError(t, err, "case %d", i)
		if len(got) == 0 {
			got = nil
		}
		want := c.Results
		if len(want) == 0 {
			want = nil
		}
		assert.ElementsMatch(t, want, withRecordedParts(want, got), "case %d, input:\n%s", i, c.Input)
	}
}

// withRecordedParts returns got with each result's SecretParts replaced by those of a matching recorded result, if the
// two differ only in parts that got gained. So the results compare equal when SecretParts gained parts and nothing
// else changed.
func withRecordedParts(want, got []Result) []Result {
	if got == nil {
		return nil
	}
	out := slices.Clone(got)
	used := make([]bool, len(want))
	for i, g := range out {
		for j, w := range want {
			if used[j] || !containsParts(g.SecretParts, w.SecretParts) {
				continue
			}
			candidate := g
			candidate.SecretParts = w.SecretParts
			if reflect.DeepEqual(candidate, w) {
				out[i], used[j] = candidate, true
				break
			}
		}
	}
	return out
}

// containsParts reports whether parts holds every entry of want, with the same value.
func containsParts(parts, want map[string]string) bool {
	for k, v := range want {
		if got, ok := parts[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// configureEndpoints configures d's endpoints the way defaults.DefaultDetectors does.
func configureEndpoints(d detectors.Detector) {
	if customizer, ok := d.(detectors.EndpointCustomizer); ok {
		customizer.UseFoundEndpoints(true)
		customizer.UseCloudEndpoint(true)
		if cloudProvider, ok := d.(detectors.CloudProvider); ok {
			customizer.SetCloudEndpoint(cloudProvider.CloudEndpoint())
		}
	}
}
