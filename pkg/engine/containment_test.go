package engine

import (
	stdctx "context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/cache/simple"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/launchdarkly"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/stripe"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors/stripepaymentintent"
	pb "github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// Model normalized results and multipart identities without sending any data.
// attributionScan records verifier handoffs and runs only local extraction.
type literalScanner struct {
	passthroughDetector
	literal string
	result  detectors.Result
}

func literal(t pb.DetectorType, value string) literalScanner {
	return literalScanner{
		passthroughDetector: passthroughDetector{detectorType: t, keywords: []string{strings.ToLower(value)}},
		literal:             value,
		result:              detectors.Result{DetectorType: t, Raw: []byte(value), SecretParts: map[string]string{"key": value}},
	}
}
func (d literalScanner) FromData(_ stdctx.Context, _ bool, b []byte) (out []detectors.Result, err error) {
	for range strings.Count(string(b), d.literal) {
		out = append(out, d.result)
	}
	return
}
func handoffs(calls []recordedCall) (got []pb.DetectorType) {
	for _, call := range calls {
		got = append(got, call.issuer)
	}
	return
}

func TestContainmentRepeatedOccurrence(t *testing.T) {
	value := "api-" + firstUUID
	for _, text := range []string{"rh-" + value + "\n" + value, value + "\nrh-" + value, "rh-" + value + "\nrh-" + value + "\n" + value} {
		text = strings.Repeat(" ", 800) + text
		calls, out := (attributionScan{detectors: []detectors.Detector{launchdarkly.Scanner{}}}).run(t, text)
		require.Equal(t, []recordedCall{{pb.DetectorType_LaunchDarkly, value, ""}}, calls)
		require.Len(t, out, strings.Count(text, value))
		seen := map[int64]bool{}
		for _, r := range out {
			require.True(t, r.HasChunkOffset())
			off := r.ChunkOffset()
			require.False(t, seen[off])
			seen[off] = true
			require.Equal(t, strings.HasSuffix(text[:off], "rh-"), r.VerificationSkipped)
		}
	}
}

func TestContainmentPEM(t *testing.T) {
	const token = "sharedMaterial012345"
	const unrelated = "unrelatedCredential"
	scan := attributionScan{detectors: []detectors.Detector{literal(-1, token), literal(-2, unrelated)}}
	for _, label := range []string{"PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY"} {
		envelope := "-----BEGIN " + label + "-----\n" + token + "\n-----END " + label + "-----"
		calls, out := scan.run(t, envelope+"\n"+token+" "+unrelated)
		require.ElementsMatch(t, []pb.DetectorType{-1, -2}, handoffs(calls))
		require.Len(t, out, 3)
		for _, r := range out {
			if r.VerificationSkipped {
				require.EqualError(t, r.VerificationError(), errFragment.Error())
			}
		}
		// The PEM detector itself need not be enabled.
		calls, out = (attributionScan{detectors: []detectors.Detector{literal(-1, token)}}).run(t, envelope)
		require.Empty(t, calls)
		require.Len(t, out, 1)
		require.True(t, out[0].VerificationSkipped)
	}
	for _, prefix := range []string{"-----BEGIN PRIVATE KEY-----\n", "-----BEGIN CERTIFICATE-----\n", "ordinary text "} {
		calls, _ := scan.run(t, prefix+token)
		require.Len(t, calls, 1)
	}
}

func TestContainmentLiteralAndComposite(t *testing.T) {
	const part = "opaqueMaterial123456"
	const whole = "prefix-" + part + "-suffix"
	for _, tc := range []struct {
		name  string
		outer literalScanner
		text  string
		want  []pb.DetectorType
	}{
		{"unknown container", literal(-2, whole), whole, []pb.DetectorType{-1, -2}},
		{"database wrapper", literal(pb.DetectorType_JDBC, whole), whole, []pb.DetectorType{-1, pb.DetectorType_JDBC}},
		{"JWT body", literal(pb.DetectorType_JWT, whole), whole, []pb.DetectorType{pb.DetectorType_JWT}},
		{"unrelated occurrence", literal(pb.DetectorType_JWT, whole), whole + " " + part, []pb.DetectorType{pb.DetectorType_JWT, -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, ds := range [][]detectors.Detector{{literal(-1, part), tc.outer}, {tc.outer, literal(-1, part)}} {
				calls, out := (attributionScan{detectors: ds}).run(t, tc.text)
				require.ElementsMatch(t, tc.want, handoffs(calls))
				require.GreaterOrEqual(t, len(out), 2)
			}
		})
	}
	outer := literal(pb.DetectorType_JWT, "unrelated-envelope")
	outer.result.RawV2 = []byte(whole)
	calls, _ := (attributionScan{detectors: []detectors.Detector{literal(-1, part), outer}}).run(t, outer.literal+" "+part)
	require.Len(t, calls, 2, "a synthesized identity is not a matching source range")
}

func TestContainmentComponents(t *testing.T) {
	const piece = "independent123456"
	for _, tc := range []struct {
		kind pb.DetectorType
		name string
		hold bool
	}{
		{pb.DetectorType_SQLServer, "host", false}, {pb.DetectorType_SQLServer, "password", true},
		{pb.DetectorType_AWS, "access_key_id", false}, {pb.DetectorType_AWS, "secret_access_key", true},
		{pb.DetectorType_AzureStorage, "account_name", false}, {pb.DetectorType_AzureStorage, "account_key", true},
		{pb.DetectorType_Coinbase, "key_name", false}, {-2, "unknown", true},
	} {
		multi := literal(tc.kind, "multipart")
		multi.result.RawV2 = []byte("derived-identity-of-credential")
		multi.result.SecretParts = map[string]string{tc.name: piece}
		calls, out := (attributionScan{detectors: []detectors.Detector{multi, literal(-1, piece)}}).run(t, "multipart "+piece)
		require.Len(t, out, 2)
		if tc.hold {
			require.Empty(t, calls, tc.name)
		} else {
			require.Len(t, calls, 2, tc.name)
		}
	}
}

func TestContainmentCompatibleChecks(t *testing.T) {
	const part = "local-signing-component"
	signing := literal(pb.DetectorType_Coinbase, part)
	signing.result.RawV2 = []byte("identity:" + part)
	pem := literal(pb.DetectorType_PrivateKey, part)
	calls, _ := (attributionScan{detectors: []detectors.Detector{pem, signing}}).run(t, part)
	require.ElementsMatch(t, []pb.DetectorType{pb.DetectorType_PrivateKey, pb.DetectorType_Coinbase}, handoffs(calls))
	// A third claimant still has to be considered from both directions.
	calls, out := (attributionScan{detectors: []detectors.Detector{signing, literal(-3, part), pem}}).run(t, part)
	require.Empty(t, calls)
	require.Len(t, out, 3)
	key := "sk_live_" + strings.Repeat("a", 24)
	intent := "pi_" + strings.Repeat("b", 24) + "_secret_" + strings.Repeat("c", 25)
	calls, out = (attributionScan{detectors: []detectors.Detector{stripe.Scanner{}, stripepaymentintent.Scanner{}}}).run(t, key+" "+intent)
	require.Len(t, out, 2)
	require.ElementsMatch(t, []pb.DetectorType{pb.DetectorType_Stripe, pb.DetectorType_StripePaymentIntent}, handoffs(calls))
}

func TestContainmentAuthority(t *testing.T) {
	const pair = "sample:ATBB-not-a-real-credential"
	for _, tc := range []struct {
		url  string
		same bool
	}{
		{"https://" + pair + "@bitbucket.org/repo", true},
		{"https://" + pair + "@bitbucket.org.example.invalid/repo", false},
		{"http://" + pair + "@bitbucket.org/repo", false},
		{"https://" + pair + "@other.invalid/bitbucket.org", false},
	} {
		provider := literal(pb.DetectorType_BitbucketAppPassword, pair)
		uri := literal(pb.DetectorType_URI, tc.url)
		calls, out := (attributionScan{detectors: []detectors.Detector{provider, uri}}).run(t, tc.url)
		require.Len(t, out, 2)
		require.Contains(t, handoffs(calls), provider.Type())
		require.Equal(t, tc.same, len(calls) == 2)
	}
}

func TestContainmentDatabaseAccount(t *testing.T) {
	const account = "tenant.documents.azure.com"
	const key = "placeholderAccountSecret"
	for _, host := range []string{account, "other.invalid", account + ".example.invalid"} {
		uri := "mongodb://user:" + key + "@" + host + "/sample"
		cosmos := literal(pb.DetectorType_AzureCosmosDBKeyIdentifiable, key)
		cosmos.result.SecretParts["account_url"] = account
		cosmos.result.RawV2 = []byte("key: " + key + " account_url: " + account)
		db := literal(pb.DetectorType_MongoDB, uri)
		calls, out := (attributionScan{detectors: []detectors.Detector{cosmos, db}}).run(t, uri)
		require.Len(t, out, 2)
		require.Contains(t, handoffs(calls), cosmos.Type())
		require.Equal(t, host == account, len(calls) == 2)
	}
}

// Simulate a detector that returns one result per value regardless of how
// many times it appears, with an optional exact position.
type collapsedScanner struct {
	literalScanner
	useLast bool
}

func (d collapsedScanner) FromData(_ stdctx.Context, _ bool, b []byte) ([]detectors.Result, error) {
	offset := strings.LastIndex(string(b), d.literal)
	if offset < 0 {
		return nil, nil
	}
	r := d.result
	if d.useLast {
		r.SetChunkOffset(int64(offset))
	}
	return []detectors.Result{r}, nil
}
func TestContainmentCollapsedMatches(t *testing.T) {
	const key = "material1234"
	envelope := "-----BEGIN PRIVATE KEY-----\n" + key + "\n-----END PRIVATE KEY-----"
	for _, useLast := range []bool{false, true} {
		scan := attributionScan{detectors: []detectors.Detector{collapsedScanner{literal(-1, key), useLast}}}
		text := strings.Repeat(" ", 650) + envelope + "\n" + key
		calls, out := scan.run(t, text)
		require.Len(t, calls, 1)
		require.Len(t, out, 1)
		require.True(t, out[0].Verified)
		require.Equal(t, int64(strings.LastIndex(text, key)), out[0].ChunkOffset())
		calls, out = scan.run(t, envelope+"\n"+envelope)
		require.Empty(t, calls)
		require.Len(t, out, 1)
		require.True(t, out[0].VerificationSkipped)
	}
}
func TestContainmentCacheCannotOverrideBoundary(t *testing.T) {
	const token = "keyMaterial1234"
	scan := attributionScan{detectors: []detectors.Detector{literal(-1, token)}, cache: simple.NewCache[detectors.Result]()}
	calls, _ := scan.run(t, token)
	require.Len(t, calls, 1)
	envelope := "-----BEGIN PRIVATE KEY-----\n" + token + "\n-----END PRIVATE KEY-----"
	for _, refresh := range []bool{false, true} {
		scan.refresh = refresh
		calls, out := scan.run(t, envelope)
		require.Empty(t, calls)
		require.Len(t, out, 1)
		require.True(t, out[0].VerificationSkipped)
		require.False(t, out[0].VerificationFromCache)
		require.False(t, out[0].Verified)
	}
}
func TestContainmentSourceBoundaries(t *testing.T) {
	const inner = "featureidentifier"
	const outer = "prefix-" + inner + "-suffix"
	scan := attributionScan{detectors: []detectors.Detector{literal(-1, inner), literal(-2, outer)}}
	scan.lookup = func(_ sources.SourceID, _ sources.JobID, k [32]byte) (pb.DetectorType, bool) {
		return -2, k == sha256.Sum256([]byte(outer))
	}
	calls, out := scan.run(t, outer)
	require.Equal(t, []pb.DetectorType{-2}, handoffs(calls))
	require.Len(t, out, 2)
	// The second occurrence has its own keyword window.
	calls, _ = scan.run(t, outer+strings.Repeat(" ", 1800)+inner)
	require.ElementsMatch(t, []pb.DetectorType{-1, -2}, handoffs(calls))
	// Base64 replaces the encoded segment in place. Both views therefore
	// contain the standalone occurrence at offset zero. Only the decoded
	// view contains the protected occurrence, at a different offset.
	calls, out = scan.run(t, inner+"\n"+base64.StdEncoding.EncodeToString([]byte(outer)))
	require.ElementsMatch(t, []pb.DetectorType{-1, -1, -2}, handoffs(calls))
	require.Len(t, out, 4)
	held := 0
	for _, r := range out {
		if r.DetectorType != -1 {
			continue
		}
		require.True(t, r.HasChunkOffset())
		require.Equal(t, r.ChunkOffset() != 0, r.VerificationSkipped)
		if r.VerificationSkipped {
			held++
		}
	}
	require.Equal(t, 1, held)
}

func TestContainmentSensitiveComponentRange(t *testing.T) {
	const fragment = "shortComponent123"
	const field = "context-" + fragment + "-end"
	aws := literal(pb.DetectorType_AWS, "accountIdentifier")
	aws.result.RawV2 = []byte("accountIdentifier:" + field)
	aws.result.SecretParts = map[string]string{"access_key_id": "accountIdentifier", "secret_access_key": field}
	scan := attributionScan{detectors: []detectors.Detector{aws, literal(-1, fragment)}}
	calls, out := scan.run(t, "accountIdentifier "+field)
	require.Len(t, out, 2)
	require.Equal(t, []pb.DetectorType{pb.DetectorType_AWS}, handoffs(calls))
	// The same bytes in a constructed identity alone provide no range.
	calls, _ = scan.run(t, "accountIdentifier "+fragment)
	require.ElementsMatch(t, []pb.DetectorType{-1, pb.DetectorType_AWS}, handoffs(calls))
}
